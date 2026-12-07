#!/usr/bin/env python3
"""blink-bridge: Blink cameras as RTSP + ONVIF streams, with no separate proxy.

One program talks to Blink directly (login, token refresh, live view) and hands
the video to MediaMTX, which serves RTSP / HLS / WebRTC / SRT. A second command
presents each camera as an ONVIF device so NVRs can discover it.

    blink_bridge.py login        one-time interactive login (password + 2FA PIN)
    blink_bridge.py list         cameras saved by the last login
    blink_bridge.py serve        long-running: owns the Blink session, relays live views
    blink_bridge.py mediamtx     write mediamtx.yml (on-demand ffmpeg per camera)
    blink_bridge.py onvif        run the virtual ONVIF cameras + WS-Discovery

    Blink --(TLS/IMMI)--> serve --(127.0.0.1 MPEG-TS)--> ffmpeg --> MediaMTX --> NVR/VLC/Frigate
                                                         onvif ----------------> NVR discovery

Only `login` and `serve` need the Blink libraries (aiohttp, blinkpy, certifi).
Everything else uses the standard library.

Battery cameras cannot stream 24/7: every connection wakes the camera and uses
Blink live-view quota, so use motion-triggered or on-demand recording only.
This is an unofficial tool for cameras you own.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("blink-bridge")

DEFAULT_CONFIG_PATHS = ("/etc/blink-bridge/config.json", "./config.json")

DEFAULTS: dict[str, Any] = {
    "state_dir": "/var/lib/blink-bridge",   # auth cache and camera list live here
    "rtsp_host": "",            # host NVRs use to reach MediaMTX; "" = auto-detect
    "rtsp_port": 8554,
    "advertise_host": "",       # host put in ONVIF addresses; "" = auto-detect
    "stream_base_port": 8100,   # loopback relay port for camera N = base + N
    "session_seconds": 60,      # end each Blink live view after this long (0 = no limit)
    "cooldown_seconds": 5,      # pause between live views of the same camera
    "onvif_base_port": 8081,    # ONVIF port for camera N = base + N
    "onvif_user": "",           # empty = no ONVIF authentication (LAN only!)
    "onvif_password": "",
    "ffmpeg": "ffmpeg",
    "on_demand_start_timeout": "45s",
    "on_demand_close_after": "20s",
    "width": 1280,
    "height": 720,
    "fps": 30,
    "bitrate_kbps": 640,
    "webui_host": "0.0.0.0",    # where the web UI listens
    "webui_port": 8095,
    "webui_password_hash": "",  # set with the webui-password command; the web UI will not start without it
}


# ----------------------------------------------------------------------------
# Configuration and the saved camera list
# ----------------------------------------------------------------------------

def load_config(path: str | None) -> dict:
    cfg = dict(DEFAULTS)
    for candidate in ([path] if path else list(DEFAULT_CONFIG_PATHS)):
        if candidate and os.path.isfile(candidate):
            with open(candidate, "r", encoding="utf-8") as fh:
                cfg.update(json.load(fh))
            log.debug("loaded config %s", candidate)
            break
    env_map = {
        "BLINK_BRIDGE_STATE_DIR": "state_dir",
        "BLINK_BRIDGE_RTSP_HOST": "rtsp_host",
        "BLINK_BRIDGE_ADVERTISE_HOST": "advertise_host",
        "BLINK_BRIDGE_ONVIF_USER": "onvif_user",
        "BLINK_BRIDGE_ONVIF_PASSWORD": "onvif_password",
    }
    for env, key in env_map.items():
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    return cfg


def detect_host() -> str:
    """Best-effort LAN address of this machine (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def cameras_file(cfg: dict) -> Path:
    return Path(cfg["state_dir"]) / "cameras.json"


def auth_file(cfg: dict) -> Path:
    return Path(cfg["state_dir"]) / "secrets" / "blink-auth.json"


KEEP_FIELDS = ("slug", "name", "id", "serial", "network_id", "camera_type", "product_type", "firmware")


def save_cameras(cfg: dict, cameras: list[dict]) -> None:
    rows = [{k: c.get(k) for k in KEEP_FIELDS} for c in cameras]
    rows.sort(key=lambda c: c["slug"])
    path = cameras_file(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cameras.", dir=path.parent)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"cameras": rows}, fh, indent=2)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def load_cameras(cfg: dict) -> list[dict]:
    path = cameras_file(cfg)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cams = json.load(fh).get("cameras", [])
    except FileNotFoundError:
        raise SystemExit(f"No camera list at {path}. Run the login command first.") from None
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Cannot read {path}: {exc}") from exc
    if not cams:
        raise SystemExit(f"{path} lists no cameras. Run the login command again.")
    cams.sort(key=lambda c: c["slug"])
    return cams


def stream_port(cfg: dict, index: int) -> int:
    base = int(cfg["stream_base_port"])
    return 0 if base == 0 else base + index   # 0 = let the OS pick free ports (tests)


# ----------------------------------------------------------------------------
# MediaMTX config generation
# ----------------------------------------------------------------------------

def build_mediamtx_yaml(cfg: dict, cameras: list[dict]) -> str:
    lines = [
        "# Generated by blink_bridge.py. Re-generate after adding or renaming cameras.",
        "logLevel: info",
        "rtsp: yes",
        f"rtspAddress: :{cfg['rtsp_port']}",
        "hls: yes",
        "webrtc: yes",
        "srt: yes",
        "paths:",
    ]
    for i, cam in enumerate(cameras):
        cmd = (
            f'{cfg["ffmpeg"]} -hide_banner -loglevel warning '
            f"-fflags +genpts+discardcorrupt -f mpegts -i tcp://127.0.0.1:{stream_port(cfg, i)} "
            f"-c:v copy -c:a aac -b:a 64k -f rtsp -rtsp_transport tcp rtsp://localhost:$RTSP_PORT/$MTX_PATH"
        )
        lines += [
            f"  {cam['slug']}:",
            f"    runOnDemand: {json.dumps(cmd)}",
            f"    runOnDemandStartTimeout: {cfg['on_demand_start_timeout']}",
            f"    runOnDemandCloseAfter: {cfg['on_demand_close_after']}",
            "    runOnDemandRestart: no",
        ]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------------
# Live-view relay: a loopback TCP port per camera
# ----------------------------------------------------------------------------

class LiveViewRelay:
    """Starts a Blink live view when a client connects and pipes MPEG-TS to it.

    `broker` is anything with `async start_liveview(slug)` returning an object
    that has `.host`, `.port` and `async close()` (the vendored BlinkStreamBroker).
    One live view per camera at a time; extra connections are refused.
    """

    def __init__(self, broker: Any, cfg: dict, cameras: list[dict]):
        self.broker = broker
        self.cfg = cfg
        self.cameras = cameras
        self.active: set[str] = set()
        self.cooldown_until: dict[str, float] = {}
        self.servers: list[asyncio.AbstractServer] = []

    async def start(self, host: str = "127.0.0.1") -> list[int]:
        ports = []
        for i, cam in enumerate(self.cameras):
            slug = cam["slug"]
            server = await asyncio.start_server(
                lambda r, w, s=slug: self.handle(s, r, w), host, stream_port(self.cfg, i)
            )
            self.servers.append(server)
            ports.append(server.sockets[0].getsockname()[1])
            log.info("relay %-10s tcp://%s:%d", slug, host, ports[-1])
        return ports

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
        for server in self.servers:
            await server.wait_closed()

    async def handle(self, slug: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if slug in self.active:
                log.warning("%s: a live view is already running, refusing a second", slug)
                return
            wait = self.cooldown_until.get(slug, 0) - time.monotonic()
            if wait > 0:
                log.info("%s: cooling down for %.0fs", slug, wait)
                await asyncio.sleep(wait)
            self.active.add(slug)
            liveview = None
            try:
                liveview = await self.broker.start_liveview(slug)
                log.info("%s: live view started", slug)
                await self._pipe(slug, liveview, writer)
            except (ConnectionError, asyncio.CancelledError):
                log.info("%s: client disconnected", slug)
            except Exception:
                log.exception("%s: live view failed", slug)
            finally:
                if liveview is not None:
                    with contextlib.suppress(Exception):
                        await liveview.close()
                self.active.discard(slug)
                cooldown = float(self.cfg.get("cooldown_seconds") or 0)
                self.cooldown_until[slug] = time.monotonic() + cooldown
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _pipe(self, slug: str, liveview: Any, writer: asyncio.StreamWriter) -> None:
        limit = float(self.cfg.get("session_seconds") or 0)
        deadline = time.monotonic() + limit if limit > 0 else None
        src_reader, src_writer = await asyncio.open_connection(liveview.host, liveview.port)
        try:
            while True:
                timeout = None
                if deadline is not None:
                    timeout = deadline - time.monotonic()
                    if timeout <= 0:
                        log.info("%s: reached the %.0fs session limit", slug, limit)
                        return
                try:
                    chunk = await asyncio.wait_for(src_reader.read(188 * 64), timeout)
                except asyncio.TimeoutError:
                    log.info("%s: reached the %.0fs session limit", slug, limit)
                    return
                if not chunk:
                    log.info("%s: Blink ended the stream", slug)
                    return
                writer.write(chunk)
                await writer.drain()
        finally:
            src_writer.close()
            with contextlib.suppress(Exception):
                await src_writer.wait_closed()


# ----------------------------------------------------------------------------
# Blink session (needs aiohttp, blinkpy, certifi)
# ----------------------------------------------------------------------------

def core_config(cfg: dict) -> tuple[dict, Path]:
    """Config dict for the vendored Blink code, with paths under state_dir."""
    from blink_core.config import deep_merge
    from blink_core.constants import DEFAULT_CONFIG

    state = Path(cfg["state_dir"])
    merged = deep_merge(
        DEFAULT_CONFIG,
        {
            "auth_file": str(auth_file(cfg)),
            "ffmpeg": cfg["ffmpeg"],
            "mpegts_session_seconds": cfg["session_seconds"],
        },
    )
    return merged, state


async def _login(cfg: dict) -> int:
    from blink_core.blink import BlinkClient

    username = os.environ.get("BLINK_USERNAME") or input("Blink email: ").strip()
    password = os.environ.get("BLINK_PASSWORD") or getpass.getpass("Blink password: ")
    if not username or not password:
        raise SystemExit("Email and password are required.")
    core, base = core_config(cfg)
    Path(cfg["state_dir"], "secrets").mkdir(parents=True, exist_ok=True)
    client = BlinkClient(core, base, None, username=username, password=password, fresh_login=True)
    print("Logging in. Blink will send a PIN; enter the NEWEST one when asked.")
    try:
        await client.start()
        cameras = client.list_cameras()
    finally:
        await client.close()
    save_cameras(cfg, cameras)
    print(f"Saved {len(cameras)} camera(s) to {cameras_file(cfg)}:")
    for cam in cameras:
        print(f"  {cam['slug']:<12} {cam['name']}")
    print("Now (re)generate mediamtx.yml and restart the blink-bridge services.")
    return 0


async def _serve(cfg: dict) -> int:
    from blink_core.blink import BlinkClient, BlinkStreamBroker

    cameras = load_cameras(cfg)
    core, base = core_config(cfg)

    async def no_pin() -> str:
        # A cached session that Blink no longer accepts would ask for a PIN that
        # nobody can type into a service. Fail fast with the real reason instead.
        raise RuntimeError("Blink session expired. Run: blink_bridge.py login")

    client = BlinkClient(core, base, None, pin_provider=no_pin)
    try:
        await client.start()
    except Exception as exc:
        raise SystemExit(f"Blink login failed: {exc}") from exc
    live = {c["slug"] for c in client.list_cameras()}
    missing = [c["slug"] for c in cameras if c["slug"] not in live]
    if missing:
        log.warning("cameras in cameras.json but not on the account: %s", ", ".join(missing))

    relay = LiveViewRelay(BlinkStreamBroker(client), cfg, cameras)
    await relay.start()
    log.info("ready; waiting for MediaMTX to request live views")
    try:
        await asyncio.Event().wait()
    finally:
        await relay.stop()
        await client.close()
    return 0


# ----------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------

def cmd_login(cfg: dict, _args) -> int:
    return asyncio.run(_login(cfg))


def cmd_serve(cfg: dict, _args) -> int:
    try:
        return asyncio.run(_serve(cfg))
    except KeyboardInterrupt:
        return 0


def cmd_list(cfg: dict, _args) -> int:
    cams = load_cameras(cfg)
    host = cfg["rtsp_host"] or detect_host()
    note = "" if cfg["rtsp_host"] else "  (auto-detected; set rtsp_host in config.json to override)"
    print(f"{len(cams)} camera(s) in {cameras_file(cfg)}")
    print(f"Streams are served on {host}{note}")
    for i, cam in enumerate(cams):
        print(f"\n  {cam['slug']}  ({cam.get('name') or cam['slug']})")
        print(f"    RTSP     rtsp://{host}:{cfg['rtsp_port']}/{cam['slug']}")
        print(f"    HLS      http://{host}:8888/{cam['slug']}/")
        print(f"    WebRTC   http://{host}:8889/{cam['slug']}/")
        print(f"    ONVIF    http://{host}:{int(cfg['onvif_base_port']) + i}/onvif/device_service")
    return 0


def cmd_mediamtx(cfg: dict, args) -> int:
    text = build_mediamtx_yaml(cfg, load_cameras(cfg))
    if args.output == "-":
        sys.stdout.write(text)
        return 0
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"Wrote {args.output}.")
    return 0


def cmd_onvif(cfg: dict, _args) -> int:
    from onvif_bridge import VirtualCamera, ThreadingHTTPServer, make_handler, run_discovery

    cams = load_cameras(cfg)
    host = cfg["advertise_host"] or detect_host()
    rtsp_host = cfg["rtsp_host"] or host
    if not cfg["onvif_user"]:
        log.warning("ONVIF authentication is OFF. Anyone on your LAN can read the stream URLs.")

    virtual = [VirtualCamera(cfg, cam, i, host, rtsp_host) for i, cam in enumerate(cams)]
    servers = []
    for cam in virtual:
        server = ThreadingHTTPServer(("0.0.0.0", cam.port), make_handler(cam))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        log.info("ONVIF %-10s %s  ->  %s", cam.slug, cam.device_url, cam.rtsp_url)

    stop = threading.Event()
    threading.Thread(target=run_discovery, args=(virtual, stop), daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for server in servers:
            server.shutdown()
    return 0


def resolve_config_path(path: str | None) -> str:
    """The config file the web UI reads and writes."""
    if path:
        return path
    for candidate in DEFAULT_CONFIG_PATHS:
        if os.path.isfile(candidate):
            return candidate
    return DEFAULT_CONFIG_PATHS[0]


def cmd_webui(cfg: dict, args) -> int:
    import webui

    problem = webui.startup_problem(cfg)
    if problem:
        raise SystemExit(problem)
    path = resolve_config_path(args.config)
    ctx = webui.Context(config_path=path, load_config=lambda: load_config(path), detect_host=detect_host)
    return webui.serve(ctx, cfg["webui_host"], int(cfg["webui_port"]))


def cmd_webui_password(cfg: dict, args) -> int:
    import webui

    path = resolve_config_path(args.config)
    first = getpass.getpass(f"New web UI password (at least {webui.MIN_PASSWORD_LENGTH} characters): ")
    if len(first) < webui.MIN_PASSWORD_LENGTH:
        raise SystemExit(f"Use at least {webui.MIN_PASSWORD_LENGTH} characters.")
    if getpass.getpass("Repeat it: ") != first:
        raise SystemExit("The passwords do not match.")
    webui.write_config(path, {"webui_password_hash": webui.hash_password(first)})
    print(f"Saved the web UI password (hashed) to {path}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-c", "--config", help="path to config.json")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("login", help="one-time Blink login with 2FA")
    sub.add_parser("serve", help="run the Blink session and relay live views")
    sub.add_parser("list", help="show saved cameras and their URLs")
    p_mtx = sub.add_parser("mediamtx", help="write a mediamtx.yml")
    p_mtx.add_argument("-o", "--output", default="mediamtx.yml", help="output file or - for stdout")
    sub.add_parser("onvif", help="run the ONVIF virtual cameras")
    sub.add_parser("webui", help="run the settings web UI")
    sub.add_parser("webui-password", help="set the web UI password")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    cfg = load_config(args.config)
    handlers = {
        "login": cmd_login, "serve": cmd_serve, "list": cmd_list,
        "mediamtx": cmd_mediamtx, "onvif": cmd_onvif,
        "webui": cmd_webui, "webui-password": cmd_webui_password,
    }
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
