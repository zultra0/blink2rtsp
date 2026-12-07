"""Web UI for blink-bridge: see your stream URLs and edit settings from a browser.

Standard library only. Start it with `blink_bridge.py webui`.

What it does and does not do:
  * It reads cameras.json and config.json, shows stream URLs and service status, and edits a fixed
    list of settings (see EDITABLE). It never shows or stores your Blink password or session.
  * It does not restart anything itself. After a save, a root-owned systemd path unit
    (blink-bridge-apply.path) regenerates mediamtx.yml and restarts the services.
  * A password is required (set it with `blink_bridge.py webui-password`). The server refuses to start without one.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

log = logging.getLogger("blink-bridge.webui")

SERVICES = ("blink-bridge", "mediamtx", "blink-bridge-onvif", "blink-bridge-webui")
APPLY_PATH_UNIT = "blink-bridge-apply.path"
HLS_PORT = 8888
WEBRTC_PORT = 8889
SESSION_TTL = 12 * 3600
MAX_BODY = 16 * 1024
MIN_PASSWORD_LENGTH = 10
ITERATIONS = 200_000

# ----------------------------------------------------------------------------
# Passwords
# ----------------------------------------------------------------------------


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations_text, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        if not 1000 <= iterations <= 5_000_000:   # also stops a hostile file from burning CPU
            return False
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
    except (ValueError, AttributeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def startup_problem(cfg: dict) -> str | None:
    """Why the web UI must not start, or None if it may."""
    if not str(cfg.get("webui_password_hash") or "").startswith("pbkdf2_sha256$"):
        return ("The web UI needs a password before it will start. Run:\n"
                "  sudo /opt/blink-bridge/.venv/bin/python /opt/blink-bridge/blink_bridge.py "
                "-c /etc/blink-bridge/config.json webui-password")
    return None


# ----------------------------------------------------------------------------
# Settings: validation and saving
# ----------------------------------------------------------------------------

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")

INT_FIELDS: dict[str, tuple[int, int]] = {
    "rtsp_port": (1, 65535),
    "onvif_base_port": (1, 65000),
    "stream_base_port": (1024, 65000),
    "session_seconds": (0, 86400),
    "cooldown_seconds": (0, 3600),
}
HOST_FIELDS = ("rtsp_host", "advertise_host")
EDITABLE = (*HOST_FIELDS, *INT_FIELDS, "onvif_user", "onvif_password")
MIN_RANGE_SPAN = 16    # cameras each port range (relay ports, ONVIF ports) must have room for, at least


def validate_updates(updates: dict, current: dict | None = None, cameras: int = 0) -> tuple[dict, dict]:
    """Return (clean values, {field: message}). Only fields in EDITABLE are accepted."""
    current = current or {}
    span = max(cameras, MIN_RANGE_SPAN)
    clean: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for key, value in updates.items():
        if key not in EDITABLE:
            errors[key] = "This setting cannot be changed here."
        elif key in INT_FIELDS:
            low, high = INT_FIELDS[key]
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                errors[key] = "Enter a whole number."
                continue
            try:
                number = int(str(value).strip())
            except ValueError:
                errors[key] = "Enter a whole number."
                continue
            if not low <= number <= high:
                errors[key] = f"Use a number from {low} to {high}."
            else:
                clean[key] = number
        elif key in HOST_FIELDS:
            text = value.strip() if isinstance(value, str) else None
            if text is None or (text and not HOST_RE.match(text)):
                errors[key] = "Use an IP address or host name, or leave it empty to auto-detect."
            else:
                clean[key] = text
        elif key == "onvif_user":
            text = value.strip() if isinstance(value, str) else None
            if text is None or (text and not USER_RE.match(text)):
                errors[key] = "Use letters, digits and . _ @ - only (up to 64), or leave empty for no login."
            else:
                clean[key] = text
        elif key == "onvif_password":
            if (not isinstance(value, str) or len(value) > 128
                    or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                errors[key] = "Up to 128 characters, no control characters."
            else:
                clean[key] = value

    merged = {**current, **clean}
    if ("onvif_user" in clean or "onvif_password" in clean) \
            and merged.get("onvif_user") and not merged.get("onvif_password") and "onvif_password" not in errors:
        errors["onvif_password"] = "Set a password when a username is set, or clear the username."
    port_keys = {"rtsp_port", "stream_base_port", "onvif_base_port"}
    if port_keys & set(clean) and not any(k in errors for k in port_keys):
        try:
            stream, onvif, rtsp = (int(merged[k]) for k in ("stream_base_port", "onvif_base_port", "rtsp_port"))
        except (KeyError, ValueError, TypeError):
            pass
        else:
            if abs(stream - onvif) < span:
                errors["onvif_base_port"] = f"Keep the relay ports and ONVIF ports at least {span} apart."
            for taken in (HLS_PORT, WEBRTC_PORT, 8890):
                if rtsp == taken:
                    errors["rtsp_port"] = f"Port {taken} is used by MediaMTX for HLS, WebRTC or SRT."
            for base in (stream, onvif):
                if base <= rtsp < base + span:
                    errors["rtsp_port"] = "This port falls inside the relay or ONVIF port range."
    return clean, errors


def write_config(path: str, updates: dict) -> None:
    """Merge `updates` into the JSON config file, keeping any other keys. Written in place, so a file
    owned by the service user inside a root-owned folder keeps its owner and mode."""
    existing: dict = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            existing = json.load(fh)
        if not isinstance(existing, dict):
            raise ValueError("not a JSON object")
    except FileNotFoundError:
        pass
    except ValueError as exc:
        raise ValueError(f"{path} is not valid JSON ({exc}). Fix it by hand first.") from exc
    existing.update(updates)
    data = json.dumps(existing, indent=2) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


# ----------------------------------------------------------------------------
# Talking to systemd (read-only) and building the page state
# ----------------------------------------------------------------------------


def default_run(args: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "command not found"
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


@dataclass
class Context:
    config_path: str
    load_config: Callable[[], dict]
    detect_host: Callable[[], str]
    run: Callable[..., tuple[int, str]] = default_run


def unit_status(run: Callable[..., tuple[int, str]], unit: str) -> str:
    code, out = run(["systemctl", "is-active", unit])
    if code == 127:
        return "unavailable"
    first = out.strip().splitlines()[0] if out.strip() else "unknown"
    return first if re.fullmatch(r"[a-z-]{1,20}", first) else "unknown"


def read_cameras(cfg: dict) -> tuple[list[dict], str | None]:
    path = Path(cfg["state_dir"]) / "cameras.json"
    try:
        rows = json.loads(path.read_text("utf-8")).get("cameras", [])
    except FileNotFoundError:
        return [], "No camera list yet. Run the login command first."
    except (OSError, ValueError) as exc:
        return [], f"Cannot read the camera list: {exc}"
    rows = [r for r in rows if isinstance(r, dict) and r.get("slug")]
    rows.sort(key=lambda c: c["slug"])
    return rows, (None if rows else "The camera list is empty. Run the login command again.")


def build_state(ctx: Context) -> dict:
    cfg = ctx.load_config()
    detected = ctx.detect_host()
    host = cfg.get("rtsp_host") or detected
    onvif_host = cfg.get("advertise_host") or detected
    cameras, camera_error = read_cameras(cfg)
    rows = []
    for i, cam in enumerate(cameras):
        slug = str(cam["slug"])
        rows.append({
            "slug": slug,
            "name": cam.get("name") or slug,
            "urls": {
                "RTSP": f"rtsp://{host}:{cfg['rtsp_port']}/{slug}",
                "HLS": f"http://{host}:{HLS_PORT}/{slug}/",
                "WebRTC": f"http://{host}:{WEBRTC_PORT}/{slug}/",
                "ONVIF": f"http://{onvif_host}:{int(cfg['onvif_base_port']) + i}/onvif/device_service",
            },
        })
    auth = Path(cfg["state_dir"]) / "secrets" / "blink-auth.json"
    try:
        saved_login = time.strftime("%Y-%m-%d %H:%M", time.localtime(auth.stat().st_mtime))
    except OSError:
        saved_login = None
    settings = {k: cfg.get(k, "") for k in EDITABLE if k != "onvif_password"}
    settings["onvif_password_set"] = bool(cfg.get("onvif_password"))
    auto_apply = unit_status(ctx.run, APPLY_PATH_UNIT)
    return {
        "settings": settings,
        "detected_host": detected,
        "cameras": rows,
        "camera_error": camera_error,
        "services": {name: unit_status(ctx.run, f"{name}.service") for name in SERVICES},
        "saved_login": saved_login,
        "auto_apply": auto_apply == "active",
        "apply_command": (f"sudo python3 /opt/blink-bridge/blink_bridge.py -c {ctx.config_path} mediamtx "
                          "-o /etc/blink-bridge/mediamtx.yml && sudo systemctl restart "
                          "blink-bridge mediamtx blink-bridge-onvif"),
        "limits": {k: list(v) for k, v in INT_FIELDS.items()},
    }


# ----------------------------------------------------------------------------
# The HTTP server
# ----------------------------------------------------------------------------


@dataclass
class Session:
    csrf: str
    expires: float


@dataclass
class Failures:
    count: int = 0
    locked_until: float = 0.0


@dataclass
class App:
    ctx: Context
    sessions: dict[str, Session] = field(default_factory=dict)
    failures: dict[str, Failures] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def new_session(self) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        session = Session(csrf=secrets.token_urlsafe(24), expires=time.time() + SESSION_TTL)
        with self.lock:
            now = time.time()
            for key in [k for k, s in self.sessions.items() if s.expires < now]:
                del self.sessions[key]
            self.sessions[token] = session
        return token, session

    def get_session(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self.lock:
            session = self.sessions.get(token)
            if session and session.expires < time.time():
                del self.sessions[token]
                return None
            return session

    def drop_session(self, token: str | None) -> None:
        with self.lock:
            self.sessions.pop(token or "", None)

    def locked_for(self, ip: str) -> int:
        with self.lock:
            record = self.failures.get(ip)
            return max(0, int(record.locked_until - time.time()) + 1) if record and record.locked_until > time.time() else 0

    def record_failure(self, ip: str) -> None:
        with self.lock:
            record = self.failures.setdefault(ip, Failures())
            record.count += 1
            if record.count >= 5:
                record.locked_until = time.time() + min(900, 60 * 2 ** (record.count - 5))

    def record_success(self, ip: str) -> None:
        with self.lock:
            self.failures.pop(ip, None)


CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "blink-bridge-webui"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("%s - %s", self.client_address[0], fmt % args)

        # -- helpers ---------------------------------------------------------
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, payload: dict, extra: dict | None = None) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", extra)

        def _token(self) -> str | None:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return cookie["bb_session"].value if "bb_session" in cookie else None

        def _session(self) -> Session | None:
            return app.get_session(self._token())

        def _body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if not 0 < length <= MAX_BODY:
                return None
            if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
                return None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return None
            return data if isinstance(data, dict) else None

        def _authed_post(self) -> tuple[Session, dict] | None:
            """Check the session and CSRF token, then return the JSON body (else send the error)."""
            session = self._session()
            if not session:
                self._json(401, {"error": "Please sign in again."})
                return None
            given = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(given.encode(), session.csrf.encode()):
                self._json(403, {"error": "Bad security token. Reload the page."})
                return None
            body = self._body()
            if body is None:
                self._json(400, {"error": "Send a JSON object."})
                return None
            return session, body

        # -- routes ----------------------------------------------------------
        def do_GET(self) -> None:
            url = urlparse(self.path)
            if url.path == "/":
                self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
            elif url.path == "/app.css":
                self._send(200, APP_CSS.encode(), "text/css; charset=utf-8")
            elif url.path == "/app.js":
                self._send(200, APP_JS.encode(), "application/javascript; charset=utf-8")
            elif url.path == "/api/session":
                session = self._session()
                self._json(200, {"authenticated": bool(session), "csrf": session.csrf if session else ""})
            elif url.path == "/api/state":
                if not self._session():
                    return self._json(401, {"error": "Please sign in."})
                self._json(200, build_state(app.ctx))
            elif url.path == "/api/logs":
                if not self._session():
                    return self._json(401, {"error": "Please sign in."})
                query = parse_qs(url.query)
                unit = (query.get("unit") or [""])[0]
                if unit not in SERVICES:
                    return self._json(400, {"error": "Unknown service."})
                try:
                    lines = max(10, min(300, int((query.get("lines") or ["80"])[0])))
                except ValueError:
                    lines = 80
                code, out = app.ctx.run(["journalctl", "-u", f"{unit}.service", "-n", str(lines),
                                         "--no-pager", "-o", "short-iso"], 10)
                if code == 127:
                    out = "journalctl is not available on this machine."
                elif code != 0 and not out.strip():
                    out = "No log output. The web UI user may need to be in the systemd-journal group."
                self._json(200, {"unit": unit, "text": out[-60000:]})
            else:
                self._json(404, {"error": "Not found."})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            ip = self.client_address[0]
            if path == "/api/login":
                wait = app.locked_for(ip)
                if wait:
                    return self._json(429, {"error": f"Too many attempts. Try again in {wait} seconds."},
                                      {"Retry-After": str(wait)})
                body = self._body()
                password = body.get("password") if body else None
                stored = str(app.ctx.load_config().get("webui_password_hash") or "")
                if isinstance(password, str) and password and verify_password(password, stored):
                    app.record_success(ip)
                    token, session = app.new_session()
                    cookie = f"bb_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"
                    return self._json(200, {"ok": True, "csrf": session.csrf}, {"Set-Cookie": cookie})
                app.record_failure(ip)
                time.sleep(0.5)
                return self._json(401, {"error": "Wrong password."})
            if path == "/api/logout":
                checked = self._authed_post()
                if checked:
                    app.drop_session(self._token())
                    self._json(200, {"ok": True},
                               {"Set-Cookie": "bb_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
                return
            if path == "/api/config":
                checked = self._authed_post()
                if not checked:
                    return
                _, body = checked
                current = app.ctx.load_config()
                clean, errors = validate_updates(body, current, len(read_cameras(current)[0]))
                if errors:
                    return self._json(400, {"ok": False, "errors": errors})
                if not clean:
                    return self._json(200, {"ok": True, "changed": [], "state": build_state(app.ctx)})
                try:
                    write_config(app.ctx.config_path, clean)
                except (OSError, ValueError) as exc:
                    log.error("could not save %s: %s", app.ctx.config_path, exc)
                    return self._json(500, {"ok": False, "errors": {"_": f"Could not save the config file: {exc}"}})
                log.info("settings changed: %s", ", ".join(sorted(k for k in clean if k != "onvif_password"))
                         + (" onvif_password" if "onvif_password" in clean else ""))
                self._json(200, {"ok": True, "changed": sorted(clean), "state": build_state(app.ctx)})
                return
            self._json(404, {"error": "Not found."})

    return Handler


def serve(ctx: Context, host: str, port: int) -> int:
    app = App(ctx)
    server = ThreadingHTTPServer((host, port), make_handler(app))
    log.info("web UI on http://%s:%d  (config: %s)", host, port, ctx.config_path)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


# ----------------------------------------------------------------------------
# The page (served as three fixed files; no inline script so the CSP can stay strict)
# ----------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>blink-bridge</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<header>
  <div class="wrap bar">
    <span class="brand"><span class="dot"></span>blink-bridge</span>
    <nav id="tabs" hidden>
      <button data-tab="overview" class="on">Overview</button>
      <button data-tab="cameras">Cameras</button>
      <button data-tab="settings">Settings</button>
      <button data-tab="logs">Logs</button>
      <button id="logout" class="ghost">Sign out</button>
    </nav>
  </div>
</header>
<main class="wrap">
  <section id="login" hidden>
    <form id="login-form" class="card narrow">
      <h1>Sign in</h1>
      <label>Password
        <input id="login-pw" type="password" autocomplete="current-password" required>
      </label>
      <p id="login-msg" class="msg"></p>
      <button class="primary" type="submit">Sign in</button>
    </form>
  </section>
  <section id="view-overview" class="view" hidden></section>
  <section id="view-cameras" class="view" hidden></section>
  <section id="view-settings" class="view" hidden></section>
  <section id="view-logs" class="view" hidden></section>
</main>
<script src="/app.js"></script>
</body>
</html>
"""

APP_CSS = r"""
:root { --bg:#0b0f14; --panel:#121820; --line:#223041; --text:#e6edf3; --muted:#93a1b1; --accent:#3ddc97;
        --accent2:#5cc8ff; --bad:#ff6b6b; --warn:#ffb454; --code:#0a0e13; }
@media (prefers-color-scheme: light) {
  :root { --bg:#f6f8fa; --panel:#fff; --line:#d5dde6; --text:#14202b; --muted:#55677a; --accent:#0a8f5c;
          --accent2:#0b6fb0; --bad:#c62828; --warn:#a45f00; --code:#eef2f6; }
}
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
code, pre, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.wrap { max-width: 980px; margin: 0 auto; padding: 0 18px; }
header { border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:5; }
.bar { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; min-height:54px; }
.brand { font-weight:700; display:flex; align-items:center; gap:10px; }
.dot { width:10px; height:10px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 4px color-mix(in srgb,var(--accent) 22%,transparent); }
nav { display:flex; gap:4px; flex-wrap:wrap; }
nav button { background:none; border:0; color:var(--muted); padding:8px 12px; border-radius:8px; cursor:pointer; font:inherit; }
nav button.on { color:var(--text); background:color-mix(in srgb,var(--accent) 16%,transparent); }
nav button:hover { color:var(--text); }
main { padding-top:24px; padding-bottom:60px; }
h1 { font-size:22px; margin:0 0 14px; } h2 { font-size:17px; margin:26px 0 10px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:18px; margin-bottom:14px; }
.narrow { max-width:380px; margin:60px auto; }
label { display:block; font-size:12px; text-transform:uppercase; letter-spacing:.7px; color:var(--muted); margin-bottom:14px; }
input[type=text], input[type=password], input[type=number] { display:block; width:100%; margin-top:6px; padding:10px 12px; border-radius:9px;
  border:1px solid var(--line); background:var(--code); color:var(--text); font:inherit; text-transform:none; letter-spacing:0; }
input:focus { outline:2px solid color-mix(in srgb,var(--accent) 60%,transparent); }
input.bad { border-color:var(--bad); }
.hint { display:block; text-transform:none; letter-spacing:0; font-size:12.5px; color:var(--muted); margin-top:4px; }
.err { display:block; text-transform:none; letter-spacing:0; font-size:13px; color:var(--bad); margin-top:4px; }
button.primary, button.small { border:1px solid var(--line); background:var(--panel); color:var(--text); border-radius:9px;
  padding:9px 16px; font:inherit; font-weight:600; cursor:pointer; }
button.primary { background:var(--accent); border-color:var(--accent); color:#04130c; }
button.small { padding:4px 10px; font-size:13px; font-weight:500; }
button.ghost { color:var(--muted); }
button:disabled { opacity:.55; cursor:default; }
.msg { min-height:1.4em; font-size:14px; color:var(--muted); }
.msg.ok { color:var(--accent); } .msg.bad { color:var(--bad); }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:12px; }
.pill { display:inline-block; font-size:12px; padding:2px 10px; border-radius:999px; border:1px solid var(--line); color:var(--muted); }
.pill.active { color:var(--accent); border-color:color-mix(in srgb,var(--accent) 50%,var(--line)); }
.pill.failed, .pill.inactive-bad { color:var(--bad); border-color:color-mix(in srgb,var(--bad) 50%,var(--line)); }
.row { display:flex; align-items:center; gap:10px; justify-content:space-between; padding:8px 0; border-top:1px solid var(--line); }
.row:first-of-type { border-top:0; }
.row .k { color:var(--muted); min-width:64px; font-size:13px; }
.row code { flex:1; overflow-wrap:anywhere; color:var(--accent); font-size:13px; }
.form-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:0 18px; }
.check { text-transform:none; letter-spacing:0; font-size:14px; color:var(--text); display:flex; align-items:center; gap:8px; }
pre.log { background:var(--code); border:1px solid var(--line); border-radius:10px; padding:12px; overflow:auto; max-height:520px;
  font-size:12.5px; line-height:1.5; white-space:pre-wrap; word-break:break-word; }
.notice { border:1px solid color-mix(in srgb,var(--warn) 50%,var(--line)); background:color-mix(in srgb,var(--warn) 8%,var(--panel));
  border-radius:10px; padding:12px 14px; font-size:14px; margin-bottom:14px; }
.tools { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-bottom:12px; }
select { padding:8px 10px; border-radius:9px; border:1px solid var(--line); background:var(--code); color:var(--text); font:inherit; }
[hidden] { display:none !important; }
"""

APP_JS = r"""
(function () {
  'use strict';
  var csrf = '', state = null, current = 'overview';
  var $ = function (id) { return document.getElementById(id); };

  function el(tag, props, kids) {
    var node = document.createElement(tag);
    Object.keys(props || {}).forEach(function (k) {
      if (k === 'text') node.textContent = props[k];
      else if (k === 'class') node.className = props[k];
      else if (k.slice(0, 2) === 'on') node.addEventListener(k.slice(2), props[k]);
      else node.setAttribute(k, props[k]);
    });
    (kids || []).forEach(function (kid) { if (kid) node.appendChild(typeof kid === 'string' ? document.createTextNode(kid) : kid); });
    return node;
  }

  function api(path, method, body) {
    var headers = { 'Accept': 'application/json' };
    var opts = { method: method || 'GET', credentials: 'same-origin', headers: headers };
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; headers['X-CSRF-Token'] = csrf; opts.body = JSON.stringify(body); }
    return fetch(path, opts).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (res.status === 401 && path !== '/api/login') { showLogin(''); }
        return { status: res.status, data: data };
      });
    });
  }

  function copy(text, button) {
    var done = function () { var old = button.textContent; button.textContent = 'Copied'; setTimeout(function () { button.textContent = old; }, 1200); };
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, function () {}); return; }
    var area = el('textarea', { style: 'position:fixed;left:-1000px' }); area.value = text; document.body.appendChild(area);
    area.select(); try { document.execCommand('copy'); done(); } catch (e) {} document.body.removeChild(area);
  }

  function showLogin(msg) {
    $('tabs').hidden = true;
    document.querySelectorAll('.view').forEach(function (v) { v.hidden = true; });
    $('login').hidden = false; $('login-msg').textContent = msg || ''; $('login-pw').focus();
  }

  function showTab(name) {
    current = name;
    $('login').hidden = true; $('tabs').hidden = false;
    document.querySelectorAll('#tabs button[data-tab]').forEach(function (b) { b.className = b.getAttribute('data-tab') === name ? 'on' : ''; });
    document.querySelectorAll('.view').forEach(function (v) { v.hidden = v.id !== 'view-' + name; });
    if (name === 'logs') renderLogs();
  }

  function load() {
    return api('/api/state').then(function (r) {
      if (r.status !== 200) return;
      state = r.data; renderOverview(); renderCameras(); renderSettings(); showTab(current);
    });
  }

  function pill(status) { return el('span', { 'class': 'pill ' + (status === 'active' ? 'active' : status === 'failed' ? 'failed' : ''), text: status }); }

  function renderOverview() {
    var v = $('view-overview'); v.textContent = '';
    v.appendChild(el('h1', { text: 'Overview' }));
    var svc = el('div', { 'class': 'card' }, [el('strong', { text: 'Services' })]);
    Object.keys(state.services).forEach(function (name) {
      svc.appendChild(el('div', { 'class': 'row' }, [el('span', { text: name }), pill(state.services[name])]));
    });
    v.appendChild(svc);
    var info = el('div', { 'class': 'card' }, [el('strong', { text: 'This machine' })]);
    [['Address', state.detected_host], ['Cameras', String(state.cameras.length)],
     ['Saved Blink login', state.saved_login || 'none found'],
     ['Auto-apply of settings', state.auto_apply ? 'on' : 'off']].forEach(function (p) {
      info.appendChild(el('div', { 'class': 'row' }, [el('span', { 'class': 'k', text: p[0] }), el('span', { text: p[1] })]));
    });
    v.appendChild(info);
    if (!state.saved_login) v.appendChild(el('div', { 'class': 'notice', text: 'No saved Blink login was found. Sign in to Blink from a terminal: run the login command from the README. The web UI cannot do the PIN step for you.' }));
    if (state.camera_error) v.appendChild(el('div', { 'class': 'notice', text: state.camera_error }));
  }

  function renderCameras() {
    var v = $('view-cameras'); v.textContent = '';
    v.appendChild(el('h1', { text: 'Cameras' }));
    if (!state.cameras.length) v.appendChild(el('p', { 'class': 'msg', text: state.camera_error || 'No cameras yet.' }));
    state.cameras.forEach(function (cam) {
      var card = el('div', { 'class': 'card' }, [el('strong', { text: cam.name }), el('span', { 'class': 'hint', text: 'URL name: ' + cam.slug })]);
      Object.keys(cam.urls).forEach(function (kind) {
        var btn = el('button', { 'class': 'small', text: 'Copy' }); btn.addEventListener('click', function () { copy(cam.urls[kind], btn); });
        card.appendChild(el('div', { 'class': 'row' }, [el('span', { 'class': 'k', text: kind }), el('code', { text: cam.urls[kind] }), btn]));
      });
      v.appendChild(card);
    });
    v.appendChild(el('p', { 'class': 'hint', text: 'A camera starts streaming only when something opens its address, and the first connection takes 10 to 20 seconds. Names come from the Blink app; after a rename or a new camera, run the login command again.' }));
  }

  var FIELDS = [
    ['Network', [
      ['rtsp_host', 'Server address for stream URLs', 'text', 'Empty = detect automatically'],
      ['advertise_host', 'Address shown to ONVIF clients', 'text', 'Empty = detect automatically'],
      ['rtsp_port', 'RTSP port', 'number', ''],
      ['stream_base_port', 'Internal relay port (first camera)', 'number', 'Local only. Each camera uses the next number.'],
      ['onvif_base_port', 'ONVIF port (first camera)', 'number', 'Each camera uses the next number.']]],
    ['Live view', [
      ['session_seconds', 'Maximum live view length (seconds)', 'number', '0 = no limit. Longer views use more battery.'],
      ['cooldown_seconds', 'Wait between live views (seconds)', 'number', '']]],
    ['ONVIF login', [
      ['onvif_user', 'Username', 'text', 'Empty = no login. Only do that on a trusted network.'],
      ['onvif_password', 'Password', 'password', '']]]
  ];

  function renderSettings() {
    var v = $('view-settings'); v.textContent = '';
    v.appendChild(el('h1', { text: 'Settings' }));
    var form = el('form', { id: 'settings-form' });
    var clearBox = null;
    FIELDS.forEach(function (group) {
      var card = el('div', { 'class': 'card' }, [el('strong', { text: group[0] })]);
      var grid = el('div', { 'class': 'form-grid' });
      group[1].forEach(function (f) {
        var input = el('input', { id: 'f-' + f[0], type: f[2], autocomplete: f[2] === 'password' ? 'new-password' : 'off', spellcheck: 'false' });
        if (f[0] === 'onvif_password') input.placeholder = state.settings.onvif_password_set ? 'Leave empty to keep the current password' : 'No password set';
        else input.value = state.settings[f[0]] === undefined ? '' : state.settings[f[0]];
        if (f[0] === 'rtsp_host' || f[0] === 'advertise_host') input.placeholder = state.detected_host + ' (detected)';
        var label = el('label', {}, [f[1], input]);
        if (f[3]) label.appendChild(el('span', { 'class': 'hint', text: f[3] }));
        label.appendChild(el('span', { 'class': 'err', id: 'e-' + f[0], hidden: '' }));
        grid.appendChild(label);
      });
      card.appendChild(grid);
      if (group[0] === 'ONVIF login' && state.settings.onvif_password_set) {
        clearBox = el('input', { type: 'checkbox', id: 'f-clear-pw' });
        card.appendChild(el('label', { 'class': 'check' }, [clearBox, 'Remove the saved ONVIF password']));
      }
      form.appendChild(card);
    });
    var msg = el('p', { 'class': 'msg', id: 'settings-msg' });
    var save = el('button', { 'class': 'primary', type: 'submit', text: 'Save' });
    form.appendChild(el('div', { 'class': 'tools' }, [save, msg]));
    form.addEventListener('submit', function (ev) { ev.preventDefault(); saveSettings(save, msg); });
    v.appendChild(form);
    v.appendChild(el('p', { 'class': 'hint', id: 'apply-note' }));
    updateApplyNote();
  }

  function updateApplyNote() {
    var note = $('apply-note'); if (!note) return; note.textContent = '';
    if (state.auto_apply) { note.textContent = 'Saved settings are applied automatically: MediaMTX is reconfigured and the services restart within a few seconds. A running live view will end.'; return; }
    note.appendChild(document.createTextNode('Auto-apply is not installed, so after saving, run this on the machine: '));
    note.appendChild(el('code', { text: state.apply_command }));
  }

  function saveSettings(button, msg) {
    var body = {};
    document.querySelectorAll('.err').forEach(function (e) { e.hidden = true; e.textContent = ''; });
    document.querySelectorAll('input.bad').forEach(function (i) { i.className = ''; });
    FIELDS.forEach(function (g) { g[1].forEach(function (f) {
      var raw = $('f-' + f[0]).value;
      if (f[0] === 'onvif_password') return;
      body[f[0]] = f[2] === 'number' ? (raw.trim() === '' ? raw : Number(raw)) : raw;
    }); });
    var pw = $('f-onvif_password').value, clear = $('f-clear-pw');
    if (clear && clear.checked) body.onvif_password = '';
    else if (pw) body.onvif_password = pw;
    button.disabled = true; msg.className = 'msg'; msg.textContent = 'Saving...';
    api('/api/config', 'POST', body).then(function (r) {
      button.disabled = false;
      if (r.status === 200 && r.data.ok) {
        state = r.data.state; var changed = r.data.changed.length;
        msg.className = 'msg ok'; msg.textContent = changed ? 'Saved. ' + (state.auto_apply ? 'Applying now.' : 'Run the command below to apply.') : 'Nothing changed.';
        renderOverview(); renderCameras(); renderSettings(); $('settings-msg').className = msg.className; $('settings-msg').textContent = msg.textContent;
        return;
      }
      var errors = (r.data && r.data.errors) || { _: (r.data && r.data.error) || 'Could not save.' };
      msg.className = 'msg bad'; msg.textContent = 'Not saved. Fix the marked fields.';
      Object.keys(errors).forEach(function (k) {
        var box = $('e-' + k), input = $('f-' + k);
        if (box) { box.textContent = errors[k]; box.hidden = false; if (input) input.className = 'bad'; }
        else msg.textContent = errors[k];
      });
    });
  }

  function renderLogs() {
    var v = $('view-logs');
    if (!v.getAttribute('data-ready')) {
      v.setAttribute('data-ready', '1');
      v.appendChild(el('h1', { text: 'Logs' }));
      var select = el('select', { id: 'log-unit' }, Object.keys(state.services).map(function (n) { return el('option', { value: n, text: n }); }));
      var refresh = el('button', { 'class': 'small', type: 'button', text: 'Refresh' });
      v.appendChild(el('div', { 'class': 'tools' }, [select, refresh]));
      v.appendChild(el('pre', { 'class': 'log', id: 'log-text', text: '' }));
      select.addEventListener('change', fetchLogs); refresh.addEventListener('click', fetchLogs);
    }
    fetchLogs();
  }

  function fetchLogs() {
    var unit = $('log-unit').value, box = $('log-text'); box.textContent = 'Loading...';
    api('/api/logs?unit=' + encodeURIComponent(unit) + '&lines=120').then(function (r) {
      box.textContent = r.status === 200 ? (r.data.text || '(empty)') : ((r.data && r.data.error) || 'Could not load the log.');
      box.scrollTop = box.scrollHeight;
    });
  }

  document.querySelectorAll('#tabs button[data-tab]').forEach(function (b) {
    b.addEventListener('click', function () { showTab(b.getAttribute('data-tab')); });
  });
  $('logout').addEventListener('click', function () { api('/api/logout', 'POST', {}).then(function () { showLogin('Signed out.'); }); });
  $('login-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var msg = $('login-msg'); msg.textContent = 'Checking...';
    api('/api/login', 'POST', { password: $('login-pw').value }).then(function (r) {
      if (r.status === 200) { csrf = r.data.csrf; $('login-pw').value = ''; msg.textContent = ''; load(); }
      else msg.textContent = (r.data && r.data.error) || 'Could not sign in.';
    });
  });

  api('/api/session').then(function (r) {
    if (r.data.authenticated) { csrf = r.data.csrf; load(); } else showLogin('');
  });
})();
"""
