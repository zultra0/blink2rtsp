"""Tests for blink_bridge. Run: python3 -m unittest -v test_blink_bridge"""
import asyncio
import base64
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from xml.etree import ElementTree as ET

import blink_bridge as bb
import onvif_bridge as ob

CAMERAS = [
    {"slug": "porch", "name": "Porch", "id": "1111111", "serial": "SER-PORCH",
     "network_id": "3333333", "camera_type": "default", "product_type": "sedona", "firmware": "13.99"},
    {"slug": "backyard", "name": "Back Yard", "id": "2222222", "serial": "SER-BACK",
     "network_id": "3333333", "camera_type": "default", "product_type": "sedona", "firmware": "13.99"},
]

SORTED = sorted(CAMERAS, key=lambda c: c["slug"])  # same order load_cameras() returns


def make_cfg(state_dir):
    cfg = dict(bb.DEFAULTS)
    cfg.update(state_dir=state_dir, rtsp_host="192.168.1.10", advertise_host="127.0.0.1")
    return cfg


class CameraCacheTests(unittest.TestCase):
    def test_round_trip_sorted_and_trimmed(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            noisy = [dict(c, mpegts_url="/x", entity_id=None, ptt_supported=True) for c in CAMERAS]
            bb.save_cameras(cfg, noisy)
            loaded = bb.load_cameras(cfg)
            self.assertEqual([c["slug"] for c in loaded], ["backyard", "porch"])
            self.assertNotIn("mpegts_url", loaded[0])
            self.assertEqual(oct(os.stat(bb.cameras_file(cfg)).st_mode & 0o777), "0o644")

    def test_missing_file_tells_you_to_log_in(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit) as ctx:
                bb.load_cameras(make_cfg(d))
            self.assertIn("login", str(ctx.exception))

    def test_corrupt_file(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            with open(bb.cameras_file(cfg), "w") as fh:
                fh.write("{nope")
            with self.assertRaises(SystemExit):
                bb.load_cameras(cfg)


class MediaMtxTests(unittest.TestCase):
    def test_yaml_valid_and_points_at_loopback_relay(self):
        import yaml
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            bb.save_cameras(cfg, CAMERAS)
            text = bb.build_mediamtx_yaml(cfg, bb.load_cameras(cfg))
        doc = yaml.safe_load(text)
        self.assertEqual(set(doc["paths"]), {"porch", "backyard"})
        # sorted by slug: backyard = index 0, porch = index 1
        self.assertIn("tcp://127.0.0.1:8100", doc["paths"]["backyard"]["runOnDemand"])
        self.assertIn("tcp://127.0.0.1:8101", doc["paths"]["porch"]["runOnDemand"])
        self.assertIn("$RTSP_PORT/$MTX_PATH", doc["paths"]["porch"]["runOnDemand"])
        self.assertNotIn("token", text.lower())

    def test_main_list_and_mediamtx_commands(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            bb.save_cameras(cfg, CAMERAS)
            conf = os.path.join(d, "config.json")
            with open(conf, "w") as fh:
                json.dump({"state_dir": d, "rtsp_host": "192.168.1.10"}, fh)
            out = os.path.join(d, "m.yml")
            self.assertEqual(bb.main(["-c", conf, "list"]), 0)
            self.assertEqual(bb.main(["-c", conf, "mediamtx", "-o", out]), 0)
            self.assertTrue(os.path.getsize(out) > 100)


class HostDetectionTests(unittest.TestCase):
    def test_blank_host_is_auto_detected_in_list_output(self):
        import contextlib
        import io
        import ipaddress
        detected = bb.detect_host()
        ipaddress.IPv4Address(detected)  # must be a valid IPv4 address
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            cfg["rtsp_host"] = ""
            bb.save_cameras(cfg, CAMERAS)
            conf = os.path.join(d, "config.json")
            with open(conf, "w") as fh:
                json.dump({"state_dir": d}, fh)  # no host configured at all
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(bb.main(["-c", conf, "list"]), 0)
        text = buf.getvalue()
        self.assertIn(f"rtsp://{detected}:8554/porch", text)
        self.assertIn(f"http://{detected}:8888/backyard/", text)
        self.assertIn("auto-detected", text)


class CameraNameToUrlTests(unittest.TestCase):
    """The URL path of every stream is the camera's Blink name, lower-cased."""

    def test_names_become_url_paths_everywhere(self):
        import contextlib
        import io
        from blink_core.util import normalize_slug  # the rule used when cameras are discovered
        names = {"Laundry": "laundry", "Back Yard": "back_yard", "Front Door!": "front_door"}
        for name, slug in names.items():
            self.assertEqual(normalize_slug(name), slug)
        cams = [{"slug": normalize_slug(n), "name": n, "id": str(i), "serial": f"S{i}", "network_id": "3333333",
                 "camera_type": "default", "product_type": "sedona", "firmware": "1"}
                for i, n in enumerate(names)]
        with tempfile.TemporaryDirectory() as d:
            cfg = make_cfg(d)
            cfg["rtsp_host"] = "10.1.2.3"
            bb.save_cameras(cfg, cams)
            conf = os.path.join(d, "config.json")
            with open(conf, "w") as fh:
                json.dump({"state_dir": d, "rtsp_host": "10.1.2.3"}, fh)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                bb.main(["-c", conf, "list"])
            text = buf.getvalue()
            import yaml
            paths = set(yaml.safe_load(bb.build_mediamtx_yaml(cfg, bb.load_cameras(cfg)))["paths"])
        self.assertIn("rtsp://10.1.2.3:8554/laundry", text)
        self.assertIn("rtsp://10.1.2.3:8554/back_yard", text)
        self.assertIn("http://10.1.2.3:8888/front_door/", text)
        self.assertEqual(paths, {"laundry", "back_yard", "front_door"})
        virtual = ob.VirtualCamera(make_cfg("/tmp"), cams[0], 0, "10.1.2.3", "10.1.2.3")
        self.assertEqual(virtual.rtsp_url, "rtsp://10.1.2.3:8554/laundry")


# ---------------------------------------------------------------------------
# LiveViewRelay with a fake Blink broker
# ---------------------------------------------------------------------------

class FakeLiveView:
    """Stands in for the vendored LiveViewHandle: a local TCP server sending MPEG-TS-ish bytes."""

    def __init__(self, server, port):
        self.server, self.host, self.port = server, "127.0.0.1", port
        self.closed = False

    async def close(self):
        self.closed = True
        self.server.close()


class FakeBroker:
    def __init__(self, chunks=5, endless=False, fail=False):
        self.chunks, self.endless, self.fail = chunks, endless, fail
        self.started = []
        self.handles = []

    async def start_liveview(self, slug):
        if self.fail:
            raise RuntimeError("Blink refused the session")
        self.started.append(slug)

        async def serve(reader, writer):
            try:
                n = 0
                while self.endless or n < self.chunks:
                    writer.write(bytes([0x47]) + bytes(187) * 1)  # one 188-byte packet
                    await writer.drain()
                    n += 1
                    await asyncio.sleep(0.02)
            except ConnectionError:
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        handle = FakeLiveView(server, server.sockets[0].getsockname()[1])
        self.handles.append(handle)
        return handle


async def read_all(port, timeout=5):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    data = b""
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout)
            if not chunk:
                break
            data += chunk
    finally:
        writer.close()
    return data


def run(coro):
    return asyncio.run(coro)


class RelayTests(unittest.TestCase):
    def relay_cfg(self, **over):
        cfg = make_cfg("/tmp")
        cfg.update(stream_base_port=0, cooldown_seconds=0, session_seconds=0)
        cfg.update(over)
        return cfg

    def test_relay_delivers_blink_bytes_and_closes_the_session(self):
        async def go():
            broker = FakeBroker(chunks=5)
            relay = bb.LiveViewRelay(broker, self.relay_cfg(), SORTED)
            ports = await relay.start()
            data = await read_all(ports[1])  # porch
            await asyncio.sleep(0.1)
            await relay.stop()
            return broker, data
        broker, data = run(go())
        self.assertEqual(broker.started, ["porch"])
        self.assertEqual(len(data), 5 * 188)
        self.assertEqual(data[0], 0x47)
        self.assertTrue(broker.handles[0].closed)

    def test_session_limit_ends_an_endless_stream(self):
        async def go():
            broker = FakeBroker(endless=True)
            relay = bb.LiveViewRelay(broker, self.relay_cfg(session_seconds=0.4), SORTED)
            ports = await relay.start()
            t0 = time.monotonic()
            data = await read_all(ports[0])
            await asyncio.sleep(0.1)
            await relay.stop()
            return broker, data, time.monotonic() - t0
        broker, data, elapsed = run(go())
        self.assertGreater(len(data), 0)
        self.assertTrue(0.3 < elapsed < 2.0, elapsed)
        self.assertTrue(broker.handles[0].closed)

    def test_second_client_is_refused_while_a_live_view_runs(self):
        async def go():
            broker = FakeBroker(endless=True)
            relay = bb.LiveViewRelay(broker, self.relay_cfg(session_seconds=0.6), SORTED)
            ports = await relay.start()
            first = asyncio.create_task(read_all(ports[0]))
            await asyncio.sleep(0.2)
            second = await read_all(ports[0], timeout=2)
            await first
            await asyncio.sleep(0.1)
            await relay.stop()
            return broker, second
        broker, second = run(go())
        self.assertEqual(second, b"")
        self.assertEqual(len(broker.started), 1)

    def test_cooldown_delays_the_next_session(self):
        async def go():
            broker = FakeBroker(chunks=2)
            relay = bb.LiveViewRelay(broker, self.relay_cfg(cooldown_seconds=0.5), SORTED)
            ports = await relay.start()
            await read_all(ports[0])
            await asyncio.sleep(0.05)
            t0 = time.monotonic()
            await read_all(ports[0])
            await asyncio.sleep(0.05)
            await relay.stop()
            return time.monotonic() - t0
        self.assertGreater(run(go()), 0.35)

    def test_blink_failure_closes_the_client_and_relay_keeps_working(self):
        async def go():
            broker = FakeBroker(fail=True)
            relay = bb.LiveViewRelay(broker, self.relay_cfg(), SORTED)
            ports = await relay.start()
            first = await read_all(ports[0])
            broker.fail = False
            broker.chunks = 3
            second = await read_all(ports[0])
            await asyncio.sleep(0.1)
            await relay.stop()
            return first, second
        first, second = run(go())
        self.assertEqual(first, b"")
        self.assertEqual(len(second), 3 * 188)


# ---------------------------------------------------------------------------
# The vendored Blink code imports with its dependencies stubbed
# ---------------------------------------------------------------------------

class VendoredImportTests(unittest.TestCase):
    def test_blink_core_imports_and_core_config(self):
        names = ["aiohttp", "blinkpy", "blinkpy.api", "blinkpy.auth", "blinkpy.blinkpy", "blinkpy.livestream"]
        saved = {n: sys.modules.get(n) for n in names}
        saved.update({k: v for k, v in sys.modules.items() if k.startswith("blink_core")})
        try:
            for k in [k for k in sys.modules if k.startswith("blink_core")]:
                del sys.modules[k]
            aiohttp = types.ModuleType("aiohttp")
            aiohttp.ClientSession = type("ClientSession", (), {})
            aiohttp.TCPConnector = type("TCPConnector", (), {})
            blinkpy = types.ModuleType("blinkpy")
            blinkpy.api = types.ModuleType("blinkpy.api")
            auth = types.ModuleType("blinkpy.auth")
            auth.Auth = type("Auth", (), {})
            auth.BlinkTwoFARequiredError = type("BlinkTwoFARequiredError", (Exception,), {})
            bp = types.ModuleType("blinkpy.blinkpy")
            bp.Blink = type("Blink", (), {})
            ls = types.ModuleType("blinkpy.livestream")
            ls.BlinkLiveStream = type("BlinkLiveStream", (), {"__init__": lambda self, c, r: None})
            for n, m in [("aiohttp", aiohttp), ("blinkpy", blinkpy), ("blinkpy.api", blinkpy.api),
                         ("blinkpy.auth", auth), ("blinkpy.blinkpy", bp), ("blinkpy.livestream", ls)]:
                sys.modules[n] = m
            from blink_core import blink
            self.assertTrue(hasattr(blink, "BlinkClient"))
            self.assertTrue(hasattr(blink, "BlinkStreamBroker"))
            cfg = make_cfg("/var/lib/blink-bridge")
            core, base = bb.core_config(cfg)
            self.assertEqual(core["auth_file"], "/var/lib/blink-bridge/secrets/blink-auth.json")
            self.assertEqual(core["mpegts_session_seconds"], 60)
            self.assertEqual(str(base), "/var/lib/blink-bridge")
            client = blink.BlinkClient(core, base, None)
            self.assertEqual(str(client.auth_file), "/var/lib/blink-bridge/secrets/blink-auth.json")
        finally:
            for k in [k for k in sys.modules if k.startswith("blink_core")]:
                del sys.modules[k]
            for n, m in saved.items():
                if m is None:
                    sys.modules.pop(n, None)
                else:
                    sys.modules[n] = m


# ---------------------------------------------------------------------------
# ONVIF
# ---------------------------------------------------------------------------

def soap(action, ns="tds", header=""):
    uri = {"tds": "http://www.onvif.org/ver10/device/wsdl",
           "trt": "http://www.onvif.org/ver10/media/wsdl"}[ns]
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        f"<s:Header>{header}</s:Header>"
        f'<s:Body><{ns}:{action} xmlns:{ns}="{uri}"/></s:Body></s:Envelope>'
    ).encode()


def post(url, data):
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/soap+xml"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class OnvifTests(unittest.TestCase):
    def start_camera(self, cfg, index=0):
        cam = ob.VirtualCamera(cfg, sorted(CAMERAS, key=lambda c: c["slug"])[index], index,
                               "127.0.0.1", "192.168.1.10")
        server = ob.ThreadingHTTPServer(("127.0.0.1", 0), ob.make_handler(cam))
        cam.port = server.server_port
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return cam

    def cfg(self, **over):
        c = make_cfg("/tmp")
        c.update(over)
        return c

    def test_device_information(self):
        cam = self.start_camera(self.cfg(), 1)  # porch
        status, body = post(cam.device_url, soap("GetDeviceInformation"))
        self.assertEqual(status, 200)
        serial = ET.fromstring(body).find(".//{http://www.onvif.org/ver10/device/wsdl}SerialNumber")
        self.assertEqual(serial.text, "SER-PORCH")

    def test_stream_uri_points_at_rtsp(self):
        cam = self.start_camera(self.cfg(), 1)
        status, body = post(cam.media_url, soap("GetStreamUri", "trt"))
        self.assertEqual(status, 200)
        uri = ET.fromstring(body).find(".//{http://www.onvif.org/ver10/schema}Uri").text
        self.assertEqual(uri, "rtsp://192.168.1.10:8554/porch")

    def test_profiles_have_h264_and_resolution(self):
        cam = self.start_camera(self.cfg())
        status, body = post(cam.media_url, soap("GetProfiles", "trt"))
        self.assertEqual(status, 200)
        self.assertIn("<tt:Encoding>H264</tt:Encoding>", body)
        self.assertIn("<tt:Width>1280</tt:Width>", body)
        ET.fromstring(body)

    def test_every_supported_action_is_well_formed(self):
        cam = self.start_camera(self.cfg())
        for action, ns in [("GetSystemDateAndTime", "tds"), ("GetCapabilities", "tds"),
                           ("GetServices", "tds"), ("GetScopes", "tds"), ("GetDNS", "tds"),
                           ("GetNetworkInterfaces", "tds"), ("GetVideoSources", "trt"),
                           ("GetProfile", "trt"), ("GetVideoSourceConfigurations", "trt"),
                           ("GetVideoEncoderConfigurations", "trt"), ("GetServiceCapabilities", "trt")]:
            status, body = post(cam.device_url, soap(action, ns))
            self.assertEqual(status, 200, action)
            ET.fromstring(body)

    def test_unsupported_action_and_malformed_request(self):
        cam = self.start_camera(self.cfg())
        status, body = post(cam.device_url, soap("PtzContinuousMove"))
        self.assertEqual(status, 400)
        self.assertIn("ActionNotSupported", body)
        status, body = post(cam.device_url, b"not xml")
        self.assertEqual(status, 400)
        self.assertIn("InvalidArgVal", body)

    def test_scope_name_has_no_spaces(self):
        cam = self.start_camera(self.cfg(), 0)  # "Back Yard"
        self.assertIn("onvif://www.onvif.org/name/Back_Yard", cam.scopes())

    def digest_header(self, user, password, nonce=b"0123456789abcdef", created="2026-12-01T00:00:00Z"):
        digest = base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode()).digest()).decode()
        return (
            '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
            'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
            f"<wsse:UsernameToken><wsse:Username>{user}</wsse:Username>"
            f'<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{digest}</wsse:Password>'
            f"<wsse:Nonce>{base64.b64encode(nonce).decode()}</wsse:Nonce><wsu:Created>{created}</wsu:Created>"
            "</wsse:UsernameToken></wsse:Security>"
        )

    def test_auth_required_for_stream_uri_but_not_discovery_basics(self):
        cam = self.start_camera(self.cfg(onvif_user="nvr", onvif_password="s3cret"))
        self.assertEqual(post(cam.device_url, soap("GetSystemDateAndTime"))[0], 200)
        self.assertEqual(post(cam.device_url, soap("GetCapabilities"))[0], 200)
        status, body = post(cam.media_url, soap("GetStreamUri", "trt"))
        self.assertEqual(status, 400)
        self.assertIn("NotAuthorized", body)

    def test_auth_digest_accepted_and_wrong_password_rejected(self):
        cam = self.start_camera(self.cfg(onvif_user="nvr", onvif_password="s3cret"))
        good = soap("GetStreamUri", "trt", self.digest_header("nvr", "s3cret"))
        bad = soap("GetStreamUri", "trt", self.digest_header("nvr", "wrong"))
        self.assertEqual(post(cam.media_url, good)[0], 200)
        self.assertEqual(post(cam.media_url, bad)[0], 400)

    PROBE = (
        '<?xml version="1.0"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header>'
        "<w:MessageID>uuid:abc-123</w:MessageID>"
        "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>"
        "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"
    ).encode()

    def test_probe_is_recognised(self):
        self.assertEqual(ob.parse_probe(self.PROBE), "uuid:abc-123")
        self.assertIsNone(ob.parse_probe(b"garbage"))
        self.assertIsNone(ob.parse_probe(self.PROBE.replace(b"/Probe</w:Action>", b"/Hello</w:Action>")))

    def test_probe_matches_one_per_camera_with_stable_uuid(self):
        cfg = self.cfg()
        cams = sorted(CAMERAS, key=lambda c: c["slug"])
        virtual = [ob.VirtualCamera(cfg, c, i, "192.168.1.10", "192.168.1.10") for i, c in enumerate(cams)]
        replies = ob.build_probe_matches(virtual, "uuid:abc-123")
        self.assertEqual(len(replies), 2)
        text = replies[0].decode()
        self.assertIn("<a:RelatesTo>uuid:abc-123</a:RelatesTo>", text)
        self.assertIn("http://192.168.1.10:8081/onvif/device_service", text)
        ET.fromstring(replies[0])
        again = ob.VirtualCamera(cfg, cams[0], 0, "10.0.0.5", "10.0.0.5")
        self.assertEqual(again.endpoint_uuid, virtual[0].endpoint_uuid)
        self.assertNotEqual(virtual[0].endpoint_uuid, virtual[1].endpoint_uuid)


if __name__ == "__main__":
    unittest.main()
