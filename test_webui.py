"""Tests for the web UI. Run: python3 -m unittest -v test_webui"""
import http.client
import json
import os
import stat
import tempfile
import threading
import unittest

import blink_bridge as bb
import webui

PASSWORD = "correct horse battery"


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()

CAMERAS = [
    {"slug": "porch", "name": "Porch", "id": "1111111", "serial": "S1", "network_id": "3333333",
     "camera_type": "default", "product_type": "sedona", "firmware": "1"},
    {"slug": "laundry", "name": "Laundry", "id": "2222222", "serial": "S2", "network_id": "3333333",
     "camera_type": "default", "product_type": "sedona", "firmware": "1"},
]


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self):
        stored = webui.hash_password(PASSWORD, iterations=1000)
        self.assertTrue(stored.startswith("pbkdf2_sha256$1000$"))
        self.assertTrue(webui.verify_password(PASSWORD, stored))
        self.assertFalse(webui.verify_password("wrong", stored))
        self.assertNotIn(PASSWORD, stored)

    def test_bad_stored_values_never_verify(self):
        for stored in ("", "plain", "md5$1$aa$bb", "pbkdf2_sha256$1$aa$bb", "pbkdf2_sha256$999999999$aa$bb",
                       "pbkdf2_sha256$1000$zz$zz"):
            self.assertFalse(webui.verify_password("x", stored), stored)

    def test_refuses_to_start_without_a_password(self):
        self.assertIn("password", webui.startup_problem({"webui_password_hash": ""}))
        self.assertIsNone(webui.startup_problem({"webui_password_hash": webui.hash_password(PASSWORD, 1000)}))


class ValidationTests(unittest.TestCase):
    def test_good_values(self):
        clean, errors = webui.validate_updates({
            "rtsp_host": "192.168.1.50", "advertise_host": "", "session_seconds": "120", "cooldown_seconds": 5,
            "rtsp_port": 8554, "onvif_user": "nvr", "onvif_password": "s3cret"})
        self.assertEqual(errors, {})
        self.assertEqual(clean["session_seconds"], 120)
        self.assertEqual(clean["advertise_host"], "")

    def test_bad_values_are_named(self):
        _, errors = webui.validate_updates({
            "rtsp_port": 70000, "session_seconds": "abc", "cooldown_seconds": True, "rtsp_host": "bad host!",
            "onvif_user": "a b", "ffmpeg": "rm -rf /", "webui_password_hash": "x"})
        self.assertEqual(set(errors), {"rtsp_port", "session_seconds", "cooldown_seconds", "rtsp_host",
                                       "onvif_user", "ffmpeg", "webui_password_hash"})

    def test_username_needs_a_password(self):
        _, errors = webui.validate_updates({"onvif_user": "nvr"}, {"onvif_password": ""})
        self.assertIn("onvif_password", errors)
        _, errors = webui.validate_updates({"onvif_user": "nvr"}, {"onvif_password": "already set"})
        self.assertEqual(errors, {})
        _, errors = webui.validate_updates({"onvif_password": "x\nnewline"})
        self.assertIn("onvif_password", errors)

    def test_default_ports_are_accepted_together(self):
        defaults = {"stream_base_port": 8100, "onvif_base_port": 8081, "rtsp_port": 8554}
        _, errors = webui.validate_updates(dict(defaults), defaults)
        self.assertEqual(errors, {})
        _, errors = webui.validate_updates({"rtsp_port": 8554}, defaults)
        self.assertEqual(errors, {})

    def test_port_ranges_may_not_overlap(self):
        _, errors = webui.validate_updates({"onvif_base_port": 8110}, {"stream_base_port": 8100, "rtsp_port": 8554,
                                                                      "onvif_base_port": 8081})
        self.assertIn("onvif_base_port", errors)
        _, errors = webui.validate_updates({"rtsp_port": 8888}, {"stream_base_port": 8100, "onvif_base_port": 8081,
                                                                "rtsp_port": 8554})
        self.assertIn("rtsp_port", errors)


class WriteConfigTests(unittest.TestCase):
    def test_merges_and_keeps_other_keys_and_mode(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            with open(path, "w") as fh:
                json.dump({"state_dir": "/x", "ffmpeg": "/usr/bin/ffmpeg", "session_seconds": 60}, fh)
            os.chmod(path, 0o600)
            webui.write_config(path, {"session_seconds": 90})
            data = jload(path)
            self.assertEqual(data, {"state_dir": "/x", "ffmpeg": "/usr/bin/ffmpeg", "session_seconds": 90})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_creates_file_and_rejects_broken_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            webui.write_config(path, {"a": 1})
            self.assertEqual(jload(path), {"a": 1})
            with open(path, "w") as fh:
                fh.write("{broken")
            with self.assertRaises(ValueError):
                webui.write_config(path, {"a": 2})
            self.assertEqual(read(path), "{broken")   # the broken file is left alone


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.config_path = os.path.join(d, "config.json")
        os.makedirs(os.path.join(d, "secrets"))
        with open(os.path.join(d, "secrets", "blink-auth.json"), "w") as fh:
            fh.write("{}")
        bb.save_cameras({"state_dir": d}, CAMERAS)
        webui.write_config(self.config_path, {
            "state_dir": d, "onvif_user": "nvr", "onvif_password": "TOPSECRET-ONVIF",
            "webui_password_hash": webui.hash_password(PASSWORD, 1000)})
        self.calls = []

        def fake_run(args, timeout=8):
            self.calls.append(args)
            if args[0] == "systemctl":
                return (0, "active\n") if args[-1] != "blink-bridge-onvif.service" else (3, "inactive\n")
            if args[0] == "journalctl":
                return 0, "2026-12-03T10:00:00 server python[1]: ready\n"
            return 127, ""

        ctx = webui.Context(config_path=self.config_path,
                            load_config=lambda: bb.load_config(self.config_path),
                            detect_host=lambda: "10.9.8.7", run=fake_run)
        self.app = webui.App(ctx)
        self.server = webui.ThreadingHTTPServer(("127.0.0.1", 0), webui.make_handler(self.app))
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.tmp.cleanup)

    def call(self, method, path, body=None, cookie=None, csrf=None, ctype="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body)
            headers["Content-Type"] = ctype
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-CSRF-Token"] = csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode()
        out = (resp.status, dict(resp.getheaders()), raw)
        conn.close()
        return out

    def login(self):
        status, headers, raw = self.call("POST", "/api/login", {"password": PASSWORD})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";")[0]
        return cookie, json.loads(raw)["csrf"], headers["Set-Cookie"]

    def test_pages_are_served_with_a_strict_policy(self):
        status, headers, raw = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("<script>", raw)      # no inline script
        self.assertEqual(self.call("GET", "/app.js")[0], 200)
        self.assertEqual(self.call("GET", "/app.css")[0], 200)
        self.assertEqual(self.call("GET", "/nope")[0], 404)

    def test_api_needs_a_login(self):
        self.assertEqual(self.call("GET", "/api/state")[0], 401)
        self.assertEqual(self.call("GET", "/api/logs?unit=mediamtx")[0], 401)
        self.assertEqual(self.call("POST", "/api/config", {"session_seconds": 5})[0], 401)

    def test_wrong_password_then_right_password(self):
        status, _, _ = self.call("POST", "/api/login", {"password": "nope"})
        self.assertEqual(status, 401)
        _, _, set_cookie = self.login()
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)

    def test_lockout_after_repeated_failures(self):
        for _ in range(5):
            self.assertEqual(self.call("POST", "/api/login", {"password": "nope"})[0], 401)
        status, headers, _ = self.call("POST", "/api/login", {"password": PASSWORD})   # even the right one waits
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)

    def test_state_shows_urls_and_never_a_secret(self):
        cookie, _, _ = self.login()
        status, _, raw = self.call("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        state = json.loads(raw)
        self.assertEqual([c["slug"] for c in state["cameras"]], ["laundry", "porch"])   # sorted
        laundry = state["cameras"][0]["urls"]
        self.assertEqual(laundry["RTSP"], "rtsp://10.9.8.7:8554/laundry")
        self.assertEqual(laundry["HLS"], "http://10.9.8.7:8888/laundry/")
        self.assertEqual(state["cameras"][1]["urls"]["ONVIF"], "http://10.9.8.7:8082/onvif/device_service")
        self.assertTrue(state["settings"]["onvif_password_set"])
        self.assertEqual(state["services"]["blink-bridge"], "active")
        self.assertEqual(state["services"]["blink-bridge-onvif"], "inactive")
        self.assertIsNotNone(state["saved_login"])
        for secret in ("TOPSECRET-ONVIF", "pbkdf2", PASSWORD):
            self.assertNotIn(secret, raw)

    def test_saving_needs_the_csrf_token(self):
        cookie, csrf, _ = self.login()
        self.assertEqual(self.call("POST", "/api/config", {"session_seconds": 99}, cookie=cookie)[0], 403)
        self.assertEqual(self.call("POST", "/api/config", {"session_seconds": 99}, cookie=cookie, csrf="wrong")[0], 403)
        self.assertEqual(self.call("POST", "/api/config", {"session_seconds": 99}, cookie=cookie, csrf=csrf,
                                   ctype="text/plain")[0], 400)
        self.assertNotIn("session_seconds", jload(self.config_path))

    def test_save_changes_the_file_and_keeps_the_rest(self):
        cookie, csrf, _ = self.login()
        status, _, raw = self.call("POST", "/api/config",
                                   {"session_seconds": 120, "rtsp_host": "10.1.1.1", "onvif_password": "new-secret"},
                                   cookie=cookie, csrf=csrf)
        self.assertEqual(status, 200)
        reply = json.loads(raw)
        self.assertEqual(reply["changed"], ["onvif_password", "rtsp_host", "session_seconds"])
        saved = jload(self.config_path)
        self.assertEqual(saved["session_seconds"], 120)
        self.assertEqual(saved["rtsp_host"], "10.1.1.1")
        self.assertEqual(saved["onvif_password"], "new-secret")
        self.assertEqual(saved["onvif_user"], "nvr")
        self.assertTrue(saved["webui_password_hash"].startswith("pbkdf2_sha256$"))
        self.assertEqual(reply["state"]["cameras"][0]["urls"]["RTSP"], "rtsp://10.1.1.1:8554/laundry")
        self.assertNotIn("new-secret", raw)

    def test_bad_values_are_refused_and_nothing_is_written(self):
        cookie, csrf, _ = self.login()
        before = read(self.config_path)
        status, _, raw = self.call("POST", "/api/config", {"rtsp_port": 99999, "ffmpeg": "x"}, cookie=cookie, csrf=csrf)
        self.assertEqual(status, 400)
        self.assertEqual(set(json.loads(raw)["errors"]), {"rtsp_port", "ffmpeg"})
        self.assertEqual(read(self.config_path), before)

    def test_logs_only_for_known_services(self):
        cookie, _, _ = self.login()
        status, _, raw = self.call("GET", "/api/logs?unit=mediamtx&lines=5", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("ready", json.loads(raw)["text"])
        journal = [c for c in self.calls if c[0] == "journalctl"][-1]
        self.assertEqual(journal[:3], ["journalctl", "-u", "mediamtx.service"])
        self.assertEqual(self.call("GET", "/api/logs?unit=ssh;rm", cookie=cookie)[0], 400)
        self.assertEqual(self.call("GET", "/api/logs?unit=../../etc/passwd", cookie=cookie)[0], 400)

    def test_logout_ends_the_session(self):
        cookie, csrf, _ = self.login()
        self.assertEqual(self.call("POST", "/api/logout", {}, cookie=cookie, csrf=csrf)[0], 200)
        self.assertEqual(self.call("GET", "/api/state", cookie=cookie)[0], 401)

    def test_oversized_body_is_refused(self):
        status, _, _ = self.call("POST", "/api/login", {"password": "x" * 40000})
        self.assertEqual(status, 401)    # refused as unreadable, so it counts as a failed login, not a crash


if __name__ == "__main__":
    unittest.main()
