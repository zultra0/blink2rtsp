# blink-bridge

Blink cameras as **RTSP** (plus HLS / WebRTC / SRT) and **ONVIF** streams for NVRs, Frigate, VLC and the like.
It talks to Blink directly. There is **no separate Blink Live View Proxy**, no proxy token and no HTTP API.

```
Blink cloud --(TLS)--> blink_bridge.py serve --(127.0.0.1 MPEG-TS)--> ffmpeg --> MediaMTX :8554 --> NVR / VLC / Frigate
                                                                  blink_bridge.py onvif ---------> NVR discovery
```

* `serve` owns the one Blink login, and starts a live view only when MediaMTX asks for a camera.
* `onvif` presents each camera as an ONVIF device whose stream address is the RTSP URL.
* The Blink login and live-view code in `blink_core/` is third-party, MIT-licensed code (source and licence in `NOTICE.md`).
  It uses Blink's unofficial protocol, which can change at any time.

## What was and was not tested

**Tested on a Raspberry Pi 4 (Ubuntu 24.04):** a real Blink login with 2FA, camera discovery, a real live view of one camera
(Porch) viewed over RTSP in VLC and over HLS in a browser, with MediaMTX and ffmpeg doing the publishing. The unit tests
cover the camera cache, the MediaMTX config, the live-view relay (client delivery, session limit, one view per camera,
cooldown, Blink failure), ONVIF SOAP replies and digest auth, WS-Discovery replies, host auto-detection, and the web UI
(login, rate limiting, settings validation and saving).

**Not tested yet:** ONVIF with a real NVR, WebRTC and SRT output, more than one camera streaming at once, and long-running
use (battery drain, many sessions in a row). Treat it as early software.

> **Disclaimer:** This project is not affiliated with or endorsed by Blink or Amazon. It uses Blink's unofficial,
> undocumented protocol, which can change or break without notice, and using it may conflict with Blink's terms of service.
> Use it at your own risk. Never publish your Blink password or saved session files.

## Install (Debian / Ubuntu / Raspberry Pi OS)

```bash
sudo apt install -y python3-venv ffmpeg
sudo useradd --system --home /var/lib/blink-bridge --shell /usr/sbin/nologin blink-bridge
sudo install -d -o blink-bridge -g blink-bridge -m 750 /var/lib/blink-bridge
sudo mkdir -p /opt/blink-bridge /etc/blink-bridge
sudo cp -r blink_bridge.py onvif_bridge.py webui.py blink_core LICENSE LICENSE-blink-live-view-proxy NOTICE.md /opt/blink-bridge/
sudo chmod -R a+rX /opt/blink-bridge
sudo python3 -m venv /opt/blink-bridge/.venv
sudo /opt/blink-bridge/.venv/bin/pip install aiohttp "blinkpy==0.25.9" certifi
sudo cp config.example.json /etc/blink-bridge/config.json && sudo nano /etc/blink-bridge/config.json
```

Install MediaMTX: download the Linux build for your CPU from the [MediaMTX releases](https://github.com/bluenviron/mediamtx/releases)
(for a 64-bit Raspberry Pi: `mediamtx_<version>_linux_arm64.tar.gz`), extract it, and put the `mediamtx` binary at
`/usr/local/bin/mediamtx`.

### 1. Log in once (password is typed hidden, PIN when asked)

```bash
sudo -u blink-bridge /opt/blink-bridge/.venv/bin/python /opt/blink-bridge/blink_bridge.py -c /etc/blink-bridge/config.json login
```

Blink sends a PIN. Enter the newest one, and run this only once per attempt (each attempt invalidates older PINs).
This writes the saved session (`/var/lib/blink-bridge/secrets/blink-auth.json`, mode 600) and the camera list.

### 2. Generate the MediaMTX config and start everything

```bash
sudo python3 /opt/blink-bridge/blink_bridge.py -c /etc/blink-bridge/config.json mediamtx -o /etc/blink-bridge/mediamtx.yml
sudo cp blink-bridge.service blink-bridge-onvif.service mediamtx.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now blink-bridge mediamtx blink-bridge-onvif
```

Re-run step 2's first command and restart the services after any later `login` that changes the camera list.

### 3. Find your stream URLs and try one

```bash
sudo python3 /opt/blink-bridge/blink_bridge.py -c /etc/blink-bridge/config.json list
```

This prints the RTSP, HLS, WebRTC and ONVIF address of every camera, using this machine's own LAN IP (auto-detected;
set `rtsp_host` in `config.json` only if you need to override it). Camera names come from the Blink app, so a camera
called "Back Yard" gets its own URL name. Then open one:

```bash
ffplay rtsp://<server-ip>:8554/porch      # first connection takes 5-20 s while Blink wakes the camera
sudo journalctl -u blink-bridge -f
```

ONVIF: camera N is on port `8081 + N` (`list` prints them). NVRs with discovery will find them; otherwise add by IP and
port with the ONVIF user and password from your config.

## Web UI (optional)

A settings page you open in a browser: service status, every camera's stream URLs with copy buttons, recent logs,
and the settings you would otherwise edit in `config.json` (server address, ports, live view length, ONVIF login).
It uses only the Python standard library, so nothing extra to install.

```bash
# 1. Set the page's password (stored hashed in config.json). The page will not start without one.
sudo /opt/blink-bridge/.venv/bin/python /opt/blink-bridge/blink_bridge.py -c /etc/blink-bridge/config.json webui-password

# 2. Let the page's service user save the config file, and let the services read everything
sudo chown blink-bridge:blink-bridge /etc/blink-bridge/config.json
sudo chmod 640 /etc/blink-bridge/config.json
sudo chmod -R a+rX /opt/blink-bridge

# 3. Install the page, plus the small root-owned "apply" units that regenerate mediamtx.yml and restart
#    the services whenever the config changes (the page itself never gets root rights)
sudo cp blink-bridge-webui.service blink-bridge-apply.service blink-bridge-apply.path /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now blink-bridge-webui blink-bridge-apply.path
```

Open `http://<server-ip>:8095/` and sign in. If you skip the apply units, the page still saves, and it shows the one
command to run to apply the change.

* **What it can change:** only the settings listed on the Settings tab, each validated. It cannot edit the ffmpeg path
  or any other command, and it never shows or stores your Blink password or saved session.
* **What it cannot do:** the Blink login (it needs a PIN typed in a terminal), and renaming or adding cameras. Run `login` for those.
* **Security:** it is plain HTTP, so only use it on a trusted network, and do not forward its port to the internet. A
  password is required, logins are rate-limited, and sessions use a strict cookie plus a per-session token on every change.
  To reach it from outside, put it behind HTTPS (for example Caddy) or an SSH tunnel. To keep it off the network, set
  `"webui_host": "127.0.0.1"` in `config.json`. Saving settings restarts the services, which ends any live view.
* **Not tested on real hardware yet:** the page, the validation and the config saving are covered by tests and were
  checked in a real browser, but the systemd apply units have not been run on a real Pi.

## If the login stops working

`serve` exits with "Blink session expired" and systemd retries every two minutes. Run the `login` command again, then
`sudo systemctl restart blink-bridge`. It never waits for a PIN on its own.

## Limits you must plan for

* **Battery cameras cannot record 24/7.** Each connection wakes the camera and uses Blink live-view quota. Use
  motion-triggered or on-demand recording in your NVR.
* **Sessions are capped.** `session_seconds` (default 60) ends each live view; raise it if you want longer clips, and expect
  the NVR to reconnect. `cooldown_seconds` (default 5) spaces out reconnects.
* **One live view per camera at a time.** A second client is refused while one is running.
* **No ONVIF events, PTZ, snapshots, clips or Home Assistant integration.** If you still use the Blink Live View Proxy
  Home Assistant integration, keep the proxy running for that. This tool does not replace it. Two programs logged in to
  the same Blink account will compete for the same cameras' live-view sessions, so don't watch the same camera from both at once.
* **Security:** the relay ports (8100+) listen on 127.0.0.1 only. RTSP (8554) and ONVIF (8081+) are open to your LAN, so set
  `onvif_user` / `onvif_password` and firewall them to your NVR. Never forward them to the internet.
* **Unofficial:** it can stop working whenever Blink changes its protocol. For cameras you own only.

## Tests

```bash
python3 -m unittest -v test_blink_bridge     # one test needs PyYAML; the rest are standard library
```
