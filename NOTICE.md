# Third-party code

Parts from `blink_core/` are from https://github.com/Teethree89/ha-blink-live-view-proxy
(MIT License, Copyright (c) 2026 Teethree89, commit f677cd04c7a4a46911a4a52a49296f8335568c95).
It supplies the Blink login, token refresh, 2FA handling and IMMI live-view session code.
The license text is in `LICENSE-blink-live-view-proxy`.

Files copied: blink.py, auth_flow.py, config.py, constants.py, tsguard.py, util.py, rtsp.py.
Only `blink.py` was edited: the import of the (not vendored) `clips` module is now optional.

Runtime dependencies of that code: aiohttp, blinkpy==0.25.9, certifi.
