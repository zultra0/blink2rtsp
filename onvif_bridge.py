"""ONVIF (Profile S subset) and WS-Discovery for blink-bridge.

Presents each Blink camera as a virtual ONVIF device whose stream URI is the
RTSP address served by MediaMTX. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import socket
import struct
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

log = logging.getLogger("blink-bridge")

# ----------------------------------------------------------------------------
# ONVIF (Profile S subset) - SOAP device + media services
# ----------------------------------------------------------------------------

NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "tds": "http://www.onvif.org/ver10/device/wsdl",
    "trt": "http://www.onvif.org/ver10/media/wsdl",
    "tt": "http://www.onvif.org/ver10/schema",
    "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
    "wsu": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
}

ENVELOPE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
    'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
    'xmlns:tt="http://www.onvif.org/ver10/schema">'
    "<s:Body>{body}</s:Body></s:Envelope>"
)

FAULT = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:ter="http://www.onvif.org/ver10/error">'
    "<s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value>"
    "<s:Subcode><s:Value>{code}</s:Value></s:Subcode></s:Code>"
    "<s:Reason><s:Text xml:lang=\"en\">{reason}</s:Text></s:Reason>"
    "</s:Fault></s:Body></s:Envelope>"
)


class VirtualCamera:
    """One Blink camera presented as one ONVIF device."""

    def __init__(self, cfg: dict, cam: dict, index: int, host: str, rtsp_host: str):
        self.cfg = cfg
        self.slug = cam["slug"]
        self.name = cam.get("name") or self.slug
        self.model = cam.get("product_type") or "Blink"
        self.firmware = str(cam.get("firmware") or "0")
        self.serial = str(cam.get("serial") or cam.get("id") or self.slug)
        self.port = int(cfg["onvif_base_port"]) + index
        self.host = host
        self.rtsp_url = f"rtsp://{rtsp_host}:{cfg['rtsp_port']}/{self.slug}"
        # Stable per-camera identity so NVRs keep recognising the device.
        self.endpoint_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "blink-bridge:" + self.serial))

    @property
    def device_url(self) -> str:
        return f"http://{self.host}:{self.port}/onvif/device_service"

    @property
    def media_url(self) -> str:
        return f"http://{self.host}:{self.port}/onvif/media_service"

    # -- SOAP responses -------------------------------------------------

    def _video_source(self) -> str:
        c = self.cfg
        return (
            '<tt:VideoSourceConfiguration token="vsrc_cfg">'
            f"<tt:Name>{escape(self.name)}</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:SourceToken>vsrc</tt:SourceToken>"
            f'<tt:Bounds x="0" y="0" width="{c["width"]}" height="{c["height"]}"/>'
            "</tt:VideoSourceConfiguration>"
        )

    def _video_encoder(self) -> str:
        c = self.cfg
        return (
            '<tt:VideoEncoderConfiguration token="venc_cfg">'
            f"<tt:Name>{escape(self.name)} H264</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:Encoding>H264</tt:Encoding>"
            f'<tt:Resolution><tt:Width>{c["width"]}</tt:Width><tt:Height>{c["height"]}</tt:Height></tt:Resolution>'
            "<tt:Quality>5</tt:Quality>"
            f'<tt:RateControl><tt:FrameRateLimit>{c["fps"]}</tt:FrameRateLimit>'
            f'<tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>{c["bitrate_kbps"]}</tt:BitrateLimit></tt:RateControl>'
            "<tt:H264><tt:GovLength>30</tt:GovLength><tt:H264Profile>High</tt:H264Profile></tt:H264>"
            '<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address>'
            "<tt:Port>0</tt:Port><tt:TTL>1</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>"
            "<tt:SessionTimeout>PT60S</tt:SessionTimeout>"
            "</tt:VideoEncoderConfiguration>"
        )

    def _profile(self) -> str:
        return (
            '<trt:Profiles token="profile_1" fixed="true">'
            f"<tt:Name>{escape(self.name)}</tt:Name>"
            f"{self._video_source()}{self._video_encoder()}"
            "</trt:Profiles>"
        )

    def handle(self, action: str) -> str | None:
        """Return the SOAP body for an ONVIF request, or None if unsupported."""
        now = datetime.now(timezone.utc)
        handlers = {
            "GetSystemDateAndTime": lambda: (
                "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
                "<tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>"
                "<tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone>"
                f"<tt:UTCDateTime><tt:Time><tt:Hour>{now.hour}</tt:Hour><tt:Minute>{now.minute}</tt:Minute>"
                f"<tt:Second>{now.second}</tt:Second></tt:Time><tt:Date><tt:Year>{now.year}</tt:Year>"
                f"<tt:Month>{now.month}</tt:Month><tt:Day>{now.day}</tt:Day></tt:Date></tt:UTCDateTime>"
                "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
            ),
            "GetDeviceInformation": lambda: (
                "<tds:GetDeviceInformationResponse>"
                "<tds:Manufacturer>Blink (via blink-bridge)</tds:Manufacturer>"
                f"<tds:Model>{escape(self.model)}</tds:Model>"
                f"<tds:FirmwareVersion>{escape(self.firmware)}</tds:FirmwareVersion>"
                f"<tds:SerialNumber>{escape(self.serial)}</tds:SerialNumber>"
                f"<tds:HardwareId>{escape(self.slug)}</tds:HardwareId>"
                "</tds:GetDeviceInformationResponse>"
            ),
            "GetCapabilities": lambda: (
                "<tds:GetCapabilitiesResponse><tds:Capabilities>"
                f"<tt:Device><tt:XAddr>{self.device_url}</tt:XAddr></tt:Device>"
                f"<tt:Media><tt:XAddr>{self.media_url}</tt:XAddr>"
                "<tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast>"
                "<tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>"
                "</tt:StreamingCapabilities></tt:Media>"
                "</tds:Capabilities></tds:GetCapabilitiesResponse>"
            ),
            "GetServices": lambda: (
                "<tds:GetServicesResponse>"
                "<tds:Service><tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace>"
                f"<tds:XAddr>{self.device_url}</tds:XAddr>"
                "<tds:Version><tt:Major>2</tt:Major><tt:Minor>5</tt:Minor></tds:Version></tds:Service>"
                "<tds:Service><tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>"
                f"<tds:XAddr>{self.media_url}</tds:XAddr>"
                "<tds:Version><tt:Major>2</tt:Major><tt:Minor>5</tt:Minor></tds:Version></tds:Service>"
                "</tds:GetServicesResponse>"
            ),
            "GetServiceCapabilities": lambda: (
                "<trt:GetServiceCapabilitiesResponse>"
                '<trt:Capabilities SnapshotUri="false" Rotation="false" VideoSourceMode="false" OSD="false">'
                '<trt:StreamingCapabilities RTPMulticast="false" RTP_TCP="true" RTP_RTSP_TCP="true"/>'
                "</trt:Capabilities></trt:GetServiceCapabilitiesResponse>"
            ),
            "GetScopes": lambda: (
                "<tds:GetScopesResponse>"
                + "".join(
                    f"<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>{s}</tt:ScopeItem></tds:Scopes>"
                    for s in self.scopes()
                )
                + "</tds:GetScopesResponse>"
            ),
            "GetVideoSources": lambda: (
                "<trt:GetVideoSourcesResponse>"
                '<trt:VideoSources token="vsrc">'
                f"<tt:Framerate>{self.cfg['fps']}</tt:Framerate>"
                f'<tt:Resolution><tt:Width>{self.cfg["width"]}</tt:Width><tt:Height>{self.cfg["height"]}</tt:Height></tt:Resolution>'
                "</trt:VideoSources></trt:GetVideoSourcesResponse>"
            ),
            "GetProfiles": lambda: f"<trt:GetProfilesResponse>{self._profile()}</trt:GetProfilesResponse>",
            "GetProfile": lambda: (
                "<trt:GetProfileResponse>"
                + self._profile().replace("trt:Profiles", "trt:Profile")
                + "</trt:GetProfileResponse>"
            ),
            "GetVideoSourceConfigurations": lambda: (
                "<trt:GetVideoSourceConfigurationsResponse>"
                + self._video_source().replace("tt:VideoSourceConfiguration", "trt:Configurations")
                + "</trt:GetVideoSourceConfigurationsResponse>"
            ),
            "GetVideoEncoderConfigurations": lambda: (
                "<trt:GetVideoEncoderConfigurationsResponse>"
                + self._video_encoder().replace("tt:VideoEncoderConfiguration", "trt:Configurations")
                + "</trt:GetVideoEncoderConfigurationsResponse>"
            ),
            "GetStreamUri": lambda: (
                "<trt:GetStreamUriResponse><trt:MediaUri>"
                f"<tt:Uri>{escape(self.rtsp_url)}</tt:Uri>"
                "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>"
                "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
                "<tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>"
            ),
            "GetNetworkInterfaces": lambda: "<tds:GetNetworkInterfacesResponse/>",
            "GetDNS": lambda: "<tds:GetDNSResponse><tds:DNSInformation><tt:FromDHCP>true</tt:FromDHCP></tds:DNSInformation></tds:GetDNSResponse>",
        }
        fn = handlers.get(action)
        return fn() if fn else None

    def scopes(self) -> list[str]:
        name = self.name.replace(" ", "_")
        return [
            "onvif://www.onvif.org/type/video_encoder",
            "onvif://www.onvif.org/type/NetworkVideoTransmitter",
            "onvif://www.onvif.org/Profile/Streaming",
            f"onvif://www.onvif.org/name/{name}",
            "onvif://www.onvif.org/hardware/Blink",
            "onvif://www.onvif.org/location/home",
        ]


def verify_usertoken(root: ET.Element, user: str, password: str) -> bool:
    """Check a WS-Security UsernameToken (PasswordDigest or PasswordText)."""
    token = root.find(".//wsse:UsernameToken", NS)
    if token is None:
        return False
    u = token.find("wsse:Username", NS)
    p = token.find("wsse:Password", NS)
    if u is None or p is None or u.text != user:
        return False
    if p.get("Type", "").endswith("PasswordText"):
        return p.text == password
    nonce_el = token.find("wsse:Nonce", NS)
    created_el = token.find("wsu:Created", NS)
    if nonce_el is None or created_el is None or not nonce_el.text or not created_el.text:
        return False
    try:
        nonce = base64.b64decode(nonce_el.text)
    except ValueError:
        return False
    digest = base64.b64encode(
        hashlib.sha1(nonce + created_el.text.encode() + password.encode()).digest()
    ).decode()
    return digest == p.text


# Requests an NVR may send before it has credentials (needed for discovery to work).
UNAUTHENTICATED_ACTIONS = {"GetSystemDateAndTime", "GetCapabilities", "GetServices", "GetScopes"}


def make_handler(camera: VirtualCamera):
    cfg = camera.cfg

    class Handler(BaseHTTPRequestHandler):
        server_version = "blink-bridge/1.0"

        def log_message(self, fmt, *args):  # route access logs through logging
            log.debug("%s %s", camera.slug, fmt % args)

        def _send(self, code: int, body: str):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", 'application/soap+xml; charset=utf-8')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(200, ENVELOPE.format(body=""))

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(length, 1_000_000))
            try:
                root = ET.fromstring(raw)
                body = root.find("s:Body", NS)
                if body is None or len(body) == 0:
                    raise ValueError("empty body")
                action = body[0].tag.rsplit("}", 1)[-1]
            except (ET.ParseError, ValueError):
                self._send(400, FAULT.format(code="ter:InvalidArgVal", reason="Malformed SOAP request"))
                return

            if cfg["onvif_user"] and action not in UNAUTHENTICATED_ACTIONS:
                if not verify_usertoken(root, cfg["onvif_user"], cfg["onvif_password"]):
                    self.send_response(400)
                    out = FAULT.format(code="ter:NotAuthorized", reason="Sender not authorized").encode()
                    self.send_header("Content-Type", "application/soap+xml; charset=utf-8")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return

            result = camera.handle(action)
            if result is None:
                log.info("%s: unsupported ONVIF action %s", camera.slug, action)
                self._send(400, FAULT.format(code="ter:ActionNotSupported", reason=f"{action} not supported"))
                return
            self._send(200, ENVELOPE.format(body=result))

    return Handler


# ----------------------------------------------------------------------------
# WS-Discovery (so NVRs can find the virtual cameras)
# ----------------------------------------------------------------------------

WSD_ADDR = ("239.255.255.250", 3702)


def _wsd_envelope(action: str, relates_to: str | None, body: str) -> bytes:
    relates = f"<a:RelatesTo>{relates_to}</a:RelatesTo>" if relates_to else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        f"<s:Header><a:MessageID>urn:uuid:{uuid.uuid4()}</a:MessageID>{relates}"
        "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
        f"<a:Action>{action}</a:Action></s:Header><s:Body>{body}</s:Body></s:Envelope>"
    ).encode()


def _wsd_match(camera: VirtualCamera) -> str:
    return (
        "<d:ProbeMatch><a:EndpointReference>"
        f"<a:Address>urn:uuid:{camera.endpoint_uuid}</a:Address></a:EndpointReference>"
        "<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        f"<d:Scopes>{' '.join(camera.scopes())}</d:Scopes>"
        f"<d:XAddrs>{camera.device_url}</d:XAddrs><d:MetadataVersion>1</d:MetadataVersion></d:ProbeMatch>"
    )


def build_probe_matches(cameras: list[VirtualCamera], probe_message_id: str | None) -> list[bytes]:
    return [
        _wsd_envelope(
            "http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches",
            probe_message_id,
            f"<d:ProbeMatches>{_wsd_match(c)}</d:ProbeMatches>",
        )
        for c in cameras
    ]


def parse_probe(data: bytes) -> str | None:
    """Return the MessageID of a WS-Discovery Probe, or None if not a Probe."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    ns_a = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
    ns_d = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
    action = root.find(f".//{{{ns_a}}}Action")
    if action is None or not (action.text or "").endswith("/Probe"):
        return None
    if root.find(f".//{{{ns_d}}}Probe") is None:
        return None
    mid = root.find(f".//{{{ns_a}}}MessageID")
    return mid.text if mid is not None else ""


def run_discovery(cameras: list[VirtualCamera], stop: threading.Event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("", WSD_ADDR[1]))
        mreq = struct.pack("4s4s", socket.inet_aton(WSD_ADDR[0]), socket.inet_aton("0.0.0.0"))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError as exc:
        log.warning("WS-Discovery disabled (%s). Add cameras to your NVR by IP and port instead.", exc)
        return
    sock.settimeout(1.0)
    log.info("WS-Discovery listening on UDP %s:%d", *WSD_ADDR)
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        mid = parse_probe(data)
        if mid is None:
            continue
        log.info("discovery probe from %s", addr[0])
        for reply in build_probe_matches(cameras, mid):
            sock.sendto(reply, addr)
    sock.close()


