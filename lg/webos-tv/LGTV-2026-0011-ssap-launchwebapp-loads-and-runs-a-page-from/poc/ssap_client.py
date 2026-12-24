"""Minimal SSAP (webOS second-screen) client. Python 3 standard library only.

The gateway listens on TCP 3000 (ws) and TCP 3001 (wss). The TLS certificate
chains to a vendor root that no public trust store carries, so certificate
verification is off for this connection.

The client sends no Origin header. The gateway closes a connection that
carries one.
"""

import base64
import json
import os
import socket
import ssl
import struct
import time

# The public "com.lge.test" register manifest that open-source LG remote
# clients use. The gateway checks its signature. Its permission list includes
# LAUNCH_WEBAPP.
MANIFEST = {
    "manifestVersion": 1,
    "appVersion": "1.1",
    "signed": {
        "created": "20140509",
        "appId": "com.lge.test",
        "vendorId": "com.lge",
        "localizedAppNames": {
            "": "LG Remote App", "ko-KR": "리모컨 앱",
            "zxx-XX": "ЛГ Rэmоtэ AПП",
        },
        "localizedVendorNames": {"": "LG Electronics"},
        "permissions": [
            "TEST_SECURE", "CONTROL_INPUT_TEXT", "CONTROL_MOUSE_AND_KEYBOARD",
            "READ_INSTALLED_APPS", "READ_LGE_SDX", "READ_NOTIFICATIONS", "SEARCH",
            "WRITE_SETTINGS", "WRITE_NOTIFICATION_ALERT", "CONTROL_POWER",
            "READ_CURRENT_CHANNEL", "READ_RUNNING_APPS", "READ_UPDATE_INFO",
            "UPDATE_FROM_REMOTE_APP", "READ_LGE_TV_INPUT_EVENTS", "READ_TV_CURRENT_TIME",
        ],
        "serial": "2f930e2d2cfe083771f68e4fe7bb07",
    },
    "permissions": [
        "LAUNCH", "LAUNCH_WEBAPP", "APP_TO_APP", "CLOSE", "TEST_OPEN", "TEST_PROTECTED",
        "CONTROL_AUDIO", "CONTROL_DISPLAY", "CONTROL_INPUT_JOYSTICK",
        "CONTROL_INPUT_MEDIA_RECORDING", "CONTROL_INPUT_MEDIA_PLAYBACK", "CONTROL_INPUT_TV",
        "CONTROL_POWER", "READ_APP_STATUS", "READ_CURRENT_CHANNEL", "READ_INPUT_DEVICE_LIST",
        "READ_NETWORK_STATE", "READ_RUNNING_APPS", "READ_TV_CHANNEL_LIST",
        "WRITE_NOTIFICATION_TOAST", "READ_POWER_STATE", "READ_COUNTRY_INFO",
    ],
    "signatures": [{
        "signatureVersion": 1,
        "signature": (
            "eyJhbGdvcml0aG0iOiJSU0EtU0hBMjU2Iiwia2V5SWQiOiJ0ZXN0LXNpZ25pbmctY2VydCIsInNp"
            "Z25hdHVyZVZlcnNpb24iOjF9.hrVRgjCwXVvE2OOSpDZ58hR+59aFNwYDyjQgKk3auukd7pcegmE"
            "2CzPCa0bJ0ZsRAcKkCTJrWo5iDzNhMBWRyaMOv5zWSrthlf7G128qvIlpMT0YNY+n/FaOHE73uLr"
            "S/g7swl3/qH/BGFG2Hu4RlL48eb3lLKqTt2xKHdCs6Cd4RMfJPYnzgvI4BNrFUKsjkcu+WD4OO2A"
            "27Pq1n50cMchmcaXadJhGrOqH5YmHdOCj5NSHzJYrsW0HPlpuAx/ECMeIZYDh6RMqaFM2DXzdKX9"
            "NmmyqzJ3o/0lkk/N97gfVRLW5hA29yeAwaCViZNCP8iC9aO0q9fQojoa7NQ=="
        ),
    }],
}


class SsapError(RuntimeError):
    pass


class SsapClient(object):
    def __init__(self, host, port=3001, tls=None, timeout=10.0):
        self.host = host
        self.port = port
        self.tls = (port == 3001) if tls is None else tls
        self.timeout = timeout
        self.sock = None
        self.buf = b""
        self.seq = 0

    # -- transport ---------------------------------------------------------
    def connect(self):
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            except ssl.SSLError:
                pass
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock = raw
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = ("GET / HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
               "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n" % (self.host, self.port, key))
        self.sock.sendall(req.encode("ascii"))
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SsapError("connection closed during the WebSocket upgrade")
            head += chunk
        cut = head.index(b"\r\n\r\n") + 4
        self.buf = head[cut:]
        status = head.split(b"\r\n", 1)[0]
        if b" 101" not in status:
            raise SsapError("upgrade refused: %r" % status)

    def _send_frame(self, opcode, payload):
        n = len(payload)
        b0 = 0x80 | opcode
        if n < 126:
            hdr = struct.pack("!BB", b0, 0x80 | n)
        elif n < 65536:
            hdr = struct.pack("!BBH", b0, 0x80 | 126, n)
        else:
            hdr = struct.pack("!BBQ", b0, 0x80 | 127, n)
        mask = os.urandom(4)
        body = bytes(payload[i] ^ mask[i % 4] for i in range(n))
        self.sock.sendall(hdr + mask + body)

    def _exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _read_frame(self):
        b0, b1 = struct.unpack("!BB", self._exact(2))
        opcode = b0 & 0x0F
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self._exact(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._exact(8))[0]
        mask = self._exact(4) if b1 & 0x80 else None
        body = self._exact(n) if n else b""
        if mask:
            body = bytes(body[i] ^ mask[i % 4] for i in range(n))
        return opcode, body

    def send(self, obj):
        self._send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def recv(self, timeout):
        """Return the next JSON message, or None at timeout."""
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                return None
            self.sock.settimeout(min(left, 1.0))
            try:
                opcode, body = self._read_frame()
            except (socket.timeout, ssl.SSLWantReadError):
                continue
            if opcode == 0x9:
                self._send_frame(0xA, body)
                continue
            if opcode == 0x8:
                raise SsapError("gateway closed the connection")
            if opcode == 0x1 and body:
                try:
                    return json.loads(body.decode("utf-8"))
                except ValueError:
                    continue

    def close(self):
        try:
            self._send_frame(0x8, struct.pack("!H", 1000))
            self.sock.close()
        except Exception:
            pass

    # -- SSAP --------------------------------------------------------------
    def register(self, client_key=None, prompt_timeout=60.0, on_prompt=None):
        """Register. Without a client key the television shows one pairing
        prompt, and the user must accept it. Returns the client key."""
        payload = {"forcePairing": False, "pairingType": "PROMPT", "manifest": MANIFEST}
        if client_key:
            payload["client-key"] = client_key
        self.send({"type": "register", "id": "register_0", "payload": payload})
        deadline = time.time() + prompt_timeout
        while time.time() < deadline:
            msg = self.recv(deadline - time.time())
            if msg is None:
                break
            kind = msg.get("type")
            if kind == "registered":
                return (msg.get("payload") or {}).get("client-key", client_key)
            if kind == "response" and (msg.get("payload") or {}).get("pairingType") == "PROMPT":
                if on_prompt:
                    on_prompt()
            if kind == "error":
                raise SsapError("register refused: %s" % (msg.get("error") or msg))
        raise SsapError("register timed out (was the pairing prompt accepted?)")

    def request(self, uri, payload=None, timeout=10.0):
        self.seq += 1
        rid = "req_%d" % self.seq
        self.send({"type": "request", "id": rid, "uri": uri, "payload": payload or {}})
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self.recv(deadline - time.time())
            if msg is None:
                break
            if msg.get("id") == rid:
                return msg
        return None
