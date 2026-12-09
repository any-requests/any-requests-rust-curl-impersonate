"""A tiny HTTP server for the C ABI smoke test.

    python3 bindings/ffi/python/testserver.py 8765

Routes:
  /            "hello from rust-curl-impersonate"
  /index.html  the same
  /redirect    302 to /index.html
  /echo        echoes method, request headers and body as JSON
  anything else under /          served as text; binary paths return raw bytes
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BINARY = b"\x00\x01\x02\xff\xfe binary"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status, body, content_type="text/plain; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # A `ws://` upgrade is a GET with Upgrade: websocket; answer it with
        # the small RFC 6455 echo below instead of an ordinary response.
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self._websocket()
            self.close_connection = True
            return
        path = self.path.split("?", 1)[0]
        if path == "/redirect":
            self._send(302, b"", extra=[("Location", "/index.html")])
        elif path.startswith("/rci-smoke.bin"):
            self._send(200, BINARY, content_type="application/octet-stream")
        elif path in ("/", "/index.html"):
            self._send(200, b"hello from rust-curl-impersonate")
        elif path == "/echo":
            # GET echoes too, so a binding can check headers and cookies
            # without building a body. The POST branch below echoes the body.
            self._echo(b"")
        elif path == "/cookie":
            # Two Set-Cookie headers, so a handle's cookie jar has something
            # to carry to the next request on the same handle.
            self._send(200, b"set", extra=[
                ("Set-Cookie", "sid=abc123; Path=/"),
                ("Set-Cookie", "theme=dark; Path=/"),
            ])
        elif path == "/gbk":
            # A body whose charset is named in the Content-Type: curl_cffi's
            # Response.text decodes it, so a binding must too.
            self._send(200, "中文测试".encode("gbk"), content_type="text/html; charset=gbk")
        else:
            self._send(404, b"not found")

    def _echo(self, body):
        payload = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "headers": {name.lower(): value for name, value in self.headers.items()},
                "body": body.decode("utf-8", "replace"),
                "body_length": len(body),
            }
        ).encode()
        self._send(200, payload, content_type="application/json")

    def _read_body(self):
        """The request body, whether length-delimited or chunked.

        A streamed upload (curl_cffi's `content=` with an iterable) has no
        known length, so HTTP/1.1 sends it chunked.
        """
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                size = int(line.split(b";", 1)[0] or b"0", 16)
                if size == 0:
                    self.rfile.readline()  # the blank line after the trailer
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)  # CRLF after each chunk
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def do_POST(self):
        self._echo(self._read_body())

    def _websocket(self):
        """A minimal RFC 6455 echo: text/binary frames echo, then close(4000)."""
        import base64
        import hashlib
        import struct

        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()

        def read_frame():
            head = self.rfile.read(2)
            if len(head) < 2:
                return None
            opcode = head[0] & 0x0F
            masked = head[1] & 0x80
            length = head[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self.rfile.read(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self.rfile.read(8))[0]
            mask = self.rfile.read(4) if masked else b"\x00\x00\x00\x00"
            payload = bytearray(self.rfile.read(length))
            for index in range(length):
                payload[index] ^= mask[index % 4]
            return opcode, bytes(payload)

        def write_frame(opcode, payload):
            frame = bytearray([0x80 | opcode])
            if len(payload) < 126:
                frame.append(len(payload))
            elif len(payload) < 65536:
                frame.append(126)
                frame.extend(struct.pack("!H", len(payload)))
            else:
                frame.append(127)
                frame.extend(struct.pack("!Q", len(payload)))
            frame.extend(payload)
            self.wfile.write(bytes(frame))
            self.wfile.flush()

        while True:
            frame = read_frame()
            if frame is None:
                return
            opcode, payload = frame
            if opcode == 0x8:  # close
                write_frame(0x8, payload or struct.pack("!H", 1000))
                return
            if opcode in (0x1, 0x2):  # text / binary echo
                write_frame(opcode, payload)
                if "/close-after-echo" in self.path:
                    close = struct.pack("!H", 4000) + b"bye"
                    write_frame(0x8, close)
                    return
            elif opcode == 0x9:  # ping -> pong
                write_frame(0xA, payload)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
