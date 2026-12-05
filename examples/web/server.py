"""Serve the browser exchange using Python's HTTP server and the native Zig peer."""

import argparse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
from socket import timeout as SocketTimeout
from threading import Lock
from time import monotonic
from uuid import uuid4

from cpace_oquake_plus import create_responder


BINARY = "application/octet-stream"
NEXT_STAGE = {"start": "msg1", "msg1": "msg3", "msg3": "msg5", "msg5": "start"}
ASSETS = {
    "/index.html": "text/html; charset=utf-8",
    "/assets/cpace_oquake_plus/client.mjs": "text/javascript",
    "/assets/cpace_oquake_plus/server.mjs": "text/javascript",
    "/assets/cpace_oquake_plus/wasm-runtime.mjs": "text/javascript",
    "/assets/cpace_oquake_plus_client.wasm": "application/wasm",
    "/assets/cpace_oquake_plus_server.wasm": "application/wasm",
}
MAX_BODY = 2048


class Rejected(Exception):
    """An expected HTTP request failure."""
    def __init__(self, status):
        self.status = status


@dataclass
class Exchange:
    peer: object
    expires: float
    next_stage: str = "start"


class Server(ThreadingHTTPServer):
    daemon_threads = False  # Join request handlers before closing their peers.

    def __init__(self, port, library):
        self.library = library
        self.exchanges = {}
        self.lock = Lock()
        self.cors_origin = os.environ.get("CORS_ORIGIN")
        super().__init__(("127.0.0.1", port), Handler)

    # Called under the same lock as register/auth, including while the server is idle.
    def expire(self):
        now = monotonic()
        for token, exchange in list(self.exchanges.items()):
            if exchange.expires <= now:
                self.exchanges.pop(token).peer.close()

    def service_actions(self):
        with self.lock:
            self.expire()

    def server_close(self):
        super().server_close()
        with self.lock:
            for exchange in self.exchanges.values():
                exchange.peer.close()
            self.exchanges.clear()

    def register(self, record):
        if len(self.exchanges) >= 64:
            raise Rejected(503)
        token = str(uuid4())
        while token in self.exchanges:
            token = str(uuid4())
        peer = create_responder(self.library, user_id=b"alice", server_id=b"bob")
        try:
            if not peer.register(record):
                raise Rejected(403)
            self.exchanges[token] = Exchange(peer, monotonic() + 60)
        except BaseException:
            peer.close()
            raise
        return token

    def auth(self, token, stage, packet):
        exchange = self.exchanges.get(token)
        if exchange is None:
            raise Rejected(403)
        if stage not in NEXT_STAGE:
            raise Rejected(400)
        if stage != exchange.next_stage:
            raise Rejected(409)

        exchange.next_stage = "start"  # A rejected attempt can retry on this registration.
        try:
            reply = exchange.peer.auth(stage, packet)
        except RuntimeError as error:
            if str(error) == "Unknown user identity" or (
                stage in ("msg1", "msg3") and str(error) == "Responder operation failed"
            ):
                raise Rejected(403) from error
            raise
        if reply is False:
            raise Rejected(403)
        exchange.next_stage = NEXT_STAGE[stage]
        return reply


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def respond(self, status, body=b"", **headers):
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        path = "/index.html" if path == "/" else path
        if path not in ASSETS:
            if path in ("/auth", "/register"):
                return self.respond(405, **self.api_headers(), Allow="POST")
            return self.respond(404)
        try:
            body = (Path(__file__).parent / path[1:]).read_bytes()
        except FileNotFoundError:
            return self.respond(404)
        self.respond(200, body, **{"Content-Type": ASSETS[path]})

    def header(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def body_length(self):
        if self.header("Content-Type") != BINARY:
            raise Rejected(415)
        if self.headers.defects or "Transfer-Encoding" in self.headers:
            raise Rejected(400)
        if "Content-Length" not in self.headers:
            raise Rejected(411)
        digits = self.header("Content-Length")
        if not digits or not digits.isascii() or not digits.isdecimal():
            raise Rejected(400)
        digits = digits.lstrip("0") or "0"
        if len(digits) > len(str(MAX_BODY)) or int(digits) > MAX_BODY:
            raise Rejected(413)
        return int(digits)

    def api_headers(self):
        headers = {"Cache-Control": "no-store"}
        origin = self.server.cors_origin
        if origin:
            headers["Vary"] = "Origin"
            if self.header("Origin") == origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Expose-Headers"] = "X-Exchange-Id"
        return headers

    def do_OPTIONS(self):
        if self.path.partition("?")[0] not in ("/register", "/auth"):
            return self.respond(404)
        headers = self.api_headers()
        if "Access-Control-Allow-Origin" not in headers:
            return self.respond(405, **headers, Allow="POST")
        headers["Access-Control-Allow-Methods"] = "POST"
        headers["Access-Control-Allow-Headers"] = "Content-Type, X-Auth-Stage, X-Exchange-Id"
        self.respond(204, **headers)

    def do_POST(self):
        path = self.path.partition("?")[0]
        if path not in ("/register", "/auth"):
            return self.respond(404)
        headers = self.api_headers()
        body = reply = None
        try:
            body = bytearray(self.body_length())
            if self.rfile.readinto(body) != len(body):
                raise Rejected(400)
            # Serialize expiry and native state changes. Socket I/O stays outside the lock.
            with self.server.lock:
                self.server.expire()
                if path == "/register":
                    stage = "record"
                    headers["X-Exchange-Id"] = self.server.register(body)
                else:
                    stage = self.header("X-Auth-Stage")
                    packet = self.server.auth(self.header("X-Exchange-Id"), stage, body)
                    if packet is not True:
                        reply = packet
                        headers["Content-Type"] = BINARY
            status = 204 if reply is None else 200
            self.log_message("POST %s %s %d B -> %d (%d B)", path, stage, len(body), status, len(reply or b""))
            self.respond(status, reply, **headers)
        except Rejected as error:
            self.respond(error.status, **headers)
        except SocketTimeout:
            self.close_connection = True
        except RuntimeError:
            self.respond(500, **headers)
        finally:
            if body is not None:
                body[:] = bytes(len(body))
            if reply is not None:
                reply[:] = bytes(len(reply))

    def log_request(self, code="-", size="-"):
        pass  # Only log packet stages and sizes.


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, help="path to the native CPaceOQUAKE+ shared library")
    args = parser.parse_args()
    with Server(int(os.environ.get("PORT", 8000)), args.library.resolve(strict=True)) as server:
        print(f"http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
