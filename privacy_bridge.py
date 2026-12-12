#!/usr/bin/env python3
"""Small, fail-closed HTTP-to-Tor SOCKS5 bridge. Standard library only."""
from __future__ import annotations

import argparse
import ipaddress
import select
import socket
import struct
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_BODY = 8 * 1024 * 1024
HOP_HEADERS = {
    "connection", "proxy-connection", "proxy-authenticate",
    "proxy-authorization", "keep-alive", "te", "trailer",
    "transfer-encoding", "upgrade",
}


class ProxyError(Exception):
    pass


def valid_destination(host: str, port: int) -> tuple[str, int]:
    host = host.strip().rstrip(".")
    if not host or port not in (80, 443):
        raise ProxyError("Only web traffic on ports 80 and 443 is allowed.")
    if "%" in host or host.lower() == "localhost" or host.lower().endswith((".localhost", ".local", ".lan")) or "." not in host:
        raise ProxyError("Local network destinations are blocked.")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        raise ProxyError("Use a website hostname, not a raw IP address.")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ProxyError("Invalid destination hostname.") from exc
    if len(ascii_host) > 253 or any(
        not part or len(part) > 63 or part.startswith("-") or part.endswith("-")
        or not all(c.isalnum() or c == "-" for c in part)
        for part in ascii_host.split(".")
    ):
        raise ProxyError("Invalid destination hostname.")
    return ascii_host, port


def recv_exact(sock: socket.socket, size: int) -> bytes:
    parts = bytearray()
    while len(parts) < size:
        chunk = sock.recv(size - len(parts))
        if not chunk:
            raise ProxyError("Tor closed the connection during SOCKS setup.")
        parts.extend(chunk)
    return bytes(parts)


def tor_connect(host: str, port: int, tor_host: str, tor_port: int) -> socket.socket:
    host, port = valid_destination(host, port)
    sock = socket.create_connection((tor_host, tor_port), timeout=8)
    try:
        sock.sendall(b"\x05\x01\x00")  # SOCKS5, one method, no-auth (local Tor only)
        if recv_exact(sock, 2) != b"\x05\x00":
            raise ProxyError("Tor SOCKS proxy did not accept the local connection.")
        domain = host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack("!H", port))
        head = recv_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise ProxyError("Tor could not connect to that website.")
        if head[3] == 1:
            recv_exact(sock, 4 + 2)
        elif head[3] == 4:
            recv_exact(sock, 16 + 2)
        elif head[3] == 3:
            length = recv_exact(sock, 1)[0]
            recv_exact(sock, length + 2)
        else:
            raise ProxyError("Tor returned an invalid SOCKS response.")
        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PrivacyBridge"
    sys_version = ""

    def log_message(self, _format, *args):
        # Intentionally do not write client addresses, URLs, or headers to logs.
        return

    def reply(self, code: int, message: str):
        body = (message + "\n").encode("utf-8", "replace")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def do_CONNECT(self):
        try:
            host, sep, raw_port = self.path.rpartition(":")
            if not sep or not raw_port.isdigit():
                raise ProxyError("Expected a hostname and port.")
            upstream = tor_connect(host.strip("[]"), int(raw_port), self.server.tor_host, self.server.tor_port)
        except (ProxyError, OSError, ValueError) as exc:
            self.reply(502, str(exc) or "Tor connection failed. No direct fallback was used.")
            return
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: PrivacyBridge\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
            peers = (self.connection, upstream)
            while True:
                readable, _, exceptional = select.select(peers, [], peers, 60)
                if exceptional or not readable:
                    break
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    target = upstream if source is self.connection else self.connection
                    target.sendall(data)
        except (OSError, ConnectionError):
            pass
        finally:
            upstream.close()

    def _plain_http(self):
        try:
            parsed = urlsplit(self.path)
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                raise ProxyError("Only cleartext HTTP proxy requests and HTTPS CONNECT are supported.")
            if parsed.username or parsed.password:
                raise ProxyError("Credentials in proxy URLs are blocked.")
            port = parsed.port or 80
            host, port = valid_destination(parsed.hostname, port)
            if port != 80:
                raise ProxyError("Cleartext HTTP is limited to port 80.")
            if self.headers.get("Transfer-Encoding"):
                raise ProxyError("Chunked request bodies are not supported.")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ProxyError("Invalid request body length.") from exc
            if length < 0 or length > MAX_BODY:
                raise ProxyError("Request body is too large.")
            body = self.rfile.read(length) if length else b""
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            upstream = tor_connect(host, port, self.server.tor_host, self.server.tor_port)
            upstream.settimeout(30)
            request_headers = []
            for name, value in self.headers.items():
                lower = name.lower()
                if lower in HOP_HEADERS or lower == "content-length":
                    continue
                if lower == "host":
                    # Canonicalize Host to the destination parsed from the proxy URL.
                    request_headers.append(("Host", host))
                    continue
                request_headers.append((name, value))
            if not any(name.lower() == "host" for name, _ in request_headers):
                request_headers.append(("Host", host))
            request_headers.extend([("Content-Length", str(len(body))), ("Connection", "close")])
            raw = f"{self.command} {path} HTTP/1.1\r\n".encode("ascii")
            raw += b"".join(f"{n}: {v}\r\n".encode("latin-1", "replace") for n, v in request_headers)
            upstream.sendall(raw + b"\r\n" + body)
            self.close_connection = True
            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
            self.wfile.flush()
            upstream.close()
        except (ProxyError, OSError, ValueError) as exc:
            self.reply(502, str(exc) or "Tor connection failed. No direct fallback was used.")
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = _plain_http
    do_POST = _plain_http
    do_HEAD = _plain_http
    do_OPTIONS = _plain_http
    do_PUT = _plain_http
    do_DELETE = _plain_http
    do_PATCH = _plain_http

    def do_TRACE(self):
        self.reply(405, "TRACE is disabled.")


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, tor_host: str, tor_port: int, listen_port: int):
        self.tor_host, self.tor_port = tor_host, tor_port
        super().__init__(("127.0.0.1", listen_port), Handler)


def main():
    parser = argparse.ArgumentParser(description="Local browser proxy that sends web traffic through a Tor SOCKS5 service.")
    parser.add_argument("--listen-port", type=int, default=8787, help="local browser proxy port (default: 8787)")
    parser.add_argument("--tor-host", default="127.0.0.1", help="local Tor SOCKS host (default: 127.0.0.1)")
    parser.add_argument("--tor-port", type=int, default=9150, help="local Tor SOCKS port (default: 9150)")
    args = parser.parse_args()
    if not (1 <= args.listen_port <= 65535 and 1 <= args.tor_port <= 65535):
        parser.error("ports must be between 1 and 65535")
    if args.tor_host not in ("127.0.0.1", "::1", "localhost"):
        parser.error("--tor-host must be a loopback address; remote Tor SOCKS links are not accepted")
    try:
        server = LocalServer(args.tor_host, args.tor_port, args.listen_port)
    except OSError as exc:
        print(f"Could not start local proxy: {exc}", file=sys.stderr)
        return 1
    print(f"PrivacyBridge listening only on 127.0.0.1:{args.listen_port}")
    print(f"Tor SOCKS upstream: {args.tor_host}:{args.tor_port}")
    print("Fail-closed mode: if Tor is unavailable, requests fail instead of going direct.")
    print("Press Ctrl+C to stop. Requests and addresses are not logged.")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping PrivacyBridge.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
