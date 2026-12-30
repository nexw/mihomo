#!/usr/bin/env python3
"""Offline Ninja listener interoperability test. Only loopback sockets are used."""
import argparse
import contextlib
import errno
import hashlib
import os
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from string import Template

LOOPBACK = "127.0.0.1"
TIMEOUT = 12


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def make_pair(root, port, socks):
    """Create two independent homes with fresh fixture credentials."""
    server = root / "server"
    client = root / "client"
    server.mkdir(mode=0o700)
    client.mkdir(mode=0o700)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-days", "7",
        "-subj", "/CN=localhost", "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout", "server.key", "-out", "server.crt",
    ], cwd=server, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
       timeout=20)
    (client / "server.crt").write_bytes((server / "server.crt").read_bytes())
    user, node, outer = (secrets.token_hex(32) for _ in range(3))
    for home in (server, client):
        path = Path(__file__).resolve().with_name(home.name + ".yaml.in")
        config = Template(path.read_text(encoding="utf-8")).substitute(
            ninja_port=port, socks_port=socks, user=user, node=node, outer=outer)
        (home / "config.yaml").write_text(config, encoding="utf-8")
    return server, client


def ports():
    # The mixed listener needs the same port number on both TCP and UDP.
    for _ in range(16):
        with socket.socket() as a, socket.socket() as b, socket.socket(type=socket.SOCK_DGRAM) as u:
            a.bind((LOOPBACK, 0))
            b.bind((LOOPBACK, 0))
            try:
                u.bind(b.getsockname())
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    continue
                raise
            return a.getsockname()[1], b.getsockname()[1]
    raise RuntimeError("could not select a free TCP/UDP pair")


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("stream ended before expected data arrived")
        data.extend(chunk)
    return bytes(data)


def transform(data):
    return hashlib.sha256(data).digest() + data[::-1]


class TCPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        while True:
            try:
                size = struct.unpack("!I", read_exact(self.request, 4))[0]
            except EOFError:
                return
            check(size <= 4 * 1024 * 1024, "unexpected test payload size")
            data = read_exact(self.request, size)
            self.server.received.append(size)
            self.request.sendall(transform(data))


class GreetingOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        greeting = secrets.token_bytes(64)
        self.request.sendall(greeting)
        reply = read_exact(self.request, len(greeting))
        self.server.received.append(reply == greeting)
        self.request.sendall(transform(reply))


class HTTPOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.received.append(self.path)
        body = transform(self.path.encode("ascii"))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def http_roundtrip(proxy):
    # Bind the origin before issuing any proxy requests. Using a TCPServer
    # also avoids a reverse DNS lookup for HTTPServer.server_name.
    with origin(socketserver.ThreadingTCPServer, HTTPOrigin) as httpd:
        dest = httpd.server_address[1]
        path = "/" + secrets.token_hex(16)
        conn = HTTPConnection(LOOPBACK, proxy, timeout=TIMEOUT)
        try:
            conn.request("GET", f"http://{LOOPBACK}:{dest}{path}", headers={"Connection": "close"})
            response = conn.getresponse()
            check(response.status == 200, f"HTTP proxy status {response.status}")
            check(response.read() == transform(path.encode("ascii")), "HTTP body mismatch")
        finally:
            conn.close()
        check(httpd.received == [path], "HTTP origin did not receive the expected request")
        return dest


class UDPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.received.append(len(data))
        sock.sendto(transform(data), self.client_address)


@contextlib.contextmanager
def origin(server_type, handler):
    with server_type((LOOPBACK, 0), handler) as service:
        service.received = []
        if isinstance(service, socketserver.UDPServer):
            service.max_packet_size = 65535
        t = threading.Thread(target=service.serve_forever, args=(0.05,), daemon=True)
        t.start()
        try:
            yield service
        finally:
            service.shutdown()
            t.join()


def address(port):
    return b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", port)


@contextlib.contextmanager
def socks_session(port, command, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as sock:
        sock.sendall(b"\x05\x01\x00")
        check(read_exact(sock, 2) == b"\x05\x00", "SOCKS handshake failed")
        sock.sendall(bytes([5, command, 0]) + address(target_port))
        head = read_exact(sock, 4)
        check(head == b"\x05\x00\x00\x01", "SOCKS request rejected")
        host = socket.inet_ntoa(read_exact(sock, 4))
        relay_port = struct.unpack("!H", read_exact(sock, 2))[0]
        check(host in (LOOPBACK, "0.0.0.0"), "nonlocal SOCKS relay")
        yield sock, relay_port


def tcp_roundtrip(proxy, destination, sizes):
    with socks_session(proxy, 1, destination) as (sock, _):
        for size in sizes:
            data = secrets.token_bytes(size)
            sock.sendall(struct.pack("!I", len(data)) + data)
            reply = read_exact(sock, size + 32)
            check(reply == transform(data), "TCP response mismatch")


def udp_roundtrip(proxy, destination, sizes):
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind((LOOPBACK, 0))
        udp.settimeout(TIMEOUT)
        with socks_session(proxy, 3, udp.getsockname()[1]) as (_, relay_port):
            prefix = b"\0\0\0" + address(destination)
            for size in sizes:
                data = secrets.token_bytes(size)
                udp.sendto(prefix + data, (LOOPBACK, relay_port))
                reply, peer = udp.recvfrom(65535)
                check(peer == (LOOPBACK, relay_port), "unexpected UDP relay")
                check(reply == prefix + transform(data),
                      f"UDP mismatch for {size} bytes: reply {len(reply)} bytes, "
                      f"source matches: {reply.startswith(prefix)}")


@contextlib.contextmanager
def process(binary, runner, home, marker):
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLASH_")}
    env["SSL_CERT_FILE"] = str(home / "server.crt")
    argv = runner + [str(binary), "-d", str(home), "-f", str(home / "config.yaml")]
    logfile = home / "test.log"
    with logfile.open("wb") as out:
        subprocess.run(argv + ["-t"], cwd=home, env=env, stdout=out,
                       stderr=subprocess.STDOUT, timeout=30, check=True)
        child = subprocess.Popen(argv, cwd=home, env=env, stdout=out,
                                 stderr=subprocess.STDOUT)
        try:
            until = time.monotonic() + 20
            while time.monotonic() < until and child.poll() is None:
                if marker in logfile.read_text(errors="replace"):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("listener did not start in " + home.name)
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def run(args, root):
    port, proxy = ports()
    server, client = make_pair(root, port, proxy)
    runner = [str(args.runner.resolve())] if args.runner else []
    server_bin = args.binary.resolve()
    client_bin = (args.client_binary or args.binary).resolve()
    for role, binary in [("server", server_bin), ("client", client_bin)]:
        version = subprocess.check_output(runner + [str(binary), "-v"], text=True, timeout=20)
        print(role, version.splitlines()[0], flush=True)
    with process(server_bin, runner, server, "Ninja[ninja-in] proxy listening at:") as server_process, \
            process(client_bin, runner, client, "Mixed(http+socks) proxy listening at:") as client_process, \
            origin(socketserver.ThreadingTCPServer, TCPOrigin) as tcp, \
            origin(socketserver.UDPServer, UDPOrigin) as udp:
        tcp_port, udp_port = tcp.server_address[1], udp.server_address[1]
        sizes = [1, 777, 70000, 1024 * 1024, 53]
        # A listener can be bound before the tunnel finishes loading. Retry
        # only startup resets before the origin has accepted any test data.
        until = time.monotonic() + 8
        while True:
            try:
                tcp_roundtrip(proxy, tcp_port, sizes)
                break
            except (EOFError, ConnectionResetError, BrokenPipeError):
                if tcp.received or time.monotonic() >= until:
                    raise
                time.sleep(0.15)
        check(tcp.received == sizes, "TCP origin did not receive all requests")
        print("TCP: one persistent session, sizes", sizes, flush=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: tcp_roundtrip(proxy, tcp_port, [n]), range(4096, 4100)))
        check(sorted(tcp.received[len(sizes):]) == list(range(4096, 4100)), "concurrent TCP mismatch")
        print("TCP: four concurrent connections passed", flush=True)
        if not args.skip_greeting:
            with origin(socketserver.ThreadingTCPServer, GreetingOrigin) as destination:
                with socks_session(proxy, 1, destination.server_address[1]) as (sock, _):
                    greeting = read_exact(sock, 64)
                    sock.sendall(greeting)
                    check(read_exact(sock, 96) == transform(greeting), "greeting mismatch")
                check(destination.received == [True], "origin did not receive its greeting back")
            print("TCP: remote-first greeting passed", flush=True)
        http_port = http_roundtrip(proxy)
        print("HTTP: proxy GET returned 200 and the expected body", flush=True)
        packets = [1, 29, 1200, 12288, 73]
        if args.large_udp:
            packets.extend([32000, 59968])
        udp_roundtrip(proxy, udp_port, packets)
        check(udp.received == packets, "UDP origin did not receive all datagrams")
        print("UDP: one fixed target, sizes", packets, flush=True)
        for proc in (server_process, client_process):
            check(proc.poll() is None, "unexpected exit")
        logs = (server / "test.log").read_text(errors="replace")
        for dest in (tcp_port, http_port, udp_port):
            check(any(f"{LOOPBACK}:{dest} " in line and "using DIRECT" in line and
                      "InType,NINJA" in line for line in logs.splitlines()),
                  f"server Ninja routing rule was not observed for port {dest}")
    print("PASS: independent TCP and UDP origins confirmed both directions", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("./mihomo-ninja"))
    parser.add_argument("--client-binary", type=Path, help="optional existing Ninja client")
    parser.add_argument("--runner", type=Path, help="optional QEMU wrapper")
    parser.add_argument("--skip-greeting", action="store_true",
                        help="omit remote-first TCP for a legacy client")
    parser.add_argument("--init-dir", type=Path, help="only generate a local test pair in a new directory")
    parser.add_argument("--large-udp", action="store_true",
                        help="exercise large packets on two with_large_udp builds")
    args = parser.parse_args()
    os.umask(0o077)
    if args.init_dir:
        if args.init_dir.exists():
            parser.error("refusing to overwrite an existing destination")
        # Publish a pair only after both credentials and configs are ready.
        with tempfile.TemporaryDirectory(dir=args.init_dir.parent) as tmp:
            homes = make_pair(Path(tmp).resolve(), 18443, 17890)
            args.init_dir.mkdir(mode=0o700)
            for home in homes:
                home.rename(args.init_dir / home.name)
        print("Created private test homes in", args.init_dir)
        return
    with tempfile.TemporaryDirectory(prefix="ninja-test-") as tmp:
        run(args, Path(tmp))


if __name__ == "__main__":
    main()
