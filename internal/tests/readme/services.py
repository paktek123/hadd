# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
"""Throwaway local services for e2e.sh. All listen on 127.0.0.1 only.

usage: services.py DIR TCP_PORT KUBE_PORT EVENT_PORT SYSLOG_PORT

DIR holds server.pem and server.key, and token with the bearer token the
Kubernetes stand-in accepts. What the collectors receive is appended to
DIR/http.log and DIR/syslog.log.
"""

import http.server
import os
import socketserver
import ssl
import sys
import threading

directory = sys.argv[1]
tcp_port, kube_port, event_port, syslog_port = map(int, sys.argv[2:6])
lock = threading.Lock()


def record(name, data):
    with lock, open(os.path.join(directory, name), "ab") as out:
        out.write(data)


class Greeter(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"hadd-e2e-hello\n")


class Syslog(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            record("syslog.log", data)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Kube(Handler):
    def do_GET(self):
        with open(os.path.join(directory, "token")) as f:
            want = "Bearer " + f.read().strip()
        if self.headers.get("Authorization") != want:
            self.answer(401)
        else:
            self.answer(200, b"ok")


class Collector(Handler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        credential = self.headers.get("Authorization", "none").split(" ")[0]
        record("http.log", f"{self.path} {credential} ".encode() + body + b"\n")
        self.answer(200, b"{}")


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def tls(server):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        os.path.join(directory, "server.pem"), os.path.join(directory, "server.key")
    )
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


servers = [
    TCPServer(("127.0.0.1", tcp_port), Greeter),
    TCPServer(("127.0.0.1", syslog_port), Syslog),
    tls(http.server.ThreadingHTTPServer(("127.0.0.1", kube_port), Kube)),
    tls(http.server.ThreadingHTTPServer(("127.0.0.1", event_port), Collector)),
]
for server in servers:
    threading.Thread(target=server.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
