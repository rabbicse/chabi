#!/usr/bin/env python3
"""A forwarder that proves which Chabi transport a backend used (Python 3 standard library only).

A backend's CHABI_URL points here during tests. The witness forwards the paths of the
selected transport to Chabi and refuses everything else with status 599, counting both:

    rest     /api/v1/*  and  /.well-known/jwks.json
    graphql  /graphql   and  /.well-known/jwks.json
    grpc     /.well-known/jwks.json only (gRPC goes to Chabi's gRPC listener, not here)

GET /_witness answers {"allowed": {path: count}, "refused": {path: count}} (paths without
their query strings), "graphql_ops": {operation name: count} (names only: the operation
name, or the first field when there is none; never a body or a variable) and
"grpc": {"connections": n, "bytes": n}. Nothing else is ever logged or kept: no headers,
no bodies, no tokens.

With --grpc-listen and --grpc-upstream it also runs a TCP forwarder for gRPC (backends dial
it instead of Chabi's gRPC port). It looks at no payload: it counts accepted connections and
the bytes that passed, so a run can show the gRPC path was used.

    python3 witness.py --listen 127.0.0.1:8090 --upstream http://127.0.0.1:8080 --mode rest \
        --grpc-listen 127.0.0.1:8091 --grpc-upstream 127.0.0.1:9090
"""
import argparse
import http.client
import http.server
import json
import posixpath
import re
import socket
import threading
import urllib.parse

JWKS = "/.well-known/jwks.json"
MODES = ("rest", "graphql", "grpc")
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
              "trailers", "transfer-encoding", "upgrade", "host", "content-length"}
MAX_KEYS = 500  # a refused-path flood cannot grow the counters without bound
MAX_OPS = 100
MAX_GRAPHQL_BODY = 1 << 20  # larger bodies are forwarded but not looked into
FIRST_FIELD = re.compile(r"^\s*(?:(?:query|mutation|subscription)\b[^{]*)?\{\s*(?:\w+\s*:\s*)?(\w+)")


def graphql_operation(body):
    """The operation's name for the counters: operationName, else the first field of the
    document, else "(unparsed)". Only this short name leaves the function."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):  # deeply nested JSON raises RecursionError
        return "(unparsed)"
    if not isinstance(doc, dict):
        return "(unparsed)"
    name = doc.get("operationName")
    if not (isinstance(name, str) and name):
        m = FIRST_FIELD.match(doc.get("query") if isinstance(doc.get("query"), str) else "")
        name = m.group(1) if m else ""
    name = re.sub(r"[^A-Za-z0-9_]", "", name)[:64]
    return name or "(unparsed)"


class GrpcProxy:
    """A TCP forwarder that counts connections and bytes and looks at nothing else."""

    def __init__(self, listen, upstream):
        host, _, port = listen.rpartition(":")
        uhost, _, uport = upstream.rpartition(":")
        self.upstream = (uhost, int(uport))
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, int(port)))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.lock = threading.Lock()
        self.connections = 0
        self.bytes = 0
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def snapshot(self):
        with self.lock:
            return {"connections": self.connections, "bytes": self.bytes}

    def accept_loop(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.connections += 1
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        try:
            upstream = socket.create_connection(self.upstream, timeout=10)
            upstream.settimeout(None)
        except OSError:
            client.close()
            return
        threading.Thread(target=self.pipe, args=(client, upstream), daemon=True).start()
        self.pipe(upstream, client)

    def pipe(self, src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                with self.lock:
                    self.bytes += len(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for sk in (src, dst):
                try:
                    sk.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sk.close()


def allowed(mode, raw_path):
    """True when the request path belongs to the transport. Dot segments and doubled
    slashes are refused, so a refused path cannot be smuggled in behind an allowed prefix."""
    path = urllib.parse.unquote(raw_path.split("?", 1)[0].split("#", 1)[0])
    bare = path[:-1] if len(path) > 1 and path.endswith("/") else path
    if not path.startswith("/") or posixpath.normpath(bare) != bare:
        return False
    if path == JWKS:
        return True
    if mode == "rest":
        return path.startswith("/api/v1/") and len(path) > len("/api/v1/")
    if mode == "graphql":
        return path == "/graphql"
    return False


class Witness(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, upstream, mode, grpc=None):
        super().__init__(addr, Handler)
        self.grpc = grpc
        parts = urllib.parse.urlsplit(upstream)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError("upstream must be an http:// URL")
        self.upstream = (parts.hostname, parts.port or 80)
        self.mode = mode
        self.lock = threading.Lock()
        self.counts = {"allowed": {}, "refused": {}}
        self.ops = {}

    def count(self, kind, raw_path):
        key = raw_path.split("?", 1)[0][:200]
        with self.lock:
            table = self.counts[kind]
            if key not in table and len(table) >= MAX_KEYS:
                key = "(other)"
            table[key] = table.get(key, 0) + 1

    def count_operation(self, name):
        with self.lock:
            if name not in self.ops and len(self.ops) >= MAX_OPS:
                name = "(other)"
            self.ops[name] = self.ops.get(name, 0) + 1

    def snapshot(self):
        with self.lock:
            snap = {k: dict(v) for k, v in self.counts.items()}
            snap["graphql_ops"] = dict(self.ops)
        snap["grpc"] = self.grpc.snapshot() if self.grpc else {"connections": 0, "bytes": 0}
        return snap


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # no access log: it would hold paths, and the rule is to log nothing
        pass

    def send_json(self, status, payload, extra=()):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def handle_any(self):
        srv = self.server
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self.close_connection = True
            return self.send_json(411, {"error": {"code": "witness_length_required", "message": "chunked bodies are not supported"}})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0:
                raise ValueError
        except ValueError:
            self.close_connection = True
            return self.send_json(400, {"error": {"code": "witness_bad_length", "message": "bad Content-Length"}})
        body = self.rfile.read(length) if length else None
        if self.path.split("?", 1)[0] == "/_witness" and self.command == "GET":
            return self.send_json(200, srv.snapshot())
        if not allowed(srv.mode, self.path):
            srv.count("refused", self.path)
            return self.send_json(599, {"error": {"code": "witness_refused",
                                                  "message": "path not allowed for transport " + srv.mode}})
        srv.count("allowed", self.path)
        if self.path.split("?", 1)[0] == "/graphql" and self.command == "POST":
            srv.count_operation(graphql_operation(body) if body and len(body) <= MAX_GRAPHQL_BODY else "(unparsed)")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
        try:
            conn = http.client.HTTPConnection(*srv.upstream, timeout=15)
            conn.request(self.command, self.path, body=body, headers=headers)
            res = conn.getresponse()
            data = res.read()
            out = [(k, v) for k, v in res.getheaders() if k.lower() not in HOP_BY_HOP]
            self.send_response(res.status)
            for k, v in out:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            conn.close()
        except OSError:
            self.send_json(502, {"error": {"code": "witness_upstream", "message": "Chabi did not answer"}})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any


def make_server(host, port, upstream, mode, grpc_listen=None, grpc_upstream=None):
    if mode not in MODES:
        raise ValueError("mode must be one of " + ", ".join(MODES))
    grpc = GrpcProxy(grpc_listen, grpc_upstream) if grpc_listen and grpc_upstream else None
    return Witness((host, port), upstream, mode, grpc)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", required=True, help="host:port, for example 127.0.0.1:8090")
    ap.add_argument("--upstream", required=True, help="Chabi's HTTP base URL")
    ap.add_argument("--mode", required=True, choices=MODES)
    ap.add_argument("--grpc-listen", help="host:port of the gRPC counting forwarder")
    ap.add_argument("--grpc-upstream", help="host:port of Chabi's gRPC listener")
    a = ap.parse_args()
    host, _, port = a.listen.rpartition(":")
    make_server(host, int(port), a.upstream, a.mode, a.grpc_listen, a.grpc_upstream).serve_forever()


if __name__ == "__main__":
    main()
