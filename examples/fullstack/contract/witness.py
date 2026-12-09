#!/usr/bin/env python3
"""A forwarder that proves which Chabi transport a backend used (Python 3 standard library only).

A backend's CHABI_URL points here during tests. The witness forwards the paths of the
selected transport to Chabi and refuses everything else with status 599, counting both:

    rest     /api/v1/*  and  /.well-known/jwks.json
    graphql  /graphql   and  /.well-known/jwks.json
    grpc     /.well-known/jwks.json only (gRPC goes to Chabi's gRPC listener, not here)

GET /_witness answers {"allowed": {path: count}, "refused": {path: count}} (paths without
their query strings). Nothing else is ever logged: no headers, no bodies, no tokens.

    python3 witness.py --listen 127.0.0.1:8090 --upstream http://127.0.0.1:8080 --mode rest
"""
import argparse
import http.client
import http.server
import json
import posixpath
import threading
import urllib.parse

JWKS = "/.well-known/jwks.json"
MODES = ("rest", "graphql", "grpc")
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
              "trailers", "transfer-encoding", "upgrade", "host", "content-length"}
MAX_KEYS = 500  # a refused-path flood cannot grow the counters without bound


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

    def __init__(self, addr, upstream, mode):
        super().__init__(addr, Handler)
        parts = urllib.parse.urlsplit(upstream)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError("upstream must be an http:// URL")
        self.upstream = (parts.hostname, parts.port or 80)
        self.mode = mode
        self.lock = threading.Lock()
        self.counts = {"allowed": {}, "refused": {}}

    def count(self, kind, raw_path):
        key = raw_path.split("?", 1)[0][:200]
        with self.lock:
            table = self.counts[kind]
            if key not in table and len(table) >= MAX_KEYS:
                key = "(other)"
            table[key] = table.get(key, 0) + 1

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.counts.items()}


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
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        if self.path.split("?", 1)[0] == "/_witness" and self.command == "GET":
            return self.send_json(200, srv.snapshot())
        if not allowed(srv.mode, self.path):
            srv.count("refused", self.path)
            return self.send_json(599, {"error": {"code": "witness_refused",
                                                  "message": "path not allowed for transport " + srv.mode}})
        srv.count("allowed", self.path)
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


def make_server(host, port, upstream, mode):
    if mode not in MODES:
        raise ValueError("mode must be one of " + ", ".join(MODES))
    return Witness((host, port), upstream, mode)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", required=True, help="host:port, for example 127.0.0.1:8090")
    ap.add_argument("--upstream", required=True, help="Chabi's HTTP base URL")
    ap.add_argument("--mode", required=True, choices=MODES)
    a = ap.parse_args()
    host, _, port = a.listen.rpartition(":")
    make_server(host, int(port), a.upstream, a.mode).serve_forever()


if __name__ == "__main__":
    main()
