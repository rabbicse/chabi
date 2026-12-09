"""Tests for witness.py: the forwarder that proves which Chabi transport a backend used."""
import http.client
import http.server
import json
import threading
import unittest

import witness


class Upstream(http.server.BaseHTTPRequestHandler):
    seen = []  # (method, path, body) of what reached the fake Chabi

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        Upstream.seen.append((self.command, self.path, body))
        payload = json.dumps({"path": self.path}).encode()
        self.send_response(201 if self.command == "POST" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Upstream", "yes")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

    def log_message(self, *args):
        pass


class WitnessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()
        cls.upstream_url = "http://127.0.0.1:%d" % cls.upstream.server_address[1]
        cls.servers = []

    @classmethod
    def tearDownClass(cls):
        cls.upstream.shutdown()
        for s in cls.servers:
            s.shutdown()

    def start(self, mode):
        server = witness.make_server("127.0.0.1", 0, self.upstream_url, mode)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return server.server_address[1]

    def call(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        out = (res.status, dict(res.getheaders()), data)
        conn.close()
        return out

    def counters(self, port):
        status, _, data = self.call(port, "GET", "/_witness")
        self.assertEqual(status, 200)
        return json.loads(data)

    def setUp(self):
        Upstream.seen.clear()

    def test_allowed_path_is_forwarded(self):
        port = self.start("rest")
        status, headers, data = self.call(port, "POST", "/api/v1/auth/login?x=1", b'{"a":1}', {"Content-Type": "application/json"})
        self.assertEqual(status, 201)
        self.assertEqual(headers.get("X-Upstream"), "yes")
        self.assertEqual(json.loads(data), {"path": "/api/v1/auth/login?x=1"})
        self.assertEqual(Upstream.seen, [("POST", "/api/v1/auth/login?x=1", b'{"a":1}')])

    def test_refused_path_is_counted_and_599(self):
        port = self.start("rest")
        status, _, _ = self.call(port, "POST", "/graphql", b"{}")
        self.assertEqual(status, 599)
        self.assertEqual(Upstream.seen, [], "a refused path must never reach Chabi")
        self.assertEqual(self.counters(port), {"allowed": {}, "refused": {"/graphql": 1}})

    def test_counters_json(self):
        port = self.start("graphql")
        self.call(port, "POST", "/graphql", b"{}")
        self.call(port, "POST", "/graphql", b"{}")
        self.call(port, "GET", "/.well-known/jwks.json")
        self.call(port, "GET", "/api/v1/users/me?limit=1")
        self.call(port, "GET", "/api/v1/users/me?limit=2")
        self.assertEqual(self.counters(port), {
            "allowed": {"/graphql": 2, "/.well-known/jwks.json": 1},
            "refused": {"/api/v1/users/me": 2},
        })

    def test_modes(self):
        cases = {
            "rest": {"/api/v1/x": True, "/.well-known/jwks.json": True, "/graphql": False, "/api/v1": False, "/api/v1x": False, "/other": False},
            "graphql": {"/graphql": True, "/.well-known/jwks.json": True, "/api/v1/x": False, "/graphql/x": False},
            "grpc": {"/.well-known/jwks.json": True, "/graphql": False, "/api/v1/x": False, "/chabi.v1.AuthService/Login": False},
        }
        for mode, paths in cases.items():
            port = self.start(mode)
            for path, allowed in paths.items():
                status, _, _ = self.call(port, "GET", path)
                self.assertEqual(status != 599, allowed, (mode, path, status))

    def test_dot_segments_cannot_smuggle_a_refused_path(self):
        port = self.start("grpc")
        for path in ("/.well-known/../graphql", "/%2e%2e/graphql", "/.well-known/jwks.json/../../graphql"):
            status, _, _ = self.call(port, "GET", path)
            self.assertEqual(status, 599, path)
        self.assertEqual(Upstream.seen, [])

    def test_witness_path_is_not_forwarded(self):
        port = self.start("rest")
        self.counters(port)
        self.assertEqual(Upstream.seen, [])

    def test_no_header_or_body_is_logged(self):
        import contextlib
        import io
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            port = self.start("rest")
            self.call(port, "POST", "/api/v1/auth/login", b'{"password":"hunter2-body"}',
                      {"Authorization": "Bearer hunter2-header", "Cookie": "s=hunter2-cookie"})
            self.call(port, "POST", "/graphql", b'{"password":"hunter2-body"}', {"Authorization": "Bearer hunter2-header"})
        logged = err.getvalue() + out.getvalue()
        self.assertNotIn("hunter2", logged)

    def test_unreachable_upstream_is_502_not_a_count_of_refusal(self):
        server = witness.make_server("127.0.0.1", 0, "http://127.0.0.1:1", "rest")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        status, _, _ = self.call(server.server_address[1], "GET", "/api/v1/x")
        self.assertEqual(status, 502)

    def test_bad_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            witness.make_server("127.0.0.1", 0, self.upstream_url, "soap")


if __name__ == "__main__":
    unittest.main()
