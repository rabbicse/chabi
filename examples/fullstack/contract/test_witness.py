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
        got = self.counters(port)
        self.assertEqual((got["allowed"], got["refused"]), ({}, {"/graphql": 1}))

    def test_counters_json(self):
        port = self.start("graphql")
        self.call(port, "POST", "/graphql", b"{}")
        self.call(port, "POST", "/graphql", b"{}")
        self.call(port, "GET", "/.well-known/jwks.json")
        self.call(port, "GET", "/api/v1/users/me?limit=1")
        self.call(port, "GET", "/api/v1/users/me?limit=2")
        got = self.counters(port)
        self.assertEqual(got["allowed"], {"/graphql": 2, "/.well-known/jwks.json": 1})
        self.assertEqual(got["refused"], {"/api/v1/users/me": 2})
        self.assertEqual(got["grpc"], {"connections": 0, "bytes": 0})

    def test_graphql_operations_are_counted_by_name_only(self):
        port = self.start("graphql")
        body = lambda d: json.dumps(d).encode()
        self.call(port, "POST", "/graphql", body({"query": "mutation Refresh($t: String!) { refresh(refreshToken: $t) { accessToken } }",
                                                  "operationName": "Refresh", "variables": {"t": "secret-token-xyz"}}))
        self.call(port, "POST", "/graphql", body({"query": "mutation Refresh($t: String!) { refresh(refreshToken: $t) { accessToken } }",
                                                  "operationName": "Refresh", "variables": {"t": "secret-token-xyz"}}))
        self.call(port, "POST", "/graphql", body({"query": "query { me { user { id } } }"}))
        self.call(port, "POST", "/graphql", b"not json")
        self.call(port, "POST", "/graphql", body([1]))
        raw = json.dumps(self.counters(port))
        self.assertEqual(json.loads(raw)["graphql_ops"], {"Refresh": 2, "me": 1, "(unparsed)": 2})
        self.assertNotIn("secret-token-xyz", raw)

    def test_deeply_nested_json_is_unparsed_not_a_crash(self):
        deep = b"[" * 200000 + b"]" * 200000
        self.assertEqual(witness.graphql_operation(deep), "(unparsed)")
        self.assertEqual(witness.graphql_operation(b'{"a":' * 200000), "(unparsed)")

    def test_graphql_operations_are_bounded(self):
        port = self.start("graphql")
        for i in range(150):
            self.call(port, "POST", "/graphql", json.dumps({"operationName": "Op%d" % i}).encode())
        self.assertLessEqual(len(self.counters(port)["graphql_ops"]), 101)

    def test_bad_content_length_is_400_and_chunked_is_411(self):
        import socket
        port = self.start("rest")
        for head, want in (("Content-Length: abc", b" 400 "), ("Content-Length: -5", b" 400 "), ("Transfer-Encoding: chunked", b" 411 ")):
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(("POST /api/v1/x HTTP/1.1\r\nHost: x\r\n%s\r\nConnection: close\r\n\r\n0\r\n\r\n" % head).encode())
            first = sock.recv(200).split(b"\r\n")[0]
            sock.close()
            self.assertIn(want, first, head)
        self.assertEqual(Upstream.seen, [])
        self.assertEqual(self.call(port, "GET", "/api/v1/x")[0], 200, "the witness still serves after bad requests")

    def start_grpc(self, mode="grpc"):
        import socket
        echo = socket.socket()
        echo.bind(("127.0.0.1", 0))
        echo.listen(5)

        def serve():
            while True:
                try:
                    c, _ = echo.accept()
                except OSError:
                    return
                data = c.recv(100)
                c.sendall(data.upper())
                c.close()

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(echo.close)
        server = witness.make_server("127.0.0.1", 0, self.upstream_url, mode,
                                     grpc_listen="127.0.0.1:0", grpc_upstream="127.0.0.1:%d" % echo.getsockname()[1])
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        self.addCleanup(server.grpc.close)
        return server

    def test_grpc_proxy_counts_connections_and_bytes_and_forwards(self):
        import socket
        server = self.start_grpc()
        port = server.server_address[1]
        self.assertEqual(self.counters(port)["grpc"], {"connections": 0, "bytes": 0})
        c = socket.create_connection(("127.0.0.1", server.grpc.port), timeout=5)
        c.sendall(b"hello")
        self.assertEqual(c.recv(100), b"HELLO")
        c.close()
        deadline = __import__("time").time() + 3
        while self.counters(port)["grpc"]["bytes"] < 10 and __import__("time").time() < deadline:
            __import__("time").sleep(0.05)
        self.assertEqual(self.counters(port)["grpc"], {"connections": 1, "bytes": 10})

    def test_grpc_proxy_never_logs_payload(self):
        import contextlib
        import io
        import socket
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            server = self.start_grpc()
            c = socket.create_connection(("127.0.0.1", server.grpc.port), timeout=5)
            c.sendall(b"hunter2-grpc")
            c.recv(100)
            c.close()
            json.dumps(self.counters(server.server_address[1]))
        self.assertNotIn("hunter2", err.getvalue() + out.getvalue())
        self.assertNotIn("hunter2", json.dumps(self.counters(server.server_address[1])))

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
