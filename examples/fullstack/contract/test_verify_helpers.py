"""Tests for the helpers in verify.py (the checks themselves run against a real stack)."""
import base64
import hashlib
import contextlib
import http.server
import io
import threading
import types
import unittest

import verify

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


class TotpTest(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        # RFC 6238 appendix B, SHA-1; the RFC lists 8 digits, an authenticator shows the last 6.
        vectors = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
                   1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}
        for t, eight in vectors.items():
            self.assertEqual(verify.totp(RFC_SECRET, t), eight[-6:], t)

    def test_step_boundaries(self):
        self.assertEqual(verify.totp(RFC_SECRET, 59), verify.totp(RFC_SECRET, 30))
        self.assertNotEqual(verify.totp(RFC_SECRET, 59), verify.totp(RFC_SECRET, 60))

    def test_secret_formats(self):
        spaced = " ".join(RFC_SECRET[i:i + 4] for i in range(0, len(RFC_SECRET), 4)).lower()
        self.assertEqual(verify.totp(spaced, 59), "287082")
        self.assertEqual(verify.totp(RFC_SECRET.rstrip("="), 59), "287082")
        self.assertEqual(len(verify.totp(RFC_SECRET, 1)), 6)


class CookieTest(unittest.TestCase):
    def test_attributes(self):
        c = verify.parse_set_cookie("chabi-vite-go=abc_DEF-1; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax")
        self.assertEqual((c["name"], c["value"]), ("chabi-vite-go", "abc_DEF-1"))
        self.assertEqual(c["attrs"], {"path": "/", "max-age": "2592000", "httponly": True, "samesite": "Lax"})

    def test_case_order_and_expires(self):
        c = verify.parse_set_cookie("n=v; secure; HTTPONLY; samesite=lax; PATH=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT; max-age=0")
        self.assertEqual(c["attrs"]["secure"], True)
        self.assertEqual(c["attrs"]["httponly"], True)
        self.assertEqual(c["attrs"]["max-age"], "0")
        self.assertEqual(c["attrs"]["expires"], "Wed, 21 Oct 2015 07:28:00 GMT")

    def test_value_with_equals_and_empty_value(self):
        self.assertEqual(verify.parse_set_cookie("a=b=c; Path=/")["value"], "b=c")
        self.assertEqual(verify.parse_set_cookie("a=; Max-Age=0")["value"], "")

    def test_contract_check_accepts_and_rejects(self):
        good = verify.parse_set_cookie("n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax")
        self.assertEqual(verify.cookie_problems(good, secure=False, max_age=300), [])
        self.assertTrue(verify.cookie_problems(good, secure=True, max_age=300))
        for bad in ("n=v; Path=/; Max-Age=300; SameSite=Lax",  # no HttpOnly
                    "n=v; Path=/; Max-Age=300; HttpOnly",  # no SameSite
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Strict",
                    "n=v; Path=/x; Max-Age=300; HttpOnly; SameSite=Lax",
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Domain=example.com",
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Partitioned",
                    "n=v; Path=/; HttpOnly; SameSite=Lax"):
            self.assertTrue(verify.cookie_problems(verify.parse_set_cookie(bad), secure=False, max_age=None), bad)

    def test_cleared(self):
        self.assertTrue(verify.is_cleared(verify.parse_set_cookie("n=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")))
        self.assertFalse(verify.is_cleared(verify.parse_set_cookie("n=x; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")))
        self.assertFalse(verify.is_cleared(verify.parse_set_cookie("n=; Path=/; Max-Age=5; HttpOnly; SameSite=Lax")))


class PkceTest(unittest.TestCase):
    def test_pair(self):
        verifier, challenge = verify.pkce_pair()
        self.assertTrue(43 <= len(verifier) <= 128)
        self.assertRegex(verifier, r"^[A-Za-z0-9_-]+$")
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        self.assertEqual(challenge, base64.urlsafe_b64encode(digest).decode().rstrip("="))
        self.assertNotEqual(verify.pkce_pair()[0], verifier)

    def test_rfc7636_example(self):
        self.assertEqual(verify.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")


JWKS = "/.well-known/jwks.json"


def counts(allowed=None, refused=None, ops=None, conns=0):
    return {"allowed": allowed or {}, "refused": refused or {}, "graphql_ops": ops or {}, "grpc": {"connections": conns, "bytes": conns * 100}}


def failing(findings):
    return [name for name, ok, _ in findings if not ok]


class TransportFindingsTest(unittest.TestCase):
    def test_rest_passes(self):
        self.assertEqual(failing(verify.transport_findings("rest", counts({JWKS: 2, "/api/v1/auth/login": 5}))), [])

    def test_rest_fails_without_calls_or_on_refusal_or_grpc(self):
        self.assertTrue(failing(verify.transport_findings("rest", counts({JWKS: 1}))))
        self.assertTrue(failing(verify.transport_findings("rest", counts({JWKS: 1, "/api/v1/x": 1}, refused={"/graphql": 1}))))
        self.assertTrue(failing(verify.transport_findings("rest", counts({JWKS: 1, "/api/v1/x": 1}, conns=1))))

    def test_graphql(self):
        self.assertEqual(failing(verify.transport_findings("graphql", counts({JWKS: 1, "/graphql": 3}))), [])
        self.assertTrue(failing(verify.transport_findings("graphql", counts({JWKS: 1}))))
        self.assertTrue(failing(verify.transport_findings("graphql", counts({JWKS: 1, "/graphql": 3}, conns=2))))

    def test_grpc_needs_connections_and_only_the_key_set_over_http(self):
        self.assertEqual(failing(verify.transport_findings("grpc", counts({JWKS: 1}, conns=3))), [])
        self.assertTrue(failing(verify.transport_findings("grpc", counts({JWKS: 1}, conns=0))), "no gRPC connection: not proven")
        self.assertTrue(failing(verify.transport_findings("grpc", counts({JWKS: 1, "/api/v1/auth/login": 1}, conns=3))))
        self.assertTrue(failing(verify.transport_findings("grpc", counts({JWKS: 1, "/graphql": 1}, conns=3))))

    def test_the_key_set_must_have_been_fetched(self):
        self.assertTrue(failing(verify.transport_findings("rest", counts({"/api/v1/x": 1}))))


class RefreshCountTest(unittest.TestCase):
    def test_per_transport(self):
        self.assertEqual(verify.refresh_count("rest", counts({"/api/v1/auth/refresh": 3})), 3)
        self.assertEqual(verify.refresh_count("rest", counts()), 0)
        self.assertEqual(verify.refresh_count("graphql", counts(ops={"Refresh": 2, "Login": 9})), 2)
        self.assertEqual(verify.refresh_count("graphql", counts()), 0)
        self.assertIsNone(verify.refresh_count("grpc", counts(conns=1)))


class ArgsTest(unittest.TestCase):
    base = ["--base", "http://x", "--stack", "vite-go", "--transport", "rest"]

    def test_witness_is_required_unless_declined(self):
        with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
            verify.parse_args(self.base)
        self.assertEqual(e.exception.code, 2)
        self.assertEqual(verify.parse_args(self.base + ["--witness", "http://w"]).witness, "http://w")
        self.assertTrue(verify.parse_args(self.base + ["--no-witness"]).no_witness)

    def test_both_flags_are_refused(self):
        with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
            verify.parse_args(self.base + ["--witness", "http://w", "--no-witness"])
        self.assertEqual(e.exception.code, 2)


class PathSpellingTest(unittest.TestCase):
    def test_required_spellings_are_covered(self):
        for p in ("/%62ff/signin", "/bff/%73ignin", "/bff/signin;x", "//bff/signin", "/bff/./signin", "/bff/%2e/signin", "/bff/signin/", "/bff\\signin"):
            self.assertIn(p, verify.PATH_SPELLINGS)

    def resp(self, status, headers=()):
        return verify.Resp(status, list(headers), b"")

    def test_only_403_and_404_without_cookie_or_redirect_pass(self):
        self.assertIsNone(verify.spelling_problem(self.resp(403)))
        self.assertIsNone(verify.spelling_problem(self.resp(404)))
        self.assertIsNone(verify.spelling_problem(self.resp(405)))
        for status in (200, 201, 204, 301, 307, 401, 423, 429):
            self.assertIsNotNone(verify.spelling_problem(self.resp(status)), status)
        self.assertIsNotNone(verify.spelling_problem(self.resp(404, [("Set-Cookie", "a=b")])))
        self.assertIsNotNone(verify.spelling_problem(self.resp(404, [("Location", "http://h/")])))


class NoStoreTest(unittest.TestCase):
    def test_verdicts(self):
        r = lambda s, h=(): verify.Resp(s, list(h), b"")
        self.assertIsNone(verify.no_store_problem(r(404)))
        self.assertIsNone(verify.no_store_problem(r(200, [("Cache-Control", "no-store")])))
        self.assertIsNotNone(verify.no_store_problem(r(200)))
        for s in (301, 302, 307, 308):
            self.assertIsNotNone(verify.no_store_problem(r(s, [("Cache-Control", "no-store")])), s)


class WitnessCountersTest(unittest.TestCase):
    def test_login_and_revoke_counts_per_transport(self):
        w = {"allowed": {"/api/v1/auth/login": 2, "/api/v1/users/me/sessions/x": 1, "/api/v1/users/me/sessions": 5},
             "graphql_ops": {"Login": 3, "RevokeMySession": 4}}
        self.assertEqual(verify.login_count("rest", w), 2)
        self.assertEqual(verify.login_count("graphql", w), 3)
        self.assertIsNone(verify.login_count("grpc", w))
        self.assertEqual(verify.revoke_count("rest", w), 1, "the list path is not a revoke")
        self.assertEqual(verify.revoke_count("graphql", w), 4)
        self.assertIsNone(verify.revoke_count("grpc", w))
        self.assertEqual(verify.login_count("rest", {}), 0)


class DuplicateHeaderTest(unittest.TestCase):
    def test_send_can_repeat_a_header(self):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.headers.get_all("Origin"))
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            a = types.SimpleNamespace(base="http://127.0.0.1:%d" % srv.server_address[1], stack="vite-go", transport="rest", origin="http://localhost:3004",
                                      witness=None, no_witness=True, skip_slow=True)
            run = verify.Run(a)
            r = run.send("POST", "/bff/signin", {"a": 1}, origin=False, extra=[("Origin", "http://a"), ("Origin", "http://b")], track=False)
            self.assertEqual(r.status, 204)
            self.assertEqual(seen, [["http://a", "http://b"]])
        finally:
            srv.shutdown()


class ApiBaseTest(unittest.TestCase):
    def test_stacks_with_a_separate_web_send_api_to_the_backend(self):
        entry = verify.stack_entry("nextjs-java")
        self.assertEqual(verify.api_base(entry, "http://127.0.0.1:3001"), "http://127.0.0.1:9021")

    def test_one_process_stacks_keep_the_base(self):
        for name in ("vite-go", "angular-go", "go-htmx"):
            entry = verify.stack_entry(name)
            self.assertEqual(verify.api_base(entry, "http://127.0.0.1:1234"), "http://127.0.0.1:1234", name)

    def test_unknown_stack_keeps_the_base(self):
        self.assertEqual(verify.stack_entry("nope"), {})
        self.assertEqual(verify.api_base({}, "http://h:1"), "http://h:1")

    def test_only_the_exact_api_prefix_is_the_backends(self):
        for p in ("/api", "/api/me", "/api/notes?x=1", "/api/%2e%2e/bff/signin"):
            self.assertTrue(verify.is_api_path(p), p)
        for p in ("/bff/me", "/%61pi/me", "/api;x/me", "/apix", "/API/me", "/"):
            self.assertFalse(verify.is_api_path(p), p)

    def test_send_uses_the_right_server(self):
        hits = {}

        def server(name):
            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    hits.setdefault(name, []).append(self.path)
                    self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
                def log_message(self, *a):
                    pass
            srv = http.server.HTTPServer(("127.0.0.1", 0), H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            return srv.server_address[1]

        web, api = server("web"), server("api")
        run = verify.Run.__new__(verify.Run)
        run.host, run.port, run.api_host, run.api_port = "127.0.0.1", web, "127.0.0.1", api
        run.ua, run.secure, run.problems, run.lock = "t", False, {}, threading.Lock()
        run.origin, run.forbidden_in_bodies = "http://localhost", []
        run.send("GET", "/bff/info", track=False)
        run.send("GET", "/api/me", track=False)
        run.send("GET", "/api;x/me", track=False)
        self.assertEqual(hits, {"web": ["/bff/info", "/api;x/me"], "api": ["/api/me"]})


class RepeatedSlashTest(unittest.TestCase):
    base = "http://127.0.0.1:3001"

    def resp(self, status, headers=()):
        return verify.Resp(status, list(headers), b"")

    def verdict(self, r, path="//bff/signin", nextjs=True):
        return verify.spelling_verdict(r, path, self.base, nextjs)

    def test_a_canonical_same_origin_308_passes_for_nextjs_only(self):
        for loc in ("/bff/signin", "http://127.0.0.1:3001/bff/signin"):
            r = self.resp(308, [("Location", loc)])
            self.assertIsNone(self.verdict(r), loc)
            self.assertIsNone(self.verdict(r, "/bff//signin"), loc)
            self.assertIsNotNone(self.verdict(r, nextjs=False), loc)

    def test_everything_else_still_fails(self):
        bad = [
            self.resp(308, [("Location", "/bff/signin"), ("Set-Cookie", "a=b")]),
            self.resp(308),
            self.resp(308, [("Location", "http://evil.example/bff/signin")]),
            self.resp(308, [("Location", "//evil.example/bff/signin")]),
            self.resp(308, [("Location", "https://127.0.0.1:3001/bff/signin")]),
            self.resp(308, [("Location", "/bff/signin?x=1")]),
            self.resp(308, [("Location", "/bff//signin")]),
            self.resp(308, [("Location", "/bff/me")]),
            self.resp(301, [("Location", "/bff/signin")]),
            self.resp(307, [("Location", "/bff/signin")]),
            self.resp(200),
            self.resp(401),
        ]
        for r in bad:
            self.assertIsNotNone(self.verdict(r), (r.status, r.headers))

    def test_exception_is_only_for_the_web_not_the_backend_base(self):
        import types
        for base, want in (("http://127.0.0.1:3001", True), ("http://127.0.0.1:9021", False)):
            run = verify.Run(types.SimpleNamespace(base=base, stack="nextjs-java", transport="rest", origin=None, witness=None,
                                                   no_witness=True, skip_slow=True, api_base=None))
            self.assertEqual(run.nextjs, want, base)
        run = verify.Run(types.SimpleNamespace(base="http://127.0.0.1:3004", stack="vite-go", transport="rest", origin=None,
                                               witness=None, no_witness=True, skip_slow=True, api_base=None))
        self.assertFalse(run.nextjs)

    def test_other_spellings_never_get_the_exception(self):
        r = self.resp(308, [("Location", "/bff/signin")])
        for path in ("/bff/signin/", "/BFF/signin", "/bff/./signin", "/bff/signin;x"):
            self.assertIsNotNone(self.verdict(r, path), path)
        self.assertIsNone(self.verdict(self.resp(404), "//bff/signin"))


if __name__ == "__main__":
    unittest.main()
