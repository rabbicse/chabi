"""The urllib transport against the fake Chabi."""

from __future__ import annotations

import contextlib
import os
import socket
import threading
import traceback
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator
from unittest import mock

from chabi import ChabiApiError, ChabiUnavailableError, _http
from chabi._http import UrllibTransport, assert_secure_url, send
from chabi._wire import MAX_BODY_BYTES, Request, build, read
from tests.fake_chabi import FakeChabi

MARKERS = ("PW-MARKER", "AT-MARKER", "RT-MARKER", "SECRET-MARKER", "MARKER")


def shown(error: BaseException) -> str:
    """Everything a log line or a traceback would print of the error."""
    return str(error) + repr(error) + repr(error.args) + "".join(traceback.format_exception(error))


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


@contextlib.contextmanager
def answering(raw: bytes) -> Iterator[str]:
    """A server that answers every request with exactly these bytes and hangs up. Gives its URL."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.wfile.write(raw)

        do_POST = do_HEAD = do_GET  # noqa: N815

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join(timeout=5)


# What arrives of an answer whose connection drops before its end.
CUT_SHORT = {
    "part of the body": b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nBODY-MARKER",
    "nothing of the body": b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
    "all but the last byte": b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nBODY-MARKER",
    "an error status": b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 100\r\n\r\nBODY-MARKER",
    "an answer over the limit": b"HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\nBODY-MARKER",
    "part of a chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\nBODY-MARKER",
    "no last chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nBODY-MARKER\r\n",
    # The body is all there, and nothing says so.
    "a length that is no number": b"HTTP/1.1 200 OK\r\nContent-Length: many\r\n\r\nBODY-MARKER",
    "a negative length": b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nBODY-MARKER",
    "an empty length": b"HTTP/1.1 503 Unavailable\r\nContent-Length:\r\n\r\nBODY-MARKER",
    "chunks in another coding": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\nb\r\nBODY-MARKER\r\n",
    "another coding and a length": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 11\r\n\r\nBODY-MARKER",
}


class HttpTest(unittest.TestCase):
    def assert_no_marker(self, text: str) -> None:
        for marker in MARKERS:
            self.assertNotIn(marker, text)

    def test_a_request_reaches_chabi_and_the_answer_is_read(self) -> None:
        with FakeChabi() as fake:
            fake.add_user("ada@example.com", "correct horse", name="Ada")
            transport = UrllibTransport(fake.url)
            self.assertEqual(transport.origin, fake.url)
            body = {"client_id": fake.client_id, "email": "ada@example.com", "password": "correct horse"}
            response = transport(build("POST", "/api/v1/auth/login", body=body))
            self.assertEqual(response.status, 200)
            self.assertTrue(response.headers["content-type"].startswith("application/json"))
            self.assertIn("x-request-id", response.headers)
            data = read(response)
            self.assertEqual(data["token_type"], "Bearer")
            self.assertEqual(data["user"]["email"], "ada@example.com")
            self.assertTrue(data["refresh_token"])

            sent = fake.requests[-1]
            self.assertEqual((sent["method"], sent["path"]), ("POST", "/api/v1/auth/login"))
            self.assertEqual(sent["headers"]["accept"], "application/json")
            self.assertEqual(sent["headers"]["content-type"], "application/json")

            # A bearer token and an answer that is an error with a body.
            profile = read(transport(build("GET", "/api/v1/users/me", bearer=data["access_token"])))
            self.assertEqual(profile["name"], "Ada")
            self.assertEqual(fake.requests[-1]["headers"]["authorization"], "Bearer " + data["access_token"])
            with self.assertRaises(ChabiApiError) as caught:
                read(transport(build("GET", "/api/v1/users/me", bearer="nope")))
            self.assertEqual((caught.exception.status, caught.exception.code), (401, "invalid_token"))
            self.assertTrue(caught.exception.request_id)

            # 204, a form, the token endpoint's error shape, and an answer that is not JSON.
            logout = {"client_id": fake.client_id, "refresh_token": data["refresh_token"]}
            self.assertIsNone(read(transport(build("POST", "/api/v1/auth/logout", body=logout))))
            form = {"grant_type": "refresh_token", "client_id": fake.client_id, "refresh_token": "x"}
            with self.assertRaises(ChabiApiError) as caught:
                read(transport(build("POST", "/api/v1/oauth/token", form=form)), plain=True)
            self.assertEqual((caught.exception.status, caught.exception.code), (400, "invalid_grant"))
            with self.assertRaises(ChabiUnavailableError) as garbage:
                read(transport(build("GET", "/garbage")))
            self.assertEqual(garbage.exception.code, "invalid_response")

            # A base URL with a trailing slash or a path prefix.
            self.assertEqual(UrllibTransport(fake.url + "/").origin, fake.url)
            self.assertEqual(UrllibTransport(fake.url + "/")(build("GET", "/garbage")).body, b"not json")
            self.assertEqual(UrllibTransport(fake.url + "/prefix/").origin, fake.url)
            self.assertEqual(UrllibTransport("https://ID.example.com:443/x/").origin, "https://id.example.com")
            self.assertEqual(UrllibTransport("http://[::1]:8080").origin, "http://[::1]:8080")

            # No more than the limit and one byte is read of any answer.
            fake.garbage = b"a" * (MAX_BODY_BYTES + 4096)
            self.assertEqual(len(transport(build("GET", "/garbage")).body), MAX_BODY_BYTES + 1)

    def test_no_answer_is_unavailable(self) -> None:
        transport = UrllibTransport(f"http://127.0.0.1:{closed_port()}", timeout=2.0)
        with self.assertRaises(ChabiUnavailableError) as caught:
            transport(build("POST", "/api/v1/auth/login", body={"password": "PW-MARKER"}))
        self.assertEqual(caught.exception.code, "unavailable")
        cause = caught.exception.__cause__
        self.assertIsInstance(cause, _http.TransportFailure)
        assert isinstance(cause, _http.TransportFailure)
        self.assertIn("ConnectionRefusedError", cause.name)
        self.assertIsInstance(cause.errno, int)
        self.assertIsNone(caught.exception.__context__)

        with FakeChabi() as fake:
            fake.delay("/api/v1/auth/login", 0.5)
            slow = UrllibTransport(fake.url, timeout=0.05)
            with self.assertRaises(ChabiUnavailableError) as caught:
                slow(build("POST", "/api/v1/auth/login", body={"password": "PW-MARKER"}))
            self.assertEqual(caught.exception.code, "unavailable")
            cause = caught.exception.__cause__
            assert isinstance(cause, _http.TransportFailure)
            self.assertIn("TimeoutError", cause.name)
            # Not sent again.
            self.assertEqual(len(fake.requests), 1)

    def test_an_answer_that_was_cut_short_is_no_answer(self) -> None:
        for what, raw in CUT_SHORT.items():
            with self.subTest(what=what), answering(raw) as url:
                with self.assertRaises(ChabiUnavailableError) as caught:
                    UrllibTransport(url)(build("POST", "/x", body={"password": "PW-MARKER"}))
                self.assertEqual(caught.exception.code, "unavailable")
                cause = caught.exception.__cause__
                assert isinstance(cause, _http.TransportFailure)
                self.assertEqual(cause.name, "IncompleteRead")
                self.assert_no_marker(shown(caught.exception))

        # An answer that is complete, also when it has no body or does not say how long it is.
        for method, raw, body in (
            ("GET", b"HTTP/1.1 204 No Content\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", b""),
            ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", b""),
            ("HEAD", b"HTTP/1.1 404 Not Found\r\nContent-Length: 100\r\n\r\n", b""),
            ("HEAD", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 204 No Content\r\nContent-Length: many\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", b"hello"),
            ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", b"hello"),
            ("GET", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 5\r\n\r\nhello", b"hello"),
            ("GET", b"HTTP/1.1 200 OK\r\n\r\nhello", b"hello"),
            ("GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", b"hello"),
        ):
            with self.subTest(method=method, raw=raw), answering(raw) as url:
                self.assertEqual(UrllibTransport(url)(build(method, "/x")).body, body)

    def test_a_redirect_is_an_error_not_followed(self) -> None:
        with FakeChabi() as fake:
            transport = UrllibTransport(fake.url)
            cases = (
                ("POST", "/redirect", {"password": "PW-MARKER"}),
                ("POST", "/redirect?status=302", {"password": "PW-MARKER"}),
                ("POST", "/redirect?status=303", {"password": "PW-MARKER"}),
                ("POST", "/redirect?status=301", {"password": "PW-MARKER"}),
                ("POST", "/redirect?status=308", {"password": "PW-MARKER"}),
                ("GET", "/redirect", None),
                ("GET", "/redirect?status=302", None),
                ("GET", "/redirect?status=300", None),
                ("GET", "/redirect?status=304", None),
            )
            for method, path, body in cases:
                fake.requests.clear()
                with self.assertRaises(ChabiUnavailableError) as caught:
                    transport(build(method, path, body=body, bearer="AT-MARKER"))
                e = caught.exception
                self.assertEqual(e.code, "unavailable", path)
                self.assertIn("unexpected redirect", str(e))
                self.assertIn(f"{method} /redirect", str(e))
                self.assertNotIn("/api/v1/auth/login", str(e))
                self.assertNotIn("status=", str(e))
                # Exactly one request: the one that was answered with the redirect.
                self.assertEqual([r["path"] for r in fake.requests], [path])
                self.assert_no_marker(shown(e))

    def test_credentials_are_not_sent_over_plain_http(self) -> None:
        with self.assertRaises(ValueError):
            UrllibTransport("http://id.example.com")
        refused = (
            "http://id.example.com:8080/path",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://localhost@id.example.com",
            "http://notlocalhost",
            "http://10.0.0.5",
            "ftp://localhost/x",
            "file:///etc/hosts",
            "//id.example.com",
            "id.example.com",
            "",
            "http://",
            "https://",
        )
        for url in refused:
            with self.assertRaises(ValueError, msg=url):
                UrllibTransport(url)
            with self.assertRaises(ValueError, msg=url):
                assert_secure_url(url, False, "base_url")
        allowed = (
            "http://localhost:8080",
            "http://127.0.0.1:1",
            "http://[::1]:1",
            "http://app.localhost",
            "http://LOCALHOST:8080",
            "https://id.example.com",
            "https://id.example.com:8443/chabi",
        )
        for url in allowed:
            UrllibTransport(url)
            assert_secure_url(url, False, "base_url")
        UrllibTransport("http://id.example.com", allow_insecure_http=True)
        assert_secure_url("http://id.example.com", True, "base_url")

        # allow_insecure_http allows http, nothing else.
        for url in ("ftp://id.example.com", "file:///etc/hosts", "id.example.com", "http://"):
            with self.assertRaises(ValueError, msg=url):
                UrllibTransport(url, allow_insecure_http=True)
        # Credentials, a query or a fragment in the URL are refused and not echoed.
        for url in (
            "https://user:PW-MARKER@id.example.com",
            "https://id.example.com/?key=PW-MARKER",
            "https://id.example.com/#PW-MARKER",
            "http://PW-MARKER.example.com",
        ):
            with self.assertRaises(ValueError) as caught:
                UrllibTransport(url)
            self.assert_no_marker(shown(caught.exception))
        # The message names what was refused.
        with self.assertRaises(ValueError) as caught:
            assert_secure_url("http://id.example.com", False, "jwks_url")
        self.assertIn("jwks_url", str(caught.exception))
        # send() checks only that the scheme is http or https. It does not apply the
        # plain-HTTP rule: whoever calls it with a URL of their own (the key set
        # fetch, for one) calls assert_secure_url first.
        with self.assertRaises(ValueError):
            send("file:///etc/hosts", build("GET", "/x"), 1.0)

    def test_plain_http_never_goes_through_a_proxy(self) -> None:
        # Plain HTTP is allowed to this machine only. urllib does not leave loopback
        # hosts out of HTTP_PROXY by itself, so a proxy would get the password.
        seen: list[bytes] = []

        class Proxy(BaseHTTPRequestHandler):
            def handle_one_request(self) -> None:
                seen.append(self.rfile.readline(65537))
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                self.close_connection = True

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        try:
            with FakeChabi() as fake, mock.patch.dict(os.environ):
                for name in ("NO_PROXY", "no_proxy", "REQUEST_METHOD", "ALL_PROXY", "all_proxy"):
                    os.environ.pop(name, None)
                for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
                    os.environ[name] = proxy_url
                # The opener reads the environment when it is made.
                opener = _http._opener()
                with mock.patch.object(_http, "_SEND", opener.open):
                    fake.add_user("ada@example.com", "PW-MARKER")
                    body = {"client_id": fake.client_id, "email": "ada@example.com", "password": "PW-MARKER"}
                    for base in (fake.url, fake.url.replace("127.0.0.1", "localhost")):
                        transport = UrllibTransport(base)
                        data = read(transport(build("POST", "/api/v1/auth/login", body=body)))
                        self.assertIn("access_token", data)
                self.assertEqual(seen, [])
                self.assertEqual(
                    [r["path"] for r in fake.requests], ["/api/v1/auth/login"] * 2
                )
                # HTTPS keeps the proxy of the environment; plain HTTP has none.
                proxies = [
                    handler.proxies  # type: ignore[attr-defined]
                    for handler in opener.handlers
                    if isinstance(handler, urllib.request.ProxyHandler)
                ]
                self.assertEqual(proxies, [{"https": proxy_url}])
        finally:
            proxy.shutdown()
            proxy.server_close()
            thread.join(5)

    def test_no_proxy_still_applies_to_https(self) -> None:
        # HTTPS keeps the environment's proxy, and so also the environment's list of
        # hosts that go around it. Neither listener speaks TLS: the test looks only at
        # who was connected to.
        def listener(seen: list[bytes]) -> tuple[socket.socket, threading.Thread]:
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(8)

            def serve() -> None:
                while True:
                    try:
                        peer, _ = server.accept()
                    except OSError:
                        return
                    with peer:
                        peer.settimeout(2)
                        try:
                            seen.append(peer.recv(7))
                        except OSError:
                            seen.append(b"")

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            return server, thread

        at_proxy: list[bytes] = []
        at_target: list[bytes] = []
        proxy, proxy_thread = listener(at_proxy)
        target, target_thread = listener(at_target)
        url = f"https://127.0.0.1:{target.getsockname()[1]}/.well-known/jwks.json"
        try:
            with mock.patch.dict(os.environ):
                for name in ("NO_PROXY", "no_proxy", "REQUEST_METHOD", "ALL_PROXY", "all_proxy"):
                    os.environ.pop(name, None)
                for name in ("HTTPS_PROXY", "https_proxy"):
                    os.environ[name] = f"http://127.0.0.1:{proxy.getsockname()[1]}"
                with mock.patch.object(_http, "_SEND", _http._opener().open):
                    with self.assertRaises(ChabiUnavailableError):
                        send(url, build("GET", "/.well-known/jwks.json"), 2.0)
                    self.assertEqual((at_proxy, at_target), ([b"CONNECT"], []))
                    for name in ("NO_PROXY", "no_proxy"):
                        os.environ[name] = "127.0.0.1"
                    with self.assertRaises(ChabiUnavailableError):
                        send(url, build("GET", "/.well-known/jwks.json"), 2.0)
                    self.assertEqual(at_proxy, [b"CONNECT"])
                    self.assertEqual(len(at_target), 1)
                    self.assertNotEqual(at_target[0], b"CONNECT")
        finally:
            for server in (proxy, target):
                # Wakes the thread waiting in accept.
                server.shutdown(socket.SHUT_RDWR)
                server.close()
            proxy_thread.join(5)
            target_thread.join(5)

    def test_a_path_cannot_change_the_host(self) -> None:
        with FakeChabi() as fake:
            transport = UrllibTransport(fake.url)
            with mock.patch.object(_http, "_SEND") as sender:
                for path in (".evil.example/x", "@evil.example/x", ":1/x", "", "x", "//evil.example/x", "/../x"):
                    with self.assertRaises(ValueError) as caught:
                        transport(Request("GET", path, {"Authorization": "Bearer AT-MARKER"}, None))
                    self.assert_no_marker(shown(caught.exception))
                sender.assert_not_called()
            self.assertEqual(fake.requests, [])

    def test_a_path_is_sent_as_it_was_checked(self) -> None:
        """What urllib would strip or rewrite in a path is refused: the check is about what is sent."""
        transport = UrllibTransport("https://id.example.com/auth")
        with mock.patch.object(_http, "_SEND", side_effect=OSError) as sender:
            for number in range(256):
                ch = chr(number)
                for path in (f"/..{ch}", f"/{ch}..", f"/a/..{ch}/users", f"/a{ch}b", f"/a?b{ch}", f"/a{ch}", f"{ch}/a"):
                    with self.subTest(path=path):
                        sender.reset_mock()
                        try:
                            transport(Request("GET", path, {}, None))
                        except ValueError:
                            sender.assert_not_called()
                            continue
                        except ChabiUnavailableError:
                            pass
                        outgoing = sender.call_args.args[0]
                        self.assertEqual((outgoing.host, outgoing.selector), ("id.example.com", "/auth" + path))
                        self.assertNotIn(ch, "#" + "".join(map(chr, range(33))) + "\x7f")

    def test_errors_do_not_carry_secrets(self) -> None:
        with FakeChabi() as fake:
            fake.add_user("ada@example.com", "right")
            transport = UrllibTransport(fake.url)
            body = {"client_id": fake.client_id, "email": "ada@example.com", "password": "PW-MARKER"}
            with self.assertRaises(ChabiApiError) as caught:
                read(transport(build("POST", "/api/v1/auth/login", body=body)))
            self.assertEqual(caught.exception.code, "invalid_credentials")
            self.assert_no_marker(shown(caught.exception))

            # No answer in time: the error names the method and the path, nothing sent.
            fake.delay("/api/v1/auth/login", 0.5)
            slow = UrllibTransport(fake.url, timeout=0.05)
            request = build(
                "POST",
                "/api/v1/auth/login?hint=SECRET-MARKER",
                body=body,
                authorization="Basic SECRET-MARKER",
                headers={"X-Forwarded-For": "RT-MARKER"},
            )
            with self.assertRaises(ChabiUnavailableError) as unavailable:
                slow(request)
            self.assertIn("POST /api/v1/auth/login", str(unavailable.exception))
            self.assert_no_marker(shown(unavailable.exception))
            self.assert_no_marker(unavailable.exception.message)

            # An answer that is not Chabi's: its body is not quoted.
            fake.garbage = b"AT-MARKER not json"
            with self.assertRaises(ChabiUnavailableError) as garbage:
                read(transport(build("GET", "/garbage", bearer="AT-MARKER")))
            self.assert_no_marker(shown(garbage.exception))

        # Nobody listening.
        gone = UrllibTransport(f"http://127.0.0.1:{closed_port()}", timeout=2.0)
        with self.assertRaises(ChabiUnavailableError) as refused:
            gone(build("POST", "/api/v1/auth/refresh", body={"refresh_token": "RT-MARKER"}, bearer="AT-MARKER"))
        self.assert_no_marker(shown(refused.exception))
        self.assert_no_marker(refused.exception.message)

    def test_a_header_value_with_a_line_break_is_refused_before_sending(self) -> None:
        with FakeChabi() as fake:
            transport = UrllibTransport(fake.url)
            for bad in ("AT\nMARKER", "AT\rMARKER", "AT\r\nX-Evil: MARKER", "AT\x00MARKER"):
                with self.assertRaises(ValueError) as built:
                    build("GET", "/api/v1/users/me", bearer=bad)
                self.assert_no_marker(shown(built.exception))
                # A request that did not come from build() is checked again by the transport.
                for headers in (
                    {"Authorization": "Bearer " + bad},
                    {"X-Forwarded-For": bad},
                    {"X-Evil\r\nMARKER": "1"},
                ):
                    with self.assertRaises(ValueError) as sent:
                        transport(Request("GET", "/api/v1/users/me", headers, None))
                    self.assert_no_marker(shown(sent.exception))
            self.assertEqual(fake.requests, [])

    def test_a_transport_failure_is_not_the_cause(self) -> None:
        class Loud(OSError):
            def __init__(self) -> None:
                super().__init__(104, "reset while sending Bearer AT-MARKER")
                self.request_body = b'{"password":"PW-MARKER"}'
                self.filename = "MARKER"

        failures: tuple[BaseException, ...] = (
            Loud(),
            urllib.error.URLError(Loud()),
            urllib.error.URLError("MARKER in a reason that is text"),
            TimeoutError("timed out reading MARKER"),
            ValueError("Invalid header value b'Bearer AT\\nMARKER'"),
            RuntimeError("MARKER"),
        )
        transport = UrllibTransport("https://id.example.com")
        request = build("POST", "/api/v1/auth/login", body={"password": "PW-MARKER"}, bearer="AT-MARKER")
        for failure in failures:
            with mock.patch.object(_http, "_SEND", mock.Mock(side_effect=failure)):
                with self.assertRaises(ChabiUnavailableError) as caught:
                    transport(request)
            e = caught.exception
            self.assertEqual(e.code, "unavailable")
            self.assert_no_marker(shown(e))
            cause = e.__cause__
            assert isinstance(cause, _http.TransportFailure)
            self.assertIsNone(cause.__cause__)
            self.assertIsNone(cause.__context__)
            self.assertIsNone(e.__context__)
            inner = failure.reason if isinstance(failure, urllib.error.URLError) else failure
            if isinstance(inner, BaseException):
                self.assertIn(type(inner).__name__, cause.name)
                self.assertIn(type(inner).__name__, shown(e))
            self.assertIn(type(failure).__name__, cause.name)
        with mock.patch.object(_http, "_SEND", mock.Mock(side_effect=Loud())):
            with self.assertRaises(ChabiUnavailableError) as caught:
                transport(request)
        cause = caught.exception.__cause__
        assert isinstance(cause, _http.TransportFailure)
        self.assertEqual((cause.name, cause.errno), ("Loud", 104))


if __name__ == "__main__":
    unittest.main()
