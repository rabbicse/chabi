"""The wire rules: how a request is built and how an answer is read. No server."""

from __future__ import annotations

import json
import traceback
import unittest
from typing import Any, Mapping

from chabi import ChabiApiError, ChabiUnavailableError, MfaRequiredError
from chabi._wire import MAX_BODY_BYTES, Request, Response, build, read


def answer(status: int, payload: Any, headers: Mapping[str, str] | None = None) -> Response:
    return Response(status, dict(headers or {}), json.dumps(payload).encode("utf-8"))


def shown(error: BaseException) -> str:
    """Everything a log line or a traceback would print of the error."""
    return str(error) + repr(error) + repr(error.args) + "".join(traceback.format_exception(error))

class WireTest(unittest.TestCase):
    def test_the_envelopes_data_is_returned(self) -> None:
        data = read(answer(200, {"data": {"id": "usr_1"}, "meta": {"request_id": "req_1"}}))
        self.assertEqual(data, {"id": "usr_1"})
        self.assertEqual(read(answer(201, {"data": [1, 2], "meta": {}})), [1, 2])
        # Chabi leaves "data" out when there is none.
        self.assertIsNone(read(answer(200, {"meta": {"request_id": "req_1"}})))

    def test_an_envelope_error_becomes_chabi_api_error(self) -> None:
        response = answer(
            401,
            {
                "error": {"code": "invalid_credentials", "message": "invalid email or password"},
                "meta": {"request_id": "req_7"},
            },
            {"x-request-id": "req_header"},
        )
        with self.assertRaises(ChabiApiError) as caught:
            read(response)
        e = caught.exception
        self.assertIs(type(e), ChabiApiError)
        self.assertEqual(
            (e.status, e.code, e.message), (401, "invalid_credentials", "invalid email or password")
        )
        self.assertEqual(e.request_id, "req_7")
        self.assertIsNone(e.retry_after)
        self.assertEqual(dict(e.details), {})

        # Without meta, the request ID is the header's.
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(404, {"error": {"code": "not_found", "message": "m"}}, {"x-request-id": "req_h"}))
        self.assertEqual(caught.exception.request_id, "req_h")

        # details keeps string values only; an MFA answer becomes MfaRequiredError.
        with self.assertRaises(ChabiApiError) as caught:
            read(
                answer(
                    400,
                    {
                        "error": {
                            "code": "validation_failed",
                            "message": "m",
                            "details": {"email": "bad", "n": 3, "nested": {"a": "b"}},
                        }
                    },
                )
            )
        self.assertEqual(dict(caught.exception.details), {"email": "bad"})
        with self.assertRaises(MfaRequiredError) as mfa:
            read(
                answer(
                    401,
                    {
                        "error": {
                            "code": "mfa_required",
                            "message": "m",
                            "details": {"mfa_token": "MFA-MARKER", "expires_in": "300"},
                        }
                    },
                )
            )
        self.assertEqual(mfa.exception.mfa_token, "MFA-MARKER")
        self.assertEqual(mfa.exception.expires_in, 300)
        self.assertNotIn("MFA-MARKER", str(mfa.exception) + repr(mfa.exception))

        # An error is an error whatever the status, also with plain=True.
        for plain in (False, True):
            with self.assertRaises(ChabiApiError):
                read(answer(200, {"error": {"code": "forbidden", "message": "m"}}), plain=plain)

        # A status that is not a success, with neither shape.
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(500, {"data": {"access_token": "AT-MARKER"}}))
        self.assertEqual((caught.exception.status, caught.exception.code), (500, "unexpected"))
        self.assertNotIn("AT-MARKER", str(caught.exception) + repr(caught.exception))
        with self.assertRaises(ChabiApiError) as caught:
            read(Response(502, {}, b""))
        self.assertEqual((caught.exception.status, caught.exception.code), (502, "unexpected"))

        # An error object without a code is not Chabi's shape.
        for error in ({"message": "m"}, {"code": 7, "message": "m"}, {"code": "", "message": "m"}):
            with self.assertRaises(ChabiUnavailableError) as bad:
                read(answer(400, {"error": error}))
            self.assertEqual(bad.exception.code, "invalid_response")

    def test_retry_after_is_read(self) -> None:
        body = {"error": {"code": "rate_limited", "message": "slow down"}}
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(429, body, {"retry-after": "7"}))
        self.assertEqual(caught.exception.retry_after, 7)
        self.assertEqual(caught.exception.code, "rate_limited")
        for value in ("soon", "", "-1", "7.5", "Wed, 21 Oct 2026 07:28:00 GMT"):
            with self.assertRaises(ChabiApiError) as caught:
                read(answer(429, body, {"retry-after": value}))
            self.assertIsNone(caught.exception.retry_after, value)
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(429, body))
        self.assertIsNone(caught.exception.retry_after)

    def test_the_token_endpoints_error_shape_is_read(self) -> None:
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(400, {"error": "invalid_grant", "error_description": "x"}), plain=True)
        e = caught.exception
        self.assertEqual((e.status, e.code, e.message), (400, "invalid_grant", "x"))
        # Without a description the message is the code.
        with self.assertRaises(ChabiApiError) as caught:
            read(answer(401, {"error": "invalid_client"}, {"x-request-id": "req_9"}))
        e = caught.exception
        self.assertEqual((e.status, e.code, e.message), (401, "invalid_client", "invalid_client"))
        self.assertEqual(e.request_id, "req_9")

    def test_a_204_is_none(self) -> None:
        self.assertIsNone(read(Response(204, {}, b"")))
        self.assertIsNone(read(Response(200, {}, b"")))
        self.assertIsNone(read(Response(204, {}, b""), plain=True))

    def test_an_answer_that_is_not_chabis_is_invalid_response(self) -> None:
        big = b'{"data":"' + b"a" * (2 * 1024 * 1024) + b'"}'
        just_over = b'{"data":"' + b"a" * (MAX_BODY_BYTES - 10) + b'"}'
        self.assertEqual(len(just_over), MAX_BODY_BYTES + 1)
        bodies = (b"not json", b"[]", b'"text"', b"null", b"7", b"\xff\xfe", big, just_over)
        for status in (200, 400, 502):
            for plain in (False, True):
                for body in bodies:
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        read(Response(status, {}, body), plain=plain)
                    self.assertEqual(caught.exception.code, "invalid_response")
                    # The answer itself is not quoted in the error.
                    self.assertLess(len(str(caught.exception)), 200)
                    self.assertNotIn("not json", str(caught.exception))
        # A body of exactly the limit is read.
        at_limit = b'{"data":"' + b"a" * (MAX_BODY_BYTES - 11) + b'"}'
        self.assertEqual(len(at_limit), MAX_BODY_BYTES)
        self.assertEqual(len(read(Response(200, {}, at_limit))), MAX_BODY_BYTES - 11)

    def test_plain_answers_are_returned_whole(self) -> None:
        tokens = {"access_token": "a", "token_type": "Bearer", "expires_in": 900}
        self.assertEqual(read(answer(200, tokens), plain=True), tokens)
        keys = {"keys": []}
        self.assertEqual(read(answer(200, keys), plain=True), keys)
        # Without plain, the same answer is not an envelope: it has no "data" and no "meta".
        with self.assertRaises(ChabiUnavailableError) as caught:
            read(answer(200, tokens))
        self.assertEqual(caught.exception.code, "invalid_response")

    def test_build_refuses_mixed_bodies_and_header_injection(self) -> None:
        request = build("post", "/api/v1/auth/login", body={"email": "a@b.c", "password": "pw"})
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.path, "/api/v1/auth/login")
        self.assertEqual(json.loads(request.body or b""), {"email": "a@b.c", "password": "pw"})
        self.assertEqual(
            dict(request.headers), {"Accept": "application/json", "Content-Type": "application/json"}
        )

        request = build("POST", "/api/v1/oauth/token", form={"grant_type": "x y", "code": "a&b"})
        self.assertEqual(request.body, b"grant_type=x+y&code=a%26b")
        self.assertEqual(request.headers["Content-Type"], "application/x-www-form-urlencoded")

        request = build("GET", "/api/v1/users/me", bearer="at")
        self.assertIsNone(request.body)
        self.assertEqual(
            dict(request.headers), {"Accept": "application/json", "Authorization": "Bearer at"}
        )
        request = build("GET", "/x", authorization="Basic abc", headers={"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(request.headers["Authorization"], "Basic abc")
        self.assertEqual(request.headers["X-Forwarded-For"], "1.2.3.4")

        with self.assertRaises(TypeError):
            build("POST", "/x", body={}, form={})
        with self.assertRaises(TypeError):
            build("GET", "/x", bearer="a", authorization="Basic b")
        for path in (
            "x",
            "",
            "https://evil.example.com/x",
            "/a b",
            "/a\r\nHost: evil",
            "/a\x00",
            "//evil.example.com/x",
            "/..",
            "/a/../b",
            "/a/./b",
            "/%2e%2E/b",
            "/a%2f..%2fb",
            "/a%5c..%5cb",
            "/a\\b",
        ):
            with self.assertRaises(ValueError, msg=path):
                build("GET", path)
        self.assertEqual(build("GET", "/a..b/...?next=/../c").path, "/a..b/...?next=/../c")
        self.assertEqual(build("POST", "/x", json_text='{"a": 1}').body, b'{"a": 1}')
        with self.assertRaises(TypeError):
            build("POST", "/x", body={}, json_text="{}")
        for method in ("", "GET /x", "G\r\nET"):
            with self.assertRaises(ValueError):
                build(method, "/x")

        injections: tuple[dict[str, Any], ...] = (
            {"bearer": "AT-MARKER\r\nX-Evil: 1"},
            {"bearer": "AT-MARKER\nX-Evil: 1"},
            {"authorization": "Basic AT-MARKER\rX-Evil: 1"},
            {"headers": {"User-Agent": "AT-MARKER\r\nX-Evil: 1"}},
            {"headers": {"X-Evil\r\nAT-MARKER": "1"}},
            {"headers": {"X Evil": "1"}},
            {"headers": {"": "1"}},
        )
        for arguments in injections:
            with self.assertRaises(ValueError) as caught:
                build("GET", "/x", **arguments)
            self.assertNotIn("AT-MARKER", str(caught.exception))
        # A header may be given once, whatever its case.
        for name in ("authorization", "ACCEPT", "content-type"):
            with self.assertRaises(ValueError):
                build("POST", "/x", body={}, bearer="a", headers={name: "x"})

    def test_a_parse_error_is_not_kept_with_the_answer(self) -> None:
        # The parser's error holds the whole body: it is neither cause nor context.
        for body in (b'{"refresh_token": "RT-MARKER" oops', b"RT-MARKER \xff\xfe"):
            with self.assertRaises(ChabiUnavailableError) as caught:
                read(Response(200, {}, body))
            error = caught.exception
            self.assertEqual(error.code, "invalid_response")
            self.assertIsNone(error.__cause__)
            self.assertIsNone(error.__context__)
            self.assertNotIn("RT-MARKER", shown(error))

    def test_a_form_value_that_cannot_be_encoded_is_not_quoted(self) -> None:
        for form in (
            {"client_secret": "SECRET-MARKER\ud800"},
            {"SECRET-MARKER\udfff": "x"},
        ):
            with self.assertRaises(ValueError) as caught:
                build("POST", "/oauth2/token", form=form)
            error = caught.exception
            self.assertIs(type(error), ValueError)
            self.assertIsNone(error.__cause__)
            self.assertIsNone(error.__context__)
            self.assertNotIn("SECRET-MARKER", shown(error))

    def test_requests_and_answers_do_not_show_secrets_in_repr(self) -> None:
        request = build("POST", "/api/v1/auth/login", body={"password": "PW-MARKER"}, bearer="AT-MARKER")
        self.assertIsInstance(request, Request)
        self.assertEqual(repr(request), "Request(method='POST', path='/api/v1/auth/login')")
        response = Response(200, {"set-cookie": "RT-MARKER"}, b'{"data":{"refresh_token":"RT-MARKER"}}')
        self.assertEqual(repr(response), "Response(status=200)")
        self.assertEqual(str(response), "Response(status=200)")


if __name__ == "__main__":
    unittest.main()
