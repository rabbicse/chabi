"""No error shows a secret of the request, also when what answers repeats it.

The rule and most of the cases are those of the Go SDK
(``TestAnErrorTextNeverQuotesASecretOfTheRequest``).
"""

from __future__ import annotations

import asyncio
import base64
import json
import unittest
import urllib.parse
from typing import Any

from chabi import ChabiApiError, ChabiError, ChabiUnavailableError
from chabi._http import exchange
from chabi._wire import Request, Response, build, read
from chabi.aio import _exchange
from tests.test_client import shown

TOKEN = "eyJhbGci.TOKEN-MARKER.c2ln"
SECRET = 'p "w"/\u00e9&MARKER+1'
BASIC = base64.b64encode(b"app:CLIENT-MARKER").decode()
HIDDEN = "status 400; the message repeats a secret of the request and is not shown"


def post(**body: Any) -> Request:
    return build("POST", "/x", body=body)


def form(name: str, value: str) -> Request:
    return build("POST", "/x", form={"client_id": "app", name: value})


def get(path: str) -> Request:
    return build("GET", path)


def bearer(token: str = TOKEN) -> Request:
    return build("GET", "/x", bearer=token)


def both(request: Request, response: Response) -> tuple[Response, Response]:
    """The answer as each of the two clients gets it, over a transport of the application."""

    async def later(_: Request) -> Response:
        return response

    return exchange(lambda _: response, request), asyncio.run(_exchange(later, request))


class SecretsOfTheRequestTest(unittest.TestCase):
    def errors(
        self, request: Request, status: int, code: str, message: str, request_id: str | None = None
    ) -> list[ChabiApiError]:
        """The errors for this answer, in both of Chabi's shapes and from both clients."""
        found = []
        for answer in (
            {"error": {"code": code, "message": message}, "meta": {"request_id": request_id or message}},
            {"error": code, "error_description": message},
        ):
            body = json.dumps(answer).encode()
            for response in both(request, Response(status, {"x-request-id": request_id or message}, body)):
                with self.assertRaises(ChabiApiError) as caught:
                    read(response)
                found.append(caught.exception)
        return found

    def assert_clean(self, error: BaseException, *markers: str) -> None:
        text = (shown(error) + repr(vars(error))).lower()
        for marker in markers:
            self.assertNotIn(marker.lower(), text)

    def test_a_message_or_a_request_id_that_repeats_one_is_not_shown(self) -> None:
        plain = json.dumps(SECRET, ensure_ascii=False)
        cases: dict[str, tuple[Request, str]] = {
            "a bearer token with its scheme": (bearer(), f"Bearer {TOKEN}"),
            "a bearer token without its scheme": (bearer(), TOKEN),
            "a bearer token in lower case": (bearer(), TOKEN.lower()),
            "the Basic value alone": (build("POST", "/x", authorization=f"Basic {BASIC}"), BASIC),
            "the client secret alone": (build("POST", "/x", authorization=f"Basic {BASIC}"), "CLIENT-MARKER"),
            "a client secret in the form": (form("client_secret", "MARKER"), "MARKER"),
            "a refresh token alone, JSON": (post(client_id="app", refresh_token=TOKEN), TOKEN),
            "a refresh token alone, a form": (form("refresh_token", TOKEN), TOKEN),
            "a verifier": (form("code_verifier", TOKEN), TOKEN),
            "a password": (post(password=SECRET), SECRET),
            "an MFA code": (post(mfa_code="493817"), "493817"),
            "a code that is a number": (post(code=493817), "493817"),
            "a member this SDK does not know": (post(new_thing="MARKER"), "MARKER"),
            "a member further in": (post(a=[{"password": "MARKER"}], email="a@example.com"), "MARKER"),
            "a value of the query": (get("/x?token=MARKER%2B1&q=1"), "MARKER+1"),
            "a value with a semicolon": (get("/x?q=1&token=ab;MARKER"), "ab;MARKER"),
            "a value after a semicolon": (get("/x?scope=ab;token=MARKER"), "MARKER"),
            "a query that is only a value": (get("/x?MARKER%2B1"), "MARKER+1"),
            "the same as it was sent": (get("/x?q=1&MARKER%2B1="), "MARKER%2B1"),
            "JSON": (post(password=SECRET), plain),
            "JSON in ASCII": (post(password=SECRET), json.dumps(SECRET)),
            "JSON as Go writes it": (post(password=SECRET), plain.replace("&", r"\u0026")),
            "escaped as in a form": (post(password=SECRET), urllib.parse.quote_plus(SECRET)),
            "escaped as in a path": (post(password=SECRET), urllib.parse.quote(SECRET, safe="").lower()),
            "escaped as Go does it in a path": (post(password=SECRET), urllib.parse.quote(SECRET, safe="$&+=:@")),
            "a secret beside a limit": (get("/x?limit=1&token=MARKER&offset=2"), "MARKER"),
            "after a limit and a semicolon": (get("/x?limit=1;token=MARKER"), "MARKER"),
            "a password beside a description": (post(description="d", limit=1, password="MARKER"), "MARKER"),
            "a password beside half of a pair": (post(name="n", other="\ud800", password="MARKER"), "MARKER"),
        }
        for name, (request, echo) in cases.items():
            with self.subTest(name):
                for error in self.errors(request, 400, "invalid_input", f"read {echo}: no", echo):
                    self.assertEqual((error.code, error.message, error.request_id), ("invalid_input", HIDDEN, None))
                    self.assert_clean(error, "MARKER", "493817", BASIC)

    def test_a_short_value_of_the_body_hides_only_a_request_id_that_is_all_of_it(self) -> None:
        short, long = "123456-MARKER-5", "123456-MARKER-56"
        self.assertEqual((len(short), len(long)), (15, 16))
        for name, request, value, shown_in_part in (
            ("JSON", post(password=short), short, True),
            ("JSON", post(password=long), long, False),
            ("a form", form("code_verifier", short), short, True),
            ("a form", form("code_verifier", long), long, False),
            # A credential is looked for inside an ID whatever its length, and so is the query.
            ("a bearer token", bearer(short), short, False),
            ("Basic", build("POST", "/x", authorization=f"Basic {BASIC}"), "CLIENT-MARKER", False),
            ("a client secret in JSON", post(Client_Secret=short), short, False),
            ("a client secret in a form", form("client_secret", short), short, False),
            ("the query", get(f"/x?token={short}"), short, False),
        ):
            for request_id, is_shown in ((value, False), (value.lower(), False), (f"req-{value}-1", shown_in_part)):
                with self.subTest(name, request_id=request_id):
                    for error in self.errors(request, 400, "invalid_input", "m", request_id):
                        self.assertEqual(error.request_id, request_id if is_shown else None)

    def test_a_secret_is_not_taken_for_a_code(self) -> None:
        long = "rt_0123456789-MARKER"
        for request, code in (
            (form("refresh_token", "rt_MARKER"), "rt_MARKER"),
            (form("refresh_token", long), f"unknown_token.{long}"),
            (form("refresh_token", long), f"{long.lower()}_is_wrong"),
            (bearer(), TOKEN),
            (bearer(), f"Bearer {TOKEN}"),
            (post(password="MARKER"), "the password MARKER is wrong"),
        ):
            with self.subTest(code):
                for error in self.errors(request, 400, code, "m"):
                    self.assertEqual((error.code, error.status), ("unexpected", 400))
                    self.assert_clean(error, "MARKER")
                for response in both(request, Response(200, {}, json.dumps({"error": code}).encode())):
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        read(response, plain=True)
                    self.assertEqual(caught.exception.code, "invalid_response")
                    self.assert_clean(caught.exception, "MARKER")
        # A short one may well be a part of a good code.
        for password in ("invalid", "input", "Invalid_Input"):
            for error in self.errors(post(password=password), 400, "invalid_input", "m"):
                self.assertEqual(error.code, "invalid_input")

    def test_what_is_no_secret_is_shown(self) -> None:
        message = "no app_1, a@example.com, Ada, openid, d or 20; true or null"
        body = {"client_id": "app_1", "email": "a@example.com", "name": "Ada", "scope": "openid", "description": "d", "limit": 20}
        for request in (
            post(**body, password="", token=None, remember_device=True),
            get("/x?email=&scope&client_id=app_1&limit=20"),
        ):
            for error in self.errors(request, 400, "invalid_input", message):
                self.assertEqual((error.message, error.request_id), (message, message))

    def test_a_path_that_holds_one_is_not_shown(self) -> None:
        def broken(_: Request) -> Response:
            raise OSError("no")

        for path in (f"/a/{TOKEN}/b", f"/a/x{TOKEN}"):
            with self.assertRaises(ChabiUnavailableError) as caught:
                exchange(broken, build("GET", path, bearer=TOKEN))
            self.assert_clean(caught.exception, "MARKER")
        with self.assertRaises(ChabiUnavailableError) as caught:
            exchange(broken, build("GET", "/a/b", bearer=TOKEN))
        self.assertIn("GET /a/b", str(caught.exception))

    def test_an_answer_does_not_print_the_request(self) -> None:
        for response in both(bearer(), Response(200, {}, b"{}")):
            self.assertEqual(repr(response), "Response(status=200)")
            self.assertEqual(response, Response(200, {}, b"{}"))

    def test_an_answer_that_is_not_chabis_is_not_quoted(self) -> None:
        for body in (f"Bearer {TOKEN}", json.dumps(TOKEN), json.dumps({"error": {"message": TOKEN}})):
            for response in both(bearer(), Response(400, {"x-request-id": TOKEN}, body.encode())):
                with self.assertRaises(ChabiError) as caught:
                    read(response)
                self.assert_clean(caught.exception, "MARKER")


if __name__ == "__main__":
    unittest.main()
