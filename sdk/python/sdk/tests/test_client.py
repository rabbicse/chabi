"""The client for public applications, and the operations it is made of."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import time
import traceback
import unittest
import urllib.parse
from dataclasses import replace
from typing import Any, Callable, Iterator

import jwt

from chabi import ChabiApiError, ChabiUnavailableError, MfaRequiredError, Tokens, _ops
from chabi._http import TransportFailure, UrllibTransport
from chabi._wire import Request, Response
from chabi.client import ConfidentialClient, PublicClient
from chabi.pkce import create_pkce
from tests.fake_chabi import INVITATION_TOKEN, FakeChabi

REDIRECT = "https://app.example.com/callback"
REGISTER = "/api/v1/auth/register"
LOGIN = "/api/v1/auth/login"
LOGIN_MFA = "/api/v1/auth/login/mfa"
REFRESH = "/api/v1/auth/refresh"
LOGOUT = "/api/v1/auth/logout"
CONFIRM = "/api/v1/auth/email-verification/confirm"
ME = "/api/v1/users/me"
AUTHORIZE = "/api/v1/oauth/authorize"
TOKEN = "/api/v1/oauth/token"

EMAIL = "ada@example.com"
MFA_EMAIL = "grace@example.com"
PASSWORD = "a long enough password"
PAIR = {"email": EMAIL, "password": PASSWORD}
MFA_PAIR = {"email": MFA_EMAIL, "password": PASSWORD}


def shown(error: BaseException) -> str:
    """Everything a log line or a traceback would print of the error."""
    return str(error) + repr(error) + repr(error.args) + "".join(traceback.format_exception(error))


def body_of(request: dict[str, Any]) -> dict[str, Any]:
    """The members of a recorded request's body, JSON or form."""
    if not request["body"]:
        return {}
    text = request["body"].decode("utf-8")
    if request["headers"]["content-type"] == "application/json":
        body = json.loads(text)
        assert isinstance(body, dict)
        return body
    return dict(urllib.parse.parse_qsl(text, strict_parsing=True))


def sent(fake: FakeChabi, path: str) -> list[dict[str, Any]]:
    return [request for request in fake.requests if request["path"] == path]


def last(fake: FakeChabi, path: str) -> dict[str, Any]:
    return body_of(sent(fake, path)[-1])


def without(*names: str) -> Callable[[Any], Any]:
    return lambda data: {name: value for name, value in data.items() if name not in names}


def having(**members: Any) -> Callable[[Any], Any]:
    return lambda data: {**data, **members}


@contextlib.contextmanager
def signed_up() -> Iterator[tuple[FakeChabi, PublicClient]]:
    with FakeChabi() as fake:
        fake.add_user(EMAIL, PASSWORD, name="Ada", roles=("member",), permissions=("notes:read",))
        fake.add_user(MFA_EMAIL, PASSWORD, mfa=True)
        yield fake, PublicClient(fake.url, fake.client_id)


class ClientTest(unittest.TestCase):
    def refused(self, call: Callable[[], Any], code: str) -> ChabiApiError:
        with self.assertRaises(ChabiApiError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def invalid_response(self, call: Callable[[], Any], what: str = "") -> ChabiUnavailableError:
        with self.assertRaises(ChabiUnavailableError, msg=what) as caught:
            call()
        self.assertEqual(caught.exception.code, "invalid_response", what)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)
        return caught.exception

    def assert_clean(self, error: BaseException, *markers: str) -> None:
        text = shown(error)
        for marker in markers:
            self.assertGreaterEqual(len(marker), 6)
            self.assertNotIn(marker, text)

    def test_register_login_profile_logout(self) -> None:
        with signed_up() as (fake, client):
            self.assertEqual(client.origin, fake.url)

            user = client.register("new@example.com", PASSWORD, "New")
            self.assertEqual((user.email, user.name, user.email_verified), ("new@example.com", "New", False))
            self.assertEqual(user.id, user.raw["id"])
            self.assertEqual(user.raw["status"], "active")
            self.assertEqual(
                last(fake, REGISTER),
                {"email": "new@example.com", "password": PASSWORD, "name": "New", "client_id": fake.client_id},
            )
            taken = self.refused(lambda: client.register("new@example.com", PASSWORD), "email_taken")
            self.assertEqual(taken.status, 409)
            # No name: no member.
            self.assertEqual(
                last(fake, REGISTER),
                {"email": "new@example.com", "password": PASSWORD, "client_id": fake.client_id},
            )

            before = time.time()
            tokens = client.login(EMAIL, PASSWORD)
            after = time.time()
            self.assertIsInstance(tokens, Tokens)
            self.assertEqual(tokens.access_token, tokens.raw["access_token"])
            self.assertEqual((tokens.token_type, tokens.expires_in), ("Bearer", 900))
            self.assertTrue(before + 900 <= tokens.expires_at <= after + 900)
            self.assertEqual(tokens.refresh_token, tokens.raw["refresh_token"])
            self.assertEqual(tokens.refresh_expires_in, 2592000)
            self.assertEqual(tokens.session_id, tokens.raw["session_id"])
            self.assertIsNone(tokens.id_token)
            self.assertIsNone(tokens.device)
            assert tokens.user is not None and tokens.refresh_token is not None
            self.assertEqual((tokens.user.email, tokens.user.name), (EMAIL, "Ada"))
            self.assertTrue(tokens.user.email_verified)
            self.assertEqual(last(fake, LOGIN), {**PAIR, "client_id": fake.client_id})

            wrong = self.refused(lambda: client.login(EMAIL, "not the password"), "invalid_credentials")
            self.assertEqual(wrong.status, 401)
            client.login(EMAIL, PASSWORD, device_token="dev_1")
            self.assertEqual(
                last(fake, LOGIN), {**PAIR, "device_token": "dev_1", "client_id": fake.client_id}
            )

            profile = client.profile(tokens.access_token)
            self.assertEqual((profile.id, profile.email), (tokens.user.id, EMAIL))
            self.assertEqual((profile.roles, profile.permissions), (("member",), ("notes:read",)))
            self.assertEqual(profile.raw["roles"], ["member"])
            me = sent(fake, ME)[-1]
            self.assertEqual((me["method"], me["body"]), ("GET", b""))
            self.assertEqual(me["headers"]["authorization"], f"Bearer {tokens.access_token}")

            client.logout(tokens.refresh_token)
            self.assertEqual(
                last(fake, LOGOUT), {"refresh_token": tokens.refresh_token, "client_id": fake.client_id}
            )
            self.refused(lambda: client.profile(tokens.access_token), "invalid_token")
            self.refused(lambda: client.refresh(str(tokens.refresh_token)), "invalid_refresh_token")

            # Every call named the application by its client ID alone; only the profile has a header.
            self.assertGreaterEqual(len(fake.requests), 9)
            for request in fake.requests:
                if request["path"] == ME:
                    continue
                self.assertEqual(body_of(request)["client_id"], fake.client_id, request["path"])
                self.assertNotIn("client_secret", body_of(request))
                self.assertNotIn("authorization", request["headers"])

    def test_the_public_client_refuses_a_client_secret(self) -> None:
        build: Any = PublicClient
        for name in ("client_secret", "clientSecret", "secret", "authorization", "headers"):
            with self.assertRaises(TypeError) as caught:
                build("https://id.example.com", "app", **{name: "SECRET-MARKER"})
            self.assert_clean(caught.exception, "SECRET-MARKER")
        with self.assertRaises(TypeError) as caught:
            build("https://id.example.com", "app", "SECRET-MARKER")
        self.assert_clean(caught.exception, "SECRET-MARKER")

        with signed_up() as (fake, client):
            # Everything the client can do, once.
            client.register("new@example.com", PASSWORD)
            first = client.login(EMAIL, PASSWORD)
            second = client.refresh(str(first.refresh_token))
            client.profile(second.access_token)
            third = client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD, scope="openid")
            pkce = create_pkce()
            authorization = client.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD)
            client.exchange_code(authorization.code, REDIRECT, pkce.verifier)
            with self.assertRaises(MfaRequiredError) as step:
                client.login(MFA_EMAIL, PASSWORD)
            client.login_mfa(step.exception.mfa_token, fake.mfa_code)
            client.request("GET", ME, bearer=second.access_token)
            client.request("POST", LOGIN, body=PAIR)
            client.logout(str(second.refresh_token))
            client.logout(str(third.refresh_token))

            self.assertGreaterEqual(len(fake.requests), 13)
            for request in fake.requests:
                self.assertNotIn("client_secret", body_of(request))
                self.assertNotIn(b"secret", request["body"].lower())
                header = request["headers"].get("authorization")
                if request["path"] == ME:
                    self.assertRegex(header, r"\ABearer [A-Za-z0-9._-]+\Z")
                else:
                    self.assertIsNone(header, request["path"])

    def test_the_options_are_checked_when_the_client_is_made(self) -> None:
        for arguments in (
            {"client_id": ""},
            {"issuer": ""},
            {"timeout": 0},
            {"timeout": float("nan")},
            {"base_url": "http://id.example.com"},
            {"base_url": "https://user:PW-MARKER@id.example.com"},
            {"base_url": "id.example.com"},
        ):
            options: dict[str, Any] = {"base_url": "https://id.example.com", "client_id": "app", **arguments}
            for transport in (None, UrllibTransport("https://id.example.com")):
                # Another transport does not turn the checks off.
                with self.subTest(arguments=arguments):
                    with self.assertRaises(ValueError) as caught:
                        PublicClient(transport=transport, **options)
                    self.assert_clean(caught.exception, "PW-MARKER")
        wrong: Any = None
        with self.assertRaises(TypeError):
            PublicClient("https://id.example.com", wrong)
        PublicClient("http://id.example.com", "app", allow_insecure_http=True)

    def test_a_second_step_is_reported_as_mfa_required_error(self) -> None:
        with signed_up() as (fake, client):
            with self.assertRaises(MfaRequiredError) as caught:
                client.login(MFA_EMAIL, PASSWORD)
            step = caught.exception
            self.assertEqual((step.code, step.status, step.expires_in), ("mfa_required", 401, 300))
            self.assertTrue(step.mfa_token)

            self.refused(lambda: client.login_mfa(step.mfa_token, "000000"), "invalid_mfa_code")
            self.assertEqual(
                last(fake, LOGIN_MFA),
                {"mfa_token": step.mfa_token, "mfa_code": "000000", "client_id": fake.client_id},
            )
            # The same mfa_token is still good after a wrong code, and spent by a right one.
            tokens = client.login_mfa(
                step.mfa_token, fake.mfa_code, device_token="dev_1", remember_device=False
            )
            self.assertEqual(
                last(fake, LOGIN_MFA),
                {
                    "mfa_token": step.mfa_token,
                    "mfa_code": fake.mfa_code,
                    "device_token": "dev_1",
                    "remember_device": False,
                    "client_id": fake.client_id,
                },
            )
            self.assertEqual(client.profile(tokens.access_token).email, MFA_EMAIL)
            self.refused(lambda: client.login_mfa(step.mfa_token, fake.mfa_code), "invalid_mfa_token")

    def test_refresh_rotates(self) -> None:
        with signed_up() as (fake, client):
            first = client.login(EMAIL, PASSWORD)
            old = str(first.refresh_token)
            second = client.refresh(old)
            self.assertTrue(second.refresh_token)
            self.assertNotEqual(second.refresh_token, old)
            self.assertEqual(second.session_id, first.session_id)
            self.assertIsNone(second.user)
            self.assertEqual(last(fake, REFRESH), {"refresh_token": old, "client_id": fake.client_id})
            self.assertEqual(client.profile(second.access_token).email, EMAIL)

            self.assertEqual(self.refused(lambda: client.refresh(old), "refresh_token_reused").status, 401)
            self.refused(lambda: client.refresh("rt_nobody-has-this"), "invalid_refresh_token")
            fake.fail_next(REFRESH, 503)
            self.refused(lambda: client.refresh("rt_nobody-has-this"), "internal_error")
            # What it is given is sent once: four calls, four requests.
            self.assertEqual(len(sent(fake, REFRESH)), 4)

    def test_pkce_sign_in(self) -> None:
        with signed_up() as (fake, client):
            tokens = client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            self.assertIsNone(tokens.id_token)
            self.assertIsNone(tokens.scope)
            self.assertEqual([r["path"] for r in fake.requests], [AUTHORIZE, TOKEN])
            self.assertEqual(client.profile(tokens.access_token).email, EMAIL)

            asked, exchanged = (body_of(request) for request in fake.requests[:2])
            self.assertRegex(asked["state"], r"\A[A-Za-z0-9_-]{22,}\Z")
            self.assertRegex(asked["code_challenge"], r"\A[A-Za-z0-9_-]{43}\Z")
            self.assertEqual(
                asked,
                {
                    **PAIR,
                    "client_id": fake.client_id,
                    "redirect_uri": REDIRECT,
                    "response_type": "code",
                    "state": asked["state"],
                    "code_challenge": asked["code_challenge"],
                    "code_challenge_method": "S256",
                },
            )
            form_type = fake.requests[1]["headers"]["content-type"]
            self.assertEqual(form_type, "application/x-www-form-urlencoded")
            self.assertEqual(
                exchanged,
                {
                    "grant_type": "authorization_code",
                    "code": exchanged["code"],
                    "redirect_uri": REDIRECT,
                    "code_verifier": exchanged["code_verifier"],
                    "client_id": fake.client_id,
                },
            )
            digest = hashlib.sha256(exchanged["code_verifier"].encode()).digest()
            self.assertEqual(
                base64.urlsafe_b64encode(digest).rstrip(b"=").decode(), asked["code_challenge"]
            )

            # Each sign-in has a state and a verifier of its own; openid gives an ID token.
            with_id = client.sign_in_with_pkce(
                REDIRECT, email=EMAIL, password=PASSWORD, scope="openid email"
            )
            again = last(fake, AUTHORIZE)
            self.assertEqual(again["scope"], "openid email")
            self.assertNotEqual(again["state"], asked["state"])
            self.assertNotEqual(again["code_challenge"], asked["code_challenge"])
            self.assertNotEqual(last(fake, TOKEN)["code_verifier"], exchanged["code_verifier"])
            self.assertEqual(with_id.scope, "openid email")
            self.assertTrue(with_id.id_token)
            self.assertEqual(with_id.id_token, with_id.raw["id_token"])

    def test_pkce_sign_in_with_a_second_step(self) -> None:
        with signed_up() as (fake, client):
            with self.assertRaises(MfaRequiredError) as caught:
                client.sign_in_with_pkce(REDIRECT, email=MFA_EMAIL, password=PASSWORD)
            mfa_token = caught.exception.mfa_token
            self.refused(
                lambda: client.sign_in_with_pkce(REDIRECT, mfa_token=mfa_token, mfa_code="000000"),
                "invalid_mfa_code",
            )
            self.assertEqual(sent(fake, TOKEN), [])
            tokens = client.sign_in_with_pkce(
                REDIRECT, mfa_token=mfa_token, mfa_code=fake.mfa_code, remember_device=True
            )
            self.assertEqual(client.profile(tokens.access_token).email, MFA_EMAIL)
            step = last(fake, AUTHORIZE)
            self.assertEqual((step["mfa_token"], step["mfa_code"]), (mfa_token, fake.mfa_code))
            self.assertIs(step["remember_device"], True)
            # The second step goes without the first one's credentials.
            self.assertNotIn("email", step)
            self.assertNotIn("password", step)

    def test_authorize_and_exchange_code(self) -> None:
        with signed_up() as (fake, client):
            pkce = create_pkce()
            authorization = client.authorize(
                REDIRECT,
                pkce,
                email=EMAIL,
                password=PASSWORD,
                scope="openid",
                nonce="n-1",
                device_token="dev_1",
                remember_device=False,
            )
            asked = last(fake, AUTHORIZE)
            self.assertEqual(asked["code_challenge"], pkce.challenge)
            self.assertEqual((asked["scope"], asked["nonce"]), ("openid", "n-1"))
            self.assertEqual((asked["device_token"], asked["remember_device"]), ("dev_1", False))
            self.assertEqual(authorization.state, asked["state"])
            self.assertEqual((authorization.redirect_uri, authorization.expires_in), (REDIRECT, 60))
            self.assertEqual(authorization.iss, fake.issuer)
            self.assertEqual(authorization.redirect_to, authorization.raw["redirect_to"])
            self.assertIn(authorization.code, authorization.redirect_to)

            tokens = client.exchange_code(authorization.code, REDIRECT, pkce.verifier)
            claims = jwt.decode(str(tokens.id_token), options={"verify_signature": False})
            self.assertEqual(claims["nonce"], "n-1")
            # A code is good once, and only with the verifier of its challenge.
            replay = self.refused(
                lambda: client.exchange_code(authorization.code, REDIRECT, pkce.verifier), "invalid_grant"
            )
            self.assertEqual(replay.status, 400)
            other = client.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD)
            self.refused(
                lambda: client.exchange_code(other.code, REDIRECT, create_pkce().verifier), "invalid_grant"
            )

            count = len(fake.requests)
            for bad in (replace(pkce, method="plain"), replace(pkce, challenge="")):
                with self.assertRaises(ValueError) as caught:
                    client.authorize(REDIRECT, bad, email=EMAIL, password=PASSWORD)
                self.assert_clean(caught.exception, pkce.verifier, pkce.challenge)
            for nothing in (None, "text", {"challenge": pkce.challenge, "method": "S256"}):
                wrong: Any = nothing
                with self.assertRaisesRegex(TypeError, "^pkce "):
                    client.authorize(REDIRECT, wrong, email=EMAIL, password=PASSWORD)
            self.assertEqual(len(fake.requests), count)

    def test_the_device_of_a_sign_in_reaches_the_application(self) -> None:
        with signed_up() as (fake, client):
            fake.track_devices = True
            first = client.login(EMAIL, PASSWORD).device
            assert first is not None
            self.assertTrue(first.token)
            known = client.login(EMAIL, PASSWORD, device_token=first.token).device
            assert known is not None
            self.assertEqual((known.id, known.token), (first.id, None))

            # Chabi names the device in the authorization answer and not in the token answer,
            # and shows a new device's token once: it must not be lost between the two calls.
            tokens = client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            self.assertNotIn("device", tokens.raw)
            assert tokens.device is not None
            self.assertTrue(tokens.device.token)
            self.assertNotEqual(tokens.device.id, first.id)
            self.assertNotIn(str(tokens.device.token), repr(tokens))
            again = client.sign_in_with_pkce(
                REDIRECT, email=EMAIL, password=PASSWORD, device_token=tokens.device.token
            )
            assert again.device is not None
            self.assertEqual((again.device.id, again.device.token), (tokens.device.id, None))

    def test_the_authorization_answer_must_match_the_request(self) -> None:
        cases: dict[str, Callable[[Any], Any]] = {
            "another state": having(state="another-state"),
            "a longer state": lambda data: {**data, "state": data["state"] + "x"},
            "a state in another case": lambda data: {**data, "state": data["state"].swapcase()},
            "a state that is not ASCII": having(state="\u00e9t\u00e9"),
            "a state with a lone surrogate": having(state="\ud800"),
            "no state": without("state"),
            "a state that is not a string": lambda data: {**data, "state": [data["state"]]},
            "another issuer": having(iss="https://id.attacker.example"),
            "an issuer that is not ASCII": having(iss="https://\u0456d.example.com"),
            "the issuer with a slash": lambda data: {**data, "iss": data["iss"] + "/"},
            "no issuer": without("iss"),
        }
        with signed_up() as (fake, client):
            for what, change in cases.items():
                for call in (
                    lambda: client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD),
                    lambda: client.authorize(REDIRECT, create_pkce(), email=EMAIL, password=PASSWORD),
                ):
                    issued: list[dict[str, Any]] = []

                    def altered(data: Any, change: Callable[[Any], Any] = change) -> Any:
                        issued.append(data)
                        return change(data)

                    fake.alter_next(AUTHORIZE, altered)
                    error = self.invalid_response(call, what)
                    # Nothing that could be exchanged or replayed is in the error.
                    self.assert_clean(error, issued[0]["code"], issued[0]["state"], PASSWORD)
            self.assertEqual(len(sent(fake, AUTHORIZE)), 2 * len(cases))
            self.assertEqual(sent(fake, TOKEN), [])
            client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            self.assertEqual(len(sent(fake, TOKEN)), 1)

            # The issuer is the base URL without trailing slashes, or what the application said.
            for client in (
                PublicClient(fake.url + "/", fake.client_id),
                PublicClient(fake.url + "//", fake.client_id),
            ):
                client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            fake.issuer = "https://id.example.com"
            named = PublicClient(fake.url, fake.client_id, issuer="https://id.example.com")
            named.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            assumed = PublicClient(fake.url, fake.client_id)
            self.invalid_response(
                lambda: assumed.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            )

    def test_an_issuer_given_with_a_trailing_slash_is_the_same_issuer(self) -> None:
        with signed_up() as (fake, _):
            for client in (
                PublicClient(fake.url, fake.client_id, issuer=fake.issuer + "/"),
                PublicClient(fake.url + "/", fake.client_id),
                ConfidentialClient(fake.url, fake.client_id, fake.client_secret, issuer=fake.issuer + "/"),
            ):
                self.assertTrue(client.sign_in_with_pkce(REDIRECT, **PAIR).access_token)

    def test_credentials_must_be_one_pair(self) -> None:
        mfa = {"mfa_token": "MFATOKEN-MARKER", "mfa_code": "CODE-MARKER"}
        pair = {"email": EMAIL, "password": "PW-MARKER"}
        cases: tuple[dict[str, str], ...] = (
            {},
            {"email": EMAIL},
            {"password": "PW-MARKER"},
            {"mfa_token": "MFATOKEN-MARKER"},
            {"mfa_code": "CODE-MARKER"},
            {"email": EMAIL, "mfa_token": "MFATOKEN-MARKER"},
            {"password": "PW-MARKER", "mfa_code": "CODE-MARKER"},
            {**pair, "mfa_token": "MFATOKEN-MARKER"},
            {**mfa, "password": "PW-MARKER"},
            {**mfa, "email": ""},
            {**pair, **mfa},
            {"email": EMAIL, "password": ""},
            {"mfa_token": "", "mfa_code": "CODE-MARKER"},
        )
        with signed_up() as (fake, client):
            for given in cases:
                arguments: dict[str, Any] = given
                for call in (
                    lambda: client.authorize(REDIRECT, create_pkce(), **arguments),
                    lambda: client.sign_in_with_pkce(REDIRECT, **arguments),
                ):
                    with self.subTest(given=sorted(given)):
                        with self.assertRaises(ValueError) as caught:
                            call()
                        self.assert_clean(caught.exception, "PW-MARKER", "MFATOKEN-MARKER", "CODE-MARKER")
            self.assertEqual(fake.requests, [])

    def test_a_malformed_answer_is_invalid_response(self) -> None:
        logins: dict[str, Callable[[Any], Any]] = {
            "an empty answer": lambda data: {},
            "no access token": without("access_token"),
            "an empty access token": having(access_token=""),
            "an access token that is a list": having(access_token=["AT-MARKER"]),
            "no lifetime": without("expires_in"),
            "a lifetime that is text": having(expires_in="900"),
            "a lifetime that is a bool": having(expires_in=True),
            "a lifetime that is not a number": having(expires_in=float("nan")),
            "a negative lifetime": having(expires_in=-1),
            "a lifetime too large for a float": having(expires_in=10**400),
            "a token of another type": having(token_type="mac"),
            "a refresh token that is an object": having(refresh_token={"value": "RT-MARKER"}),
            "a user with no ID": having(user={"email": EMAIL}),
            "a user that is text": having(user=EMAIL),
            "a device with no ID": having(device={"token": "DEVICE-MARKER"}),
            "a list": lambda data: ["AT-MARKER"],
            "text": lambda data: "AT-MARKER",
            "nothing": lambda data: None,
        }
        with signed_up() as (fake, client):
            for what, change in logins.items():
                fake.alter_next(
                    LOGIN,
                    lambda data, change=change: change({**data, "session_id": "SESSION-MARKER"}),
                )
                error = self.invalid_response(lambda: client.login(EMAIL, PASSWORD), what)
                # The answer is not repeated: one of the wrong shape can still hold a token.
                self.assert_clean(
                    error, "AT-MARKER", "RT-MARKER", "SESSION-MARKER", "DEVICE-MARKER", EMAIL, PASSWORD
                )

            tokens = client.login(EMAIL, PASSWORD)
            fake.alter_next(REGISTER, without("id"))
            self.invalid_response(lambda: client.register("a@example.com", PASSWORD))
            fake.alter_next(REGISTER, having(email=7))
            self.invalid_response(lambda: client.register("b@example.com", PASSWORD))
            fake.alter_next(ME, having(roles="admin"))
            self.invalid_response(lambda: client.profile(tokens.access_token))
            fake.alter_next(ME, having(permissions=["notes:read", 7]))
            self.invalid_response(lambda: client.profile(tokens.access_token))
            fake.alter_next(REFRESH, having(access_token=7))
            self.invalid_response(lambda: client.refresh(str(tokens.refresh_token)))
            fake.alter_next(AUTHORIZE, without("code"))
            self.invalid_response(
                lambda: client.authorize(REDIRECT, create_pkce(), email=EMAIL, password=PASSWORD)
            )
            fake.alter_next(TOKEN, without("access_token"))
            self.invalid_response(
                lambda: client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            )

            # Members that are left out or null are absent, and an unknown one stays in raw.
            fake.alter_next(
                LOGIN,
                lambda data: {
                    "access_token": data["access_token"],
                    "expires_in": 60,
                    "refresh_token": None,
                    "user": None,
                    "device": None,
                    "added_later": True,
                },
            )
            bare = client.login(EMAIL, PASSWORD)
            self.assertEqual(bare.token_type, "Bearer")
            self.assertEqual((bare.refresh_token, bare.user, bare.device), (None, None, None))
            self.assertIs(bare.raw["added_later"], True)

    def test_answers_are_converted_or_refused(self) -> None:
        user = {"id": "u-1", "email": EMAIL}
        self.assertEqual((_ops.to_user(user).name, _ops.to_user(user).email_verified), ("", False))
        # Only true is true.
        self.assertFalse(_ops.to_user({**user, "email_verified": "true"}).email_verified)
        self.assertEqual(_ops.to_profile({**user, "roles": None}).roles, ())
        for bad in (None, "u-1", [], {}, {"id": "u-1"}, {"email": EMAIL}, {**user, "id": 1}, {**user, "name": 7}):
            self.invalid_response(lambda: _ops.to_user(bad))
            self.invalid_response(lambda: _ops.to_profile(bad))

        tokens = _ops.to_tokens({"access_token": "a.b.c", "expires_in": 0, "token_type": "bearer"}, 100.5)
        self.assertEqual((tokens.expires_at, tokens.token_type), (100.5, "Bearer"))

        answer = {"code": "c-1", "state": "s-1", "iss": "https://id.example.com"}
        self.assertEqual(_ops.to_authorization(answer).expires_in, 0)
        for member in answer:
            for value in (None, "", 7):
                self.invalid_response(lambda: _ops.to_authorization({**answer, member: value}))

        inactive = _ops.to_introspection({"active": False})
        self.assertEqual((inactive.active, inactive.roles, inactive.sub), (False, (), None))
        live = {
            "active": True,
            "sub": "u-1",
            "tid": "t-1",
            "client_id": "app",
            "sid": "s-1",
            "email": EMAIL,
            "roles": ["member"],
            "permissions": ["notes:read"],
            "iss": "https://id.example.com",
            "exp": 1800000900,
            "iat": 1800000000,
            "added_later": 1,
        }
        active = _ops.to_introspection(live)
        self.assertEqual(active.raw, live)
        for name in ("sub", "tid", "client_id", "sid", "email", "iss", "exp", "iat"):
            self.assertEqual(getattr(active, name), live[name], name)
        self.assertEqual((active.roles, active.permissions), (("member",), ("notes:read",)))
        for bad in (None, {}, {"active": "true"}, {"active": 1}, {**live, "roles": "a"}, {**live, "exp": "soon"}):
            self.invalid_response(lambda: _ops.to_introspection(bad))

        # The error names the member, and nothing of the answer.
        error = self.invalid_response(
            lambda: _ops.to_tokens({"access_token": ["AT-MARKER"], "refresh_token": "RT-MARKER"}, 0.0)
        )
        self.assertIn("access_token", str(error))
        self.assert_clean(error, "AT-MARKER", "RT-MARKER")

    def test_the_routes_are_the_ones_the_builders_use(self) -> None:
        with signed_up() as (fake, client):
            with self.assertRaises(ChabiApiError):
                ConfidentialClient(fake.url, fake.client_id, "not the secret").introspect("none")
            tokens = client.login(EMAIL, PASSWORD)
            client.register("new@example.com", PASSWORD)
            client.profile(tokens.access_token)
            client.update_profile(tokens.access_token, name="Ada")
            client.sign_up_fields()
            client.inspect_invitation(INVITATION_TOKEN)
            client.accept_invitation(INVITATION_TOKEN, PASSWORD)
            client.logout(str(client.refresh(str(tokens.refresh_token)).refresh_token))
            client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            with self.assertRaises(ChabiApiError):
                client.login_mfa("none", "000000")
            with self.assertRaises(ChabiApiError):
                client.begin_mfa_enrollment("none")
            used = {(request["method"], request["path"].split("?")[0]) for request in fake.requests}
        # Those of an administrator are in tests/test_groups.py and tests/test_invitations.py.
        self.assertEqual(used, {route for route in _ops.ROUTES if "/tenants/" not in route[1]})
        self.assertEqual(len(_ops.ROUTES), len(set(_ops.ROUTES)))

    def test_request_reaches_other_routes_with_the_same_errors(self) -> None:
        with signed_up() as (fake, client):
            tokens = client.login(EMAIL, PASSWORD)
            me = client.request("GET", ME, bearer=tokens.access_token)
            self.assertEqual((me["email"], me["status"], me["roles"]), (EMAIL, "active", ["member"]))
            self.refused(lambda: client.request("GET", ME, bearer="not-a-token"), "invalid_token")
            self.refused(lambda: client.request("GET", ME), "unauthenticated")
            self.assertEqual(sent(fake, ME)[-1]["body"], b"")
            missing = self.refused(lambda: client.request("GET", "/api/v1/nothing-here"), "not_found")
            self.assertEqual(missing.status, 404)

            # Without a bearer token a JSON object gets the client ID. The caller's own is not changed.
            body = dict(PAIR)
            self.assertIn("access_token", client.request("POST", LOGIN, body=body))
            self.assertEqual(last(fake, LOGIN), {**PAIR, "client_id": fake.client_id})
            self.assertEqual(body, PAIR)
            # With one the call is the user's, and the body goes as it is.
            self.refused(
                lambda: client.request("POST", LOGIN, body=body, bearer=tokens.access_token), "invalid_client"
            )
            self.assertEqual(last(fake, LOGIN), PAIR)
            self.assertIsNone(client.request("POST", LOGOUT, body={"refresh_token": tokens.refresh_token}))

            count = len(fake.requests)
            refusals: tuple[Callable[[], Any], ...] = (
                lambda: client.request("TRACE", ME),
                lambda: client.request("GET", ME, body={}),
                lambda: client.request("GET", ME, bearer=""),
                lambda: client.request("GET", ME, bearer="AT-MARKER\r\nX-Evil: 1"),
                lambda: client.request("POST", LOGIN, body={"password": float("nan")}),
            )
            for call in refusals:
                with self.assertRaises(ValueError) as caught:
                    call()
                self.assert_clean(caught.exception, "AT-MARKER")
            self.assertEqual(len(fake.requests), count)

    def test_request_can_leave_the_identification_out(self) -> None:
        with signed_up() as (fake, client):
            # Chabi refuses a member it does not know, and this route reads no client_id.
            body = {"token": fake.email_token}
            self.refused(lambda: client.request("POST", CONFIRM, body=body), "invalid_json")
            self.assertIsNone(client.request("POST", CONFIRM, body=body, identify=False))
            self.assertEqual(last(fake, CONFIRM), body)
            self.assertNotIn("authorization", sent(fake, CONFIRM)[-1]["headers"])

    def test_a_request_body_cannot_smuggle_a_client_secret(self) -> None:
        class Changing(dict[str, Any]):
            """A dict that shows its secret at one reading and not at the others."""

            reads = 0

            def __init__(self, secret_at: int) -> None:
                super().__init__(PAIR)
                self.secret_at = secret_at

            def items(self) -> Any:
                self.reads += 1
                shown_now = {"client_secret": "SECRET-MARKER"} if self.reads == self.secret_at else {}
                return {**PAIR, **shown_now}.items()

        with signed_up() as (fake, client):
            access_token = client.login(EMAIL, PASSWORD).access_token
            ways: dict[str, dict[str, Any]] = {
                "with the client ID": {},
                "without identification": {"identify": False},
                "with a bearer token": {"bearer": access_token},
            }
            count = len(fake.requests)
            for way, options in ways.items():
                # Go matches member names by Unicode case folding: U+017F is an s.
                for name in (
                    "client_secret",
                    "Client_Secret",
                    "CLIENT_SECRET",
                    "client_\u017fecret",
                    "clientSecret",
                    "CLIENTSECRET",
                    "sign_in_client_secret",
                    "Sign_In_Client_\u017fecret",
                    "signInClientSecret",
                ):
                    with self.subTest(way=way, name=ascii(name)):
                        with self.assertRaises(ValueError) as caught:
                            client.request("POST", LOGIN, body={**PAIR, name: "SECRET-MARKER"}, **options)
                        self.assert_clean(caught.exception, "SECRET-MARKER", PASSWORD)
                with self.subTest(way=way, name="shown at the first reading"):
                    with self.assertRaises(ValueError):
                        client.request("POST", LOGIN, body=Changing(1), **options)
            self.assertEqual(len(fake.requests), count, "nothing was sent")

            for way, options in ways.items():
                # Read once: a body that changes afterwards is not what is sent.
                with self.subTest(way=way, name="shown at a later reading"):
                    for reading in (2, 3, 4):
                        with contextlib.suppress(ChabiApiError):
                            client.request("POST", LOGIN, body=Changing(reading), **options)
                        self.assertNotIn(b"secret", fake.requests[-1]["body"].lower())
                    self.assertEqual({**last(fake, LOGIN), **PAIR}, last(fake, LOGIN))

            # Only a member of the body itself is one that Chabi reads as the secret.
            self.refused(
                lambda: client.request("POST", LOGIN, body={"note": {"client_secret": "x"}}, identify=False),
                "invalid_json",
            )

    def test_a_path_cannot_leave_the_base_url(self) -> None:
        with signed_up() as (fake, _):
            client = PublicClient(fake.url + "/auth", fake.client_id)
            for path in (
                "/../admin",
                "/..",
                "/api/../../admin",
                "/%2e%2e/admin",
                "/%2E%2e/admin",
                "/.%2e/admin",
                "/api/..%2f..%2fadmin",
                "/..\\admin",
                "/\\..\\admin",
                "\\..\\admin",
                "/..%5cadmin",
                "/../auth.evil/x",
                "/../?x=1",
                "/..#",
                "/..#/users",
                "/api/..#?x=1",
                "/api#",
                "/..;/admin",
                "/..;x=1/admin",
                "/.;/admin",
                "/api/..;",
                "/%2e%2e;/admin",
                "/..%3b/admin",
                "/..%3Bx/admin",
                "/%252e%252e/admin",
                "/%25252e./admin",
                "/api/..%252f..%252fadmin",
                "/..%00/admin",
                "/..%00.png/admin",
                "/..%20/admin",
                "/%20../admin",
                "/..%2520/admin",
                "/..%09/admin",
                "/..%3fx/admin",
                "/..%23x/admin",
                "/.%20/admin",
                "/api?x=1#y",
                "//evil.example/x",
                "/\\evil.example/x",
                "https://evil.example/x",
                fake.url + "/auth/x",
                "@evil.example/x",
                "",
            ):
                for options in ({}, {"identify": False}, {"bearer": "AT-MARKER"}):
                    arguments: dict[str, Any] = options
                    with self.subTest(path=path):
                        with self.assertRaises(ValueError) as caught:
                            client.request("POST", path, body=PAIR, **arguments)
                        self.assert_clean(caught.exception, "AT-MARKER", PASSWORD)
            self.assertEqual(fake.requests, [])

            # Dots elsewhere are nobody's parent directory.
            for path in (
                "/a..b/...", "/v1.2/x?next=/../y", "/users/a%2Fb", "/a;v=../b", "/x?y=/..;/z",
                "/a%20b/%25", "/a%00..", "/x?y=/%252e%252e/", "/...%20/a..%20b",
            ):
                self.refused(lambda: client.request("GET", path), "not_found")
                self.assertEqual(fake.requests[-1]["path"], "/auth" + path)

    def test_the_clients_errors_do_not_carry_secrets(self) -> None:
        class Loud(OSError):
            """The worst error a transport could raise: it quotes the request and carries it."""

            def __init__(self, request: Request) -> None:
                super().__init__(104, f"cannot send {request.body!r} with {dict(request.headers)}")
                self.request = request

        def loud(request: Request) -> Response:
            raise Loud(request)

        dead = PublicClient("https://id.example.com", "app", transport=loud)
        pkce = create_pkce()
        mail = "EMAIL-MARKER@example.com"
        mfa = {"mfa_token": "MFATOKEN-MARKER", "mfa_code": "CODE-MARKER"}
        calls: tuple[Callable[[], Any], ...] = (
            lambda: dead.register(mail, "PW-MARKER"),
            lambda: dead.login(mail, "PW-MARKER", device_token="DEVICE-MARKER"),
            lambda: dead.login_mfa("MFATOKEN-MARKER", "CODE-MARKER"),
            lambda: dead.refresh("RT-MARKER"),
            lambda: dead.logout("RT-MARKER"),
            lambda: dead.profile("AT-MARKER"),
            lambda: dead.authorize(REDIRECT, pkce, email=mail, password="PW-MARKER"),
            lambda: dead.authorize(REDIRECT, pkce, **mfa),
            lambda: dead.exchange_code("AUTHCODE-MARKER", REDIRECT, "VERIFIER-MARKER"),
            lambda: dead.sign_in_with_pkce(REDIRECT, email=mail, password="PW-MARKER"),
            lambda: dead.request("POST", "/api/v1/users/me/password", body={"p": "PW-MARKER"}, bearer="AT-MARKER"),
        )
        for call in calls:
            with self.assertRaises(ChabiUnavailableError) as caught:
                call()
            error = caught.exception
            self.assertEqual(error.code, "unavailable")
            self.assertNotIn("MARKER", shown(error))
            self.assert_clean(error, pkce.verifier, pkce.challenge)
            cause = error.__cause__
            assert isinstance(cause, TransportFailure)
            self.assertEqual((cause.name, cause.errno), ("Loud", 104))
            self.assertIsNone(error.__context__)

        # The exchange fails after a real authorization: nothing of that sign-in is in the error.
        with signed_up() as (fake, _):
            real = UrllibTransport(fake.url)
            mode = ""
            seen: list[dict[str, str]] = []

            def failing(request: Request) -> Response:
                if request.path == TOKEN:
                    seen.append(dict(urllib.parse.parse_qsl((request.body or b"").decode())))
                    if mode == "unavailable":
                        raise Loud(request)
                    if mode == "invalid_response":
                        return Response(200, {}, b"<html>" + (request.body or b""))
                    fake.fail_next(TOKEN, 500)
                return real(request)

            client = PublicClient(fake.url, fake.client_id, transport=failing)
            for mode in ("internal_error", "unavailable", "invalid_response"):
                with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as failed:
                    client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
                self.assertEqual(failed.exception.code, mode)
                asked = last(fake, AUTHORIZE)
                self.assert_clean(
                    failed.exception,
                    seen[-1]["code"],
                    seen[-1]["code_verifier"],
                    asked["state"],
                    asked["code_challenge"],
                    PASSWORD,
                )
            self.assertEqual(len(seen), 3)

    def test_an_argument_of_the_wrong_type_is_named_and_not_shown(self) -> None:
        with signed_up() as (fake, real):
            client: Any = real
            calls: tuple[tuple[str, Callable[[], Any]], ...] = (
                ("password", lambda: client.login(EMAIL, ["PW-MARKER"])),
                ("password", lambda: client.register(EMAIL, {"PW-MARKER"})),
                ("name", lambda: client.register(EMAIL, PASSWORD, ["NAME-MARKER"])),
                ("mfa_code", lambda: client.login_mfa("MFATOKEN-MARKER", 987654321)),
                ("mfa_token", lambda: client.login_mfa(["MFATOKEN-MARKER"], "CODE-MARKER")),
                ("remember_device", lambda: client.login_mfa("t", "c", remember_device="FLAG-MARKER")),
                ("device_token", lambda: client.login(EMAIL, PASSWORD, device_token=["DEVICE-MARKER"])),
                ("refresh_token", lambda: client.refresh(["RT-MARKER"])),
                ("refresh_token", lambda: client.logout(None)),
                ("access_token", lambda: client.profile(b"AT-MARKER")),
                ("code", lambda: client.exchange_code(["AUTHCODE-MARKER"], REDIRECT, "VERIFIER-MARKER")),
                ("verifier", lambda: client.exchange_code("AUTHCODE-MARKER", REDIRECT, ["VERIFIER-MARKER"])),
                ("bearer", lambda: client.request("GET", ME, bearer=["AT-MARKER"])),
            )
            for name, call in calls:
                with self.subTest(name=name):
                    with self.assertRaises(TypeError) as caught:
                        call()
                    self.assertTrue(str(caught.exception).startswith(name + " "), str(caught.exception))
                    self.assert_clean(caught.exception, "-MARKER", "987654321")
            for empty in (
                lambda: client.login("", PASSWORD),
                lambda: client.refresh(""),
                lambda: client.logout(""),
                lambda: client.profile(""),
                lambda: client.exchange_code("", REDIRECT, "v"),
            ):
                with self.assertRaises(ValueError):
                    empty()
            self.assertEqual(fake.requests, [])


if __name__ == "__main__":
    unittest.main()
