"""The client for confidential applications: HTTP Basic, introspection, the user a call is made for."""

from __future__ import annotations

import base64
import contextlib
import unittest
from typing import Any, Callable, Iterator

import jwt

from chabi import (
    ChabiApiError,
    ChabiUnavailableError,
    Forwarded,
    MfaRequiredError,
    __version__,
)
from chabi._wire import Request, Response
from chabi.client import ConfidentialClient
from chabi.pkce import create_pkce
from tests.fake_chabi import FakeChabi
from tests.test_client import (
    AUTHORIZE,
    CONFIRM,
    EMAIL,
    LOGIN,
    LOGIN_MFA,
    LOGOUT,
    ME,
    MFA_EMAIL,
    PAIR,
    PASSWORD,
    REDIRECT,
    REFRESH,
    REGISTER,
    TOKEN,
    body_of,
    last,
    sent,
    shown,
)

INTROSPECT = "/api/v1/auth/introspect"
SECRET = "SECRET-MARKER"
OWN_AGENT = f"chabi-sdk-python/{__version__}"


def basic(client_id: str, client_secret: str) -> str:
    return "Basic " + base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")


@contextlib.contextmanager
def server_side(secret: str = SECRET) -> Iterator[tuple[FakeChabi, ConfidentialClient]]:
    with FakeChabi() as fake:
        fake.confidential = True
        fake.client_secret = secret
        fake.add_user(EMAIL, PASSWORD, name="Ada", roles=("member",), permissions=("notes:read",))
        fake.add_user(MFA_EMAIL, PASSWORD, mfa=True)
        yield fake, ConfidentialClient(fake.url, fake.client_id, secret)


class ConfidentialTest(unittest.TestCase):
    def refused(self, call: Callable[[], Any], code: str, status: int = 401) -> ChabiApiError:
        with self.assertRaises(ChabiApiError) as caught:
            call()
        self.assertEqual((caught.exception.code, caught.exception.status), (code, status))
        return caught.exception

    def use_everything(self, fake: FakeChabi, client: ConfidentialClient, **options: Any) -> None:
        """Every call that takes ``forwarded``, once, with success."""
        client.register("new@example.com", PASSWORD, "New", **options)
        first = client.login(EMAIL, PASSWORD, **options)
        with self.assertRaises(MfaRequiredError) as step:
            client.login(MFA_EMAIL, PASSWORD, **options)
        client.login_mfa(step.exception.mfa_token, fake.mfa_code, **options)
        second = client.refresh(str(first.refresh_token), **options)
        self.assertEqual(client.profile(second.access_token, **options).email, EMAIL)
        pkce = create_pkce()
        code = client.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD, **options).code
        client.exchange_code(code, REDIRECT, pkce.verifier, **options)
        client.request("POST", LOGIN, body=PAIR, **options)
        client.request("GET", ME, bearer=second.access_token, **options)
        client.logout(str(second.refresh_token), **options)

    def test_the_confidential_client_authenticates_with_http_basic(self) -> None:
        with server_side() as (fake, client):
            self.assertEqual(client.origin, fake.url)
            self.use_everything(fake, client)
            access_token = client.client_credentials().access_token
            self.assertTrue(client.introspect(access_token).active)

            used = {request["path"] for request in fake.requests}
            self.assertEqual(
                used, {REGISTER, LOGIN, LOGIN_MFA, REFRESH, LOGOUT, INTROSPECT, ME, AUTHORIZE, TOKEN}
            )
            for request in fake.requests:
                path, header = request["path"], request["headers"].get("authorization")
                with self.subTest(path=path):
                    self.assertNotIn("client_secret", body_of(request))
                    if path == ME:
                        self.assertRegex(header, r"\ABearer ")
                    elif path == AUTHORIZE:
                        # This route reads client_id from the body, and no Authorization header.
                        self.assertIsNone(header)
                        self.assertEqual(body_of(request)["client_id"], fake.client_id)
                        continue
                    else:
                        self.assertEqual(header, basic(fake.client_id, SECRET))
                    self.assertNotIn("client_id", body_of(request))

            # The secret is what lets it in, and an unknown application is not let in.
            for other in (
                ConfidentialClient(fake.url, fake.client_id, "another secret"),
                ConfidentialClient(fake.url, "app_unknown", SECRET),
            ):
                self.refused(lambda: other.login(EMAIL, PASSWORD), "invalid_client")
                self.refused(lambda: other.introspect(access_token), "invalid_client")
                self.refused(other.client_credentials, "invalid_client")
                self.refused(lambda: other.exchange_code("c", REDIRECT, "v"), "invalid_client")
            self.refused(
                lambda: other.authorize(REDIRECT, create_pkce(), email=EMAIL, password=PASSWORD),
                "invalid_client",
                400,
            )

        # Chabi splits at the first colon and decodes UTF-8, and nothing else.
        for secret in ("a:b", "s%C3%A9cret+/= &", "s\u00e9cr\u00e9t \u4e16 \U0001f511"):
            with self.subTest(secret=secret), server_side(secret) as (fake, client):
                self.assertTrue(client.client_credentials().access_token)

    def test_the_client_secret_stays_in_the_authorization_header(self) -> None:
        encoded = basic("app_test", SECRET).removeprefix("Basic ")
        errors: list[Any] = []

        def fails(call: Callable[[], Any]) -> None:
            with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                call()
            errors.append(caught.exception)

        with server_side() as (fake, client):
            self.use_everything(fake, client)
            client.client_credentials()
            client.introspect("none")
            pkce = create_pkce()

            # Every call, each one failing.
            calls: tuple[tuple[str, Callable[[], Any]], ...] = (
                (REGISTER, lambda: client.register("other@example.com", PASSWORD)),
                (LOGIN, lambda: client.login(EMAIL, PASSWORD)),
                (LOGIN_MFA, lambda: client.login_mfa("none", "000000")),
                (REFRESH, lambda: client.refresh("none")),
                (LOGOUT, lambda: client.logout("none")),
                (ME, lambda: client.profile("none")),
                (AUTHORIZE, lambda: client.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD)),
                (TOKEN, lambda: client.exchange_code("none", REDIRECT, pkce.verifier)),
                (TOKEN, client.client_credentials),
                (INTROSPECT, lambda: client.introspect("none")),
                (LOGIN, lambda: client.request("POST", LOGIN, body=PAIR)),
            )
            for path, call in calls:
                fake.fail_next(path, 503)
                fails(call)
            fails(lambda: client.request("GET", "/garbage"))
            fails(lambda: ConfidentialClient(fake.url, "app_unknown", SECRET).login(EMAIL, PASSWORD))

            for request in fake.requests:
                self.assertNotIn(SECRET, request["path"])
                self.assertNotIn(SECRET.encode(), request["body"])
                self.assertNotIn(encoded, request["path"])
                self.assertNotIn(encoded.encode(), request["body"])
                for name, value in request["headers"].items():
                    self.assertNotIn(SECRET, value)
                    if name != "authorization" or request["path"] in (ME, AUTHORIZE, "/garbage"):
                        self.assertNotIn(encoded, value)

        # The fake has stopped.
        for _, call in calls:
            fails(call)
        self.assertEqual({error.code for error in errors[-len(calls) :]}, {"unavailable"})

        def loud(request: Request) -> Response:
            raise OSError(f"cannot send {request.body!r} with {dict(request.headers)}")

        fails(ConfidentialClient("https://id.example.com", "app_test", SECRET, transport=loud).client_credentials)

        for error in errors:
            self.assertNotIn(SECRET, shown(error))
            self.assertNotIn(encoded, shown(error))
        for text in (str(client), repr(client), f"{client}", repr([client])):
            self.assertNotIn(SECRET, text)
            self.assertNotIn(encoded, text)
        self.assertEqual(
            repr(ConfidentialClient("https://id.example.com/", "app_test", SECRET)),
            "ConfidentialClient(base_url='https://id.example.com/', client_id='app_test')",
        )

    def test_a_request_body_does_not_hold_the_client_secret(self) -> None:
        with server_side() as (fake, client):
            token = client.login(EMAIL, PASSWORD).access_token
            count = len(fake.requests)
            ways: tuple[dict[str, Any], ...] = ({}, {"identify": False}, {"bearer": token})
            for options in ways:
                for body in (
                    {"client_secret": SECRET},
                    {"nested": [{"note": SECRET}]},
                    {SECRET: "x"},
                    [SECRET],
                    SECRET,
                ):
                    with self.subTest(options=sorted(options), body=type(body)):
                        with self.assertRaises(ValueError) as caught:
                            client.request("POST", LOGIN, body=body, **options)
                        self.assertNotIn(SECRET, shown(caught.exception))
            # The name alone, on a call that Chabi would read it from.
            for name in ("client_secret", "Client_Secret", "client_\u017fecret", "clientSecret"):
                for options in ways[:2]:
                    with self.assertRaises(ValueError):
                        client.request("POST", LOGIN, body={**PAIR, name: "another"}, **options)
            self.assertEqual(len(fake.requests), count)

            # A management call can carry the secret of something else, such as an identity provider.
            provider = "/api/v1/tenants/t-1/identity-providers/google"
            body = {"client_id": "at-google", "client_secret": "the provider's"}
            self.refused(lambda: client.request("PUT", provider, body=body, bearer=token), "not_found", 404)
            self.assertEqual(last(fake, provider), body)

    def test_the_secret_goes_only_with_a_post_to_a_route_that_reads_it(self) -> None:
        with server_side() as (fake, client):
            # Only POST routes of Chabi read who the application is.
            self.refused(lambda: client.request("get", ME), "unauthenticated")
            self.assertFalse("authorization" in fake.requests[-1]["headers"], "the header was sent")
            for method in ("GET", "PUT", "PATCH", "DELETE"):
                with self.subTest(method=method):
                    self.refused(lambda: client.request(method, "/api/v1/nothing", identify=True), "not_found", 404)
                    self.assertEqual(fake.requests[-1]["method"], method)
                    self.assertFalse("authorization" in fake.requests[-1]["headers"], "the header was sent")
            self.refused(lambda: client.request("post", "/api/v1/nothing"), "invalid_json", 400)
            self.assertEqual(fake.requests[-1]["headers"]["authorization"], basic(fake.client_id, SECRET))
            self.assertEqual(fake.requests[-1]["body"], b"")
            client.request("POST", CONFIRM, body={"token": fake.email_token}, identify=False)
            self.assertFalse("authorization" in fake.requests[-1]["headers"], "the header was sent")

    def test_a_request_to_authorize_carries_no_secret(self) -> None:
        with server_side() as (fake, client):
            pkce = create_pkce()
            body = {
                **PAIR,
                "client_id": fake.client_id,
                "redirect_uri": REDIRECT,
                "response_type": "code",
                "state": "a state of its own",
                "code_challenge": pkce.challenge,
                "code_challenge_method": pkce.method,
            }
            ways: tuple[dict[str, Any], ...] = ({}, {"identify": True}, {"identify": False})
            for options in ways:
                answer = client.request("POST", AUTHORIZE, body=body, **options)
                self.assertFalse("authorization" in fake.requests[-1]["headers"], "the header was sent")
                self.assertEqual(last(fake, AUTHORIZE), body)
            self.assertTrue(client.exchange_code(answer["code"], REDIRECT, pkce.verifier).access_token)

            # The same route, written in another way.
            for path in (
                AUTHORIZE + "?x=1",
                AUTHORIZE + "/",
                AUTHORIZE + ";x=1",
                "/api//v1/oauth/authorize",
                "/api/v1/oauth/%61uthorize",
                "/api/v1%2foauth%2Fauthorize",
                "/API/v1/OAuth/Authorize",
            ):
                with self.subTest(path=path):
                    with contextlib.suppress(ChabiApiError):
                        client.request("POST", path, body=body)
                    self.assertEqual(fake.requests[-1]["path"], path)
                    self.assertFalse("authorization" in fake.requests[-1]["headers"], "the header was sent")

    def test_a_request_path_does_not_hold_the_client_secret(self) -> None:
        ways: tuple[dict[str, Any], ...] = ({}, {"identify": False}, {"bearer": "AT-MARKER"})
        for secret, forms in (
            (SECRET, (SECRET, "SECRET%2DMARKER", "SECRET%252DMARKER", "x" + SECRET + "y")),
            ("a secret/+\u00e9", ("a%20secret%2F%2B%C3%A9", "a+secret%2F%2B%C3%A9", "a%2520secret%252F%252B%25C3%25A9")),
        ):
            with server_side(secret) as (fake, client):
                for form in forms:
                    for path in (f"/api/v1/x?token={form}", f"/api/v1/x/{form}/y"):
                        if "+" in form and "?" not in path:
                            continue  # a plus is a space in a query only
                        for method in ("GET", "POST"):
                            for options in ways:
                                with self.subTest(form=forms.index(form), query="?" in path, method=method):
                                    with self.assertRaises(ValueError) as caught:
                                        client.request(method, path, **options)
                                    self.assertFalse(form in shown(caught.exception), "the error shows it")
                self.assertEqual(len(fake.requests), 0)
                # A percent sign that is not the start of an escape is nobody's secret.
                self.refused(lambda: client.request("GET", "/api/v1/x?q=100%25+%zz"), "not_found", 404)

    def test_introspection_reports_the_live_state(self) -> None:
        with server_side() as (fake, client):
            tokens = client.login(EMAIL, PASSWORD)
            assert tokens.user is not None
            live = client.introspect(tokens.access_token)
            self.assertEqual(body_of(sent(fake, INTROSPECT)[-1]), {"token": tokens.access_token})
            claims = jwt.decode(tokens.access_token, options={"verify_signature": False})
            self.assertIs(live.active, True)
            self.assertEqual((live.sub, live.email), (tokens.user.id, EMAIL))
            self.assertEqual((live.tid, live.client_id, live.sid), (fake.tenant_id, fake.client_id, tokens.session_id))
            self.assertEqual((live.iss, live.exp, live.iat), (fake.issuer, claims["exp"], claims["iat"]))
            self.assertEqual((live.roles, live.permissions), (("member",), ("notes:read",)))

            # The roles of now, not those of the token; and what the SDK does not know stays in raw.
            fake._users[EMAIL].update(roles=["editor"], permissions=[])
            fake.alter_next(INTROSPECT, lambda data: {**data, "added_later": 1})
            changed = client.introspect(tokens.access_token)
            self.assertEqual((changed.roles, changed.permissions), (("editor",), ()))
            self.assertEqual(changed.raw["added_later"], 1)

            # The tenant is what Chabi compares, not the application.
            def token_of(client_id: str, **overrides: Any) -> str:
                claims = {"sub": live.sub, "sid": live.sid, "client_id": client_id, "aud": [client_id]}
                return fake.sign_access_token(**{**claims, **overrides})

            neighbour = client.introspect(token_of("app_other"))
            self.assertEqual((neighbour.active, neighbour.client_id), (True, "app_other"))

            # An application's own token has no user behind it.
            own = client.introspect(client.client_credentials().access_token)
            self.assertEqual((own.active, own.sub, own.client_id), (True, fake.client_id, fake.client_id))
            self.assertEqual((own.sid, own.email, own.roles, own.permissions), (None, None, (), ()))

            def inactive(token: str) -> None:
                dead = client.introspect(token)
                self.assertIs(dead.active, False)
                self.assertEqual((dead.roles, dead.permissions), ((), ()))
                self.assertEqual((dead.sub, dead.client_id, dead.exp), (None, None, None))
                self.assertEqual(dead.raw, {"active": False})

            for what, token in {
                "another tenant": token_of("app_foreign", tid="tnt_other"),
                "garbage": "garbage",
                "expired": token_of(fake.client_id, exp=1),
                "an ID token": fake.sign_id_token(sub=live.sub, sid=live.sid),
            }.items():
                with self.subTest(what=what):
                    inactive(token)
            self.assertTrue(client.introspect(tokens.access_token).active)
            client.logout(str(tokens.refresh_token))
            inactive(tokens.access_token)
            inactive(token_of("app_other"))

            count = len(fake.requests)
            wrong: Any = None
            with self.assertRaises(TypeError):
                client.introspect(wrong)
            with self.assertRaises(ValueError):
                client.introspect("")
            self.assertEqual(len(fake.requests), count)

    def test_client_credentials(self) -> None:
        with server_side() as (fake, client):
            tokens = client.client_credentials()
            self.assertEqual(body_of(fake.requests[-1]), {"grant_type": "client_credentials"})
            self.assertEqual(
                fake.requests[-1]["headers"]["content-type"], "application/x-www-form-urlencoded"
            )
            self.assertTrue(tokens.access_token)
            self.assertEqual((tokens.token_type, tokens.expires_in), ("Bearer", 900))
            self.assertEqual((tokens.refresh_token, tokens.session_id, tokens.user), (None, None, None))
            claims = jwt.decode(tokens.access_token, options={"verify_signature": False})
            self.assertEqual(claims["sub"], fake.client_id)

    def test_the_users_address_and_agent_are_passed_on(self) -> None:
        with server_side() as (fake, client):
            client.login(EMAIL, PASSWORD, forwarded=Forwarded(ip="203.0.113.9", user_agent="UA"))
            headers = fake.requests[-1]["headers"]
            self.assertEqual((headers["x-forwarded-for"], headers["user-agent"]), ("203.0.113.9", "UA"))

            # Every call passes them on, also the ones that carry no secret.
            fake.requests.clear()
            self.use_everything(fake, client, forwarded=Forwarded("2001:db8::1", "Mozilla/5.0 (caf\u00e9)"))
            self.assertEqual(len(fake.requests), 11)
            for request in fake.requests:
                with self.subTest(path=request["path"]):
                    self.assertEqual(request["headers"]["x-forwarded-for"], "2001:db8::1")
                    self.assertEqual(request["headers"]["user-agent"], "Mozilla/5.0 (caf\u00e9)")

            # Without them Chabi sees the SDK, and the address it sees itself.
            fake.requests.clear()
            fake._users.pop("new@example.com")
            self.use_everything(fake, client)
            client.introspect(client.client_credentials().access_token)
            for nothing in (None, Forwarded(), Forwarded(user_agent="")):
                client.login(EMAIL, PASSWORD, forwarded=nothing)
            self.assertEqual(len(fake.requests), 16)
            for request in fake.requests:
                with self.subTest(path=request["path"]):
                    self.assertNotIn("x-forwarded-for", request["headers"])
                    self.assertEqual(request["headers"]["user-agent"], OWN_AGENT)

            client.login(EMAIL, PASSWORD, forwarded=Forwarded(user_agent="a" * 600))
            self.assertEqual(fake.requests[-1]["headers"]["user-agent"], "a" * 512)

            count = len(fake.requests)
            for ip in (
                "1.1.1.1\r\nX: y",
                "1.1.1.1\n",
                "",
                "1.1.1.1, 2.2.2.2",
                "1.1.1.1:443",
                "[::1]",
                "fe80::1%eth0",
                "01.1.1.1",
                "IP-MARKER",
            ):
                with self.subTest(ip=ip):
                    with self.assertRaises(ValueError) as caught:
                        client.login(EMAIL, PASSWORD, forwarded=Forwarded(ip=ip))
                    self.assertNotIn("MARKER", shown(caught.exception))
            for agent in ("UA-MARKER\r\nX: y", "UA-MARKER\n", "UA-MARKER\x00", "a" * 600 + "\r\nX: y", "UA-MARKER \u4e16"):
                with self.subTest(agent=agent[-12:]):
                    with self.assertRaises(ValueError) as caught:
                        client.login(EMAIL, PASSWORD, forwarded=Forwarded(user_agent=agent))
                    self.assertNotIn("MARKER", shown(caught.exception))
            untyped: Any = Forwarded
            wrong: tuple[Any, ...] = (
                "1.1.1.1",
                {"ip": "1.1.1.1"},
                untyped(ip=16843009),
                untyped(user_agent=b"UA"),
            )
            for value in wrong:
                with self.assertRaises(TypeError):
                    client.login(EMAIL, PASSWORD, forwarded=value)
            self.assertEqual(len(fake.requests), count)

    def test_pkce_as_a_confidential_application(self) -> None:
        with server_side() as (fake, client):
            for scope, has_id_token in (("openid email", True), (None, False)):
                pkce = create_pkce()
                authorization = client.authorize(
                    REDIRECT, pkce, email=EMAIL, password=PASSWORD, scope=scope, nonce="n-1"
                )
                asked = last(fake, AUTHORIZE)
                self.assertEqual((asked["client_id"], asked["nonce"]), (fake.client_id, "n-1"))
                self.assertEqual(authorization.state, asked["state"])
                tokens = client.exchange_code(authorization.code, REDIRECT, pkce.verifier)
                self.assertEqual(
                    last(fake, TOKEN),
                    {
                        "grant_type": "authorization_code",
                        "code": authorization.code,
                        "redirect_uri": REDIRECT,
                        "code_verifier": pkce.verifier,
                    },
                )
                self.assertEqual(tokens.id_token is not None, has_id_token)
                self.assertEqual(client.profile(tokens.access_token).email, EMAIL)

            # The answer is checked as for a public application.
            for member in ("state", "iss"):
                fake.alter_next(AUTHORIZE, lambda data: {**data, member: "another"})
                with self.assertRaises(ChabiUnavailableError) as caught:
                    client.authorize(REDIRECT, create_pkce(), email=EMAIL, password=PASSWORD)
                self.assertEqual(caught.exception.code, "invalid_response")

    def test_pkce_sign_in_as_a_confidential_application(self) -> None:
        with server_side() as (fake, client):
            fake.track_devices = True
            user = Forwarded("203.0.113.9", "UA")
            tokens = client.sign_in_with_pkce(
                REDIRECT, email=EMAIL, password=PASSWORD, scope="openid", forwarded=user
            )
            self.assertEqual(client.profile(tokens.access_token).email, EMAIL)
            self.assertTrue(tokens.id_token)
            assert tokens.device is not None
            self.assertTrue(tokens.device.token)

            asked, exchanged = fake.requests[:2]
            self.assertEqual((asked["path"], exchanged["path"]), (AUTHORIZE, TOKEN))
            # The secret goes to the route that reads it, and not to the other one.
            self.assertFalse("authorization" in asked["headers"], "the header was sent")
            self.assertNotIn(SECRET.encode(), asked["body"] + exchanged["body"])
            self.assertEqual(body_of(asked)["client_id"], fake.client_id)
            self.assertEqual(exchanged["headers"]["authorization"], basic(fake.client_id, SECRET))
            self.assertNotIn("client_id", body_of(exchanged))
            for request in (asked, exchanged):
                headers = request["headers"]
                self.assertEqual((headers["x-forwarded-for"], headers["user-agent"]), ("203.0.113.9", "UA"))

            with self.assertRaises(MfaRequiredError) as step:
                client.sign_in_with_pkce(REDIRECT, email=MFA_EMAIL, password=PASSWORD)
            second = client.sign_in_with_pkce(
                REDIRECT, mfa_token=step.exception.mfa_token, mfa_code=fake.mfa_code, remember_device=True
            )
            self.assertEqual(client.profile(second.access_token).email, MFA_EMAIL)
            self.assertIs(last(fake, AUTHORIZE)["remember_device"], True)

            count = len(sent(fake, TOKEN))
            fake.alter_next(AUTHORIZE, lambda data: {**data, "state": "another"})
            with self.assertRaises(ChabiUnavailableError):
                client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
            self.assertEqual(len(sent(fake, TOKEN)), count)
            # A session is for the user of one device, and this client has no user.
            self.assertFalse(hasattr(client, "session"))

    def test_the_options_are_checked_when_the_client_is_made(self) -> None:
        good = {"base_url": "https://id.example.com", "client_id": "app", "client_secret": SECRET}
        for error, arguments in (
            (ValueError, {"client_secret": ""}),
            (ValueError, {"client_secret": SECRET + "\n"}),
            (ValueError, {"client_secret": SECRET + "\x85"}),
            (ValueError, {"client_secret": SECRET + "\ud800"}),
            (TypeError, {"client_secret": None}),
            (TypeError, {"client_secret": SECRET.encode()}),
            (ValueError, {"client_id": ""}),
            (ValueError, {"client_id": "app:1"}),
            (ValueError, {"client_id": "app\r"}),
            (ValueError, {"base_url": "http://id.example.com"}),
            (ValueError, {"timeout": 0}),
            (ValueError, {"issuer": ""}),
        ):
            options: Any = {**good, **arguments}
            with self.subTest(arguments=arguments):
                with self.assertRaises(error) as caught:
                    ConfidentialClient(**options)
                self.assertNotIn(SECRET, shown(caught.exception))
        ConfidentialClient("http://id.example.com", "app", SECRET, allow_insecure_http=True)


if __name__ == "__main__":
    unittest.main()
