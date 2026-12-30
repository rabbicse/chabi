"""Custom user fields: of the four clients, in the answers, in a token and in what errors and ``repr`` show."""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import pickle
import unittest
from typing import Any, Callable

from chabi import (
    ChabiApiError,
    ChabiUnavailableError,
    Codes,
    Forwarded,
    Profile,
    SignUpField,
    TokenError,
    User,
    _ops,
)
from chabi._http import exchange
from chabi._wire import Request, Response, build, read
from chabi.aio import AsyncConfidentialClient, AsyncPublicClient, _exchange
from chabi.client import ConfidentialClient, PublicClient
from chabi.verify import Verifier
from tests.fake_chabi import SIGN_UP_FIELDS, FakeChabi
from tests.test_cases import CASES
from tests.test_client import EMAIL, LOGIN, ME, PASSWORD, REGISTER, body_of, having, sent, shown, without
from tests.test_confidential import SECRET, basic, server_side
from tests.test_verify import payload_of, sign

FORM = "/api/v1/auth/sign-up-fields"
MAX = 9007199254740991
VALUES: dict[str, Any] = {
    "team": "R\u00e9search <1>",
    "note": "",
    "seats": MAX,
    "low": -MAX,
    "beyond": MAX + 2,  # which a float cannot hold; Chabi has no such value
    "zero": 0,
    "one": 1,
    "vip": True,
    "opted_out": False,
}
TYPES = {name: type(value) for name, value in VALUES.items()}
SECRETS = {"team": "TEAM-MARKER", "seats": 8675309123, "description": "NOTE-MARKER"}
HIDDEN = "status 400; the message repeats a secret of the request and is not shown"
FORWARDED = Forwarded(ip="203.0.113.9")


# Beside the shared cases: False as Python writes it.
MORE_REPEATS: list[dict[str, Any]] = [
    {"name": "False", "fields": {"limit": False}, "text": "limit cannot be False"},
]


def types_of(fields: Any) -> dict[str, type]:
    """``1 == True`` to Python, so equality alone does not say what came back."""
    return {name: type(value) for name, value in fields.items()}


def done(result: Any) -> Any:
    """What a call returned, of either kind of client."""
    if not inspect.isawaitable(result):
        return result

    async def waited() -> Any:
        return await result

    return asyncio.run(waited())


def clients(fake: FakeChabi) -> tuple[Any, ...]:
    """All four, for a fake that knows a public application or, with ``server_side``, a confidential one."""
    if fake.confidential:
        return (
            ConfidentialClient(fake.url, fake.client_id, SECRET),
            AsyncConfidentialClient(fake.url, fake.client_id, SECRET),
        )
    return PublicClient(fake.url, fake.client_id), AsyncPublicClient(fake.url, fake.client_id)


def over(answer: Callable[[Request], Response]) -> tuple[Any, ...]:
    """All four, over a transport of the application."""

    async def later(request: Request) -> Response:
        return answer(request)

    url = "https://id.example.com"
    return (
        PublicClient(url, "app_test", transport=answer),
        AsyncPublicClient(url, "app_test", transport=later),
        ConfidentialClient(url, "app_test", SECRET, transport=answer),
        AsyncConfidentialClient(url, "app_test", SECRET, transport=later),
    )


def everywhere(test: Callable[[Any, FakeChabi, Any], None]) -> Callable[[Any], None]:
    """Runs a test for each of the four clients, each with a Chabi of its own."""

    def run(self: Any) -> None:
        for confidential in (False, True):
            for position in range(2):
                with server_side() as (fake, _):
                    fake.confidential = confidential
                    client = clients(fake)[position]
                    with self.subTest(client=type(client).__name__):
                        test(self, fake, client)

    run.__name__ = test.__name__
    return run


class FieldsTest(unittest.TestCase):
    @everywhere
    def test_values_are_sent_and_read_with_their_types(self, fake: FakeChabi, client: Any) -> None:
        user = done(client.register("new@example.com", PASSWORD, "New", fields=VALUES))
        given = body_of(fake.requests[-1])["fields"]
        self.assertEqual((given, types_of(given)), (VALUES, TYPES))
        for text in (b'"vip":true', b'"opted_out":false', b'"one":1,', b'"seats":9007199254740991', b'"low":-9007199254740991'):
            self.assertIn(text, fake.requests[-1]["body"])

        tokens = done(client.login("new@example.com", PASSWORD))
        profile = done(client.profile(tokens.access_token))
        for one in (user, tokens.user, profile):
            self.assertEqual((one.fields, types_of(one.fields)), (VALUES, TYPES))

    @everywhere
    def test_an_update_sends_only_what_is_given(self, fake: FakeChabi, client: Any) -> None:
        token = done(client.login(EMAIL, PASSWORD)).access_token
        for given, body, name, fields in (
            ({"fields": {"team": "a", "vip": True}}, None, "Ada", {"team": "a", "vip": True}),
            ({"name": "Ada L."}, None, "Ada L.", {"team": "a", "vip": True}),
            ({"fields": {"team": None, "seats": 2}}, None, "Ada L.", {"vip": True, "seats": 2}),
            ({"name": "", "fields": {"vip": None}}, None, "", {"seats": 2}),
            ({"name": "", "fields": {}}, {"name": ""}, "", {"seats": 2}),
            ({"name": "Ada", "fields": None}, {"name": "Ada"}, "Ada", {"seats": 2}),
            ({}, None, "Ada", {"seats": 2}),
        ):
            with self.subTest(given=given):
                profile = done(client.update_profile(token, **given))
                request = fake.requests[-1]
                self.assertEqual((request["method"], request["path"]), ("PATCH", ME))
                self.assertEqual(json.loads(request["body"]), given if body is None else body)
                # The user's own call: the application's secret does not go with it.
                self.assertEqual(request["headers"]["authorization"], f"Bearer {token}")
                self.assertIsInstance(profile, Profile)
                self.assertEqual((profile.name, profile.fields, profile.roles), (name, fields, ("member",)))
                self.assertEqual(done(client.profile(token)), profile)

    @everywhere
    def test_a_registration_without_fields_sends_none(self, fake: FakeChabi, client: Any) -> None:
        done(client.register("one@example.com", PASSWORD))
        self.assertNotIn("fields", body_of(fake.requests[-1]))
        done(client.register("two@example.com", PASSWORD, fields=None))
        self.assertNotIn("fields", body_of(fake.requests[-1]))
        self.assertEqual(done(client.register("three@example.com", PASSWORD, fields={})).fields, {})
        # Left out too: a Chabi that is older than the fields refuses a member it does not know.
        self.assertNotIn("fields", body_of(fake.requests[-1]))

    @everywhere
    def test_an_answer_without_fields_has_an_empty_mapping(self, fake: FakeChabi, client: Any) -> None:
        for change in (without("fields"), having(fields=None), having(fields={})):
            fake.alter_next(REGISTER, change)
            email = f"n{len(fake.requests)}@example.com"
            self.assertEqual(done(client.register(email, PASSWORD, fields={"team": "a"})).fields, {})
            fake.alter_next(LOGIN, lambda data, change=change: {**data, "user": change(data["user"])})
            tokens = done(client.login(email, PASSWORD))
            self.assertEqual(tokens.user.fields, {})
            for call in (lambda: client.profile(tokens.access_token), lambda: client.update_profile(tokens.access_token, name="x")):
                fake.alter_next(ME, change)
                self.assertEqual(done(call()).fields, {})

    @everywhere
    def test_an_answer_with_other_fields_is_refused_and_not_repeated(self, fake: FakeChabi, client: Any) -> None:
        token = done(client.login(EMAIL, PASSWORD)).access_token
        for wrong in (
            "TEAM-MARKER",
            ["TEAM-MARKER"],
            True,
            0,
            {"team": ["TEAM-MARKER"]},
            {"team": {"a": "TEAM-MARKER"}},
            {"team": "TEAM-MARKER", "seats": 1.0},
            {"team": "TEAM-MARKER", "seats": 1e3},
            {"team": "TEAM-MARKER", "seats": None},
            {"TEAM-MARKER": float("nan")},
        ):
            with self.subTest(wrong=wrong):
                fake.alter_next(ME, having(fields=wrong))
                with self.assertRaises(ChabiUnavailableError) as caught:
                    done(client.profile(token))
                self.assertEqual(caught.exception.code, "invalid_response")
                self.assertIn("fields", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn("TEAM-MARKER", shown(caught.exception))

    @everywhere
    def test_what_is_not_exact_is_refused_before_it_is_sent(self, fake: FakeChabi, client: Any) -> None:
        for value, marker in (
            (1.0, "1.0"),
            (8675309.25, "8675309"),
            (float("nan"), "nan"),
            (float("inf"), "inf"),
            (float("-inf"), "inf"),
            (["TEAM-MARKER"], "MARKER"),
            ({"a": 8675309.5}, "8675309"),
            (b"TEAM-MARKER", "MARKER"),
            (8675309 + 1j, "8675309"),
        ):
            for call in (
                lambda: client.register("new@example.com", PASSWORD, fields={"team": "FIRST-MARKER", "seats": value}),
                lambda: client.update_profile("AT-MARKER", fields={"team": "FIRST-MARKER", "seats": value}),
            ):
                with self.subTest(value=repr(value)):
                    with self.assertRaises(TypeError) as caught:
                        done(call())
                    # Its message alone: a traceback has this file's own lines in it.
                    text = str(caught.exception) + repr(caught.exception.args)
                    self.assertIn("fields.seats must be", text)
                    self.assertNotIn(marker, text)
                    self.assertNotIn("FIRST-MARKER", text)
                    self.assertIsNone(caught.exception.__context__)
        for fields in ("TEAM-MARKER", ["TEAM-MARKER"], 7, {7: "TEAM-MARKER"}, {True: "a"}, {"A NAME-MARKER\n": 1.5}):
            with self.subTest(fields=fields):
                with self.assertRaises(TypeError) as caught:
                    done(client.update_profile("AT-MARKER", fields=fields))
                self.assertIn("field", str(caught.exception))
                self.assertNotIn("MARKER", str(caught.exception) + repr(caught.exception.args))
        self.assertEqual(fake.requests, [])

    @everywhere
    def test_the_other_rules_are_the_servers(self, fake: FakeChabi, client: Any) -> None:
        """A name or a size that Chabi refuses is sent, and its answer names the field."""
        for name, value in (("Not A Name", "x"), ("seats", MAX + 2), ("seats", "5"), ("team", "x" * 600)):
            fake.fail_next(REGISTER, 400, code="validation_failed")
            with self.assertRaises(ChabiApiError) as caught:
                done(client.register("new@example.com", PASSWORD, fields={name: value}))
            self.assertEqual(caught.exception.code, "validation_failed")
            self.assertEqual(body_of(fake.requests[-1])["fields"], {name: value})

    @everywhere
    def test_the_fields_of_a_sign_up_form(self, fake: FakeChabi, client: Any) -> None:
        fields = done(client.sign_up_fields())
        self.assertEqual(
            fields,
            [
                SignUpField("team", "Team", "string", ("Research", "Sales"), 200, True, SIGN_UP_FIELDS[0]),
                SignUpField("seats", "Seats", "integer", (), 0, False, SIGN_UP_FIELDS[1]),
            ],
        )
        request = fake.requests[-1]
        self.assertEqual((request["method"], request["body"]), ("GET", b""))
        if fake.confidential:
            self.assertEqual(request["path"], FORM)
            self.assertEqual(request["headers"]["authorization"], basic(fake.client_id, SECRET))
        else:
            self.assertEqual(request["path"], f"{FORM}?client_id=app_test")
            self.assertNotIn("authorization", request["headers"])
        fake.fail_next(FORM, 429)
        with self.assertRaises(ChabiApiError) as caught:
            done(client.sign_up_fields())
        self.assertEqual(caught.exception.code, "rate_limited")
        fake.alter_next(FORM, lambda _: [])
        self.assertEqual(done(client.sign_up_fields()), [])
        for wrong in (
            {},
            None,
            [None],
            [{}],
            [{**SIGN_UP_FIELDS[0], "name": 7}],
            [{**SIGN_UP_FIELDS[0], "options": "Research"}],
            [{**SIGN_UP_FIELDS[0], "max_length": True}],
            [{**SIGN_UP_FIELDS[0], "required_at_sign_up": 1}],
        ):
            with self.subTest(wrong=wrong):
                fake.alter_next(FORM, lambda _, wrong=wrong: wrong)
                with self.assertRaises(ChabiUnavailableError) as refused:
                    done(client.sign_up_fields())
                self.assertEqual(refused.exception.code, "invalid_response")

    def test_a_client_id_is_one_value_of_the_query(self) -> None:
        with FakeChabi() as fake:
            fake.client_id = "app&x=/../ \u00e9"
            for client in clients(fake):
                self.assertEqual(len(done(client.sign_up_fields())), 2)

    def test_a_confidential_client_names_the_user_of_a_call(self) -> None:
        with server_side() as (fake, _):
            for client in clients(fake):
                token = done(client.login(EMAIL, PASSWORD)).access_token
                done(client.update_profile(token, name="Ada", forwarded=FORWARDED))
                self.assertEqual(fake.requests[-1]["headers"]["x-forwarded-for"], FORWARDED.ip)
                done(client.sign_up_fields(forwarded=FORWARDED))
                self.assertEqual(fake.requests[-1]["headers"]["x-forwarded-for"], FORWARDED.ip)
                email = f"n{len(fake.requests)}@example.com"
                done(client.register(email, PASSWORD, fields={"vip": True}, forwarded=FORWARDED))
                self.assertEqual(fake.requests[-1]["headers"]["x-forwarded-for"], FORWARDED.ip)

    def test_the_codes_of_fields(self) -> None:
        self.assertEqual(
            (Codes.USER_FIELD_LIMIT_REACHED, Codes.USER_FIELD_IN_TOKEN),
            ("user_field_limit_reached", "user_field_in_token"),
        )


class HiddenFieldsTest(unittest.TestCase):
    def assert_clean(self, text: str) -> None:
        for value in SECRETS.values():
            self.assertNotIn(str(value), text)

    @everywhere
    def test_no_repr_shows_a_value(self, fake: FakeChabi, client: Any) -> None:
        user = done(client.register("new@example.com", PASSWORD, fields=SECRETS))
        tokens = done(client.login("new@example.com", PASSWORD))
        profile = done(client.profile(tokens.access_token))
        token = fake.sign_access_token(fields=SECRETS)
        claims = Verifier(fake.issuer, fake.client_id).verify(token)
        for one in (user, tokens, tokens.user, profile, claims):
            self.assert_clean(f"{one} {one!r} {[one]} {({'a': (one,)})}")
        for one in (user, tokens.user, profile, claims):
            # Not lost: only not printed.
            self.assertEqual(dict(one.fields), SECRETS)
            self.assertEqual(one.raw["fields"], SECRETS)

    def test_a_user_can_still_be_copied_and_stored(self) -> None:
        user = _ops.to_user({"id": "u", "email": EMAIL, "fields": SECRETS})
        self.assertEqual(pickle.loads(pickle.dumps(user)), user)
        self.assertEqual(copy.deepcopy(user), user)
        # A user made as before the fields came has none.
        self.assertEqual(User(id="u", email=EMAIL, name="", email_verified=False, raw={}).fields, {})

    def test_no_error_repeats_a_value(self) -> None:
        """Whatever answers, and whatever it repeats of the request."""

        def loud(request: Request) -> Response:
            raise OSError(f"cannot send {request.body!r}")

        def echo(shape: Callable[[str], Any]) -> Callable[[Request], Response]:
            return lambda request: Response(400, {}, json.dumps(shape((request.body or b"").decode())).encode())

        answers = {
            "loud": loud,
            "text": lambda request: Response(400, {}, request.body or b""),
            "success": lambda request: Response(200, {}, request.body or b""),
            "message": echo(lambda said: {"error": {"code": "invalid_json", "message": said}}),
            "code": echo(lambda said: {"error": {"code": said, "message": "m"}}),
            "oauth": echo(lambda said: {"error": "invalid", "error_description": said}),
        }
        for what, answer in answers.items():
            for client in over(answer):
                for call in (
                    lambda: client.register(EMAIL, PASSWORD, fields=SECRETS),
                    lambda: client.update_profile("AT-MARKER", fields=SECRETS),
                ):
                    with self.subTest(what=what, client=type(client).__name__):
                        with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                            done(call())
                        self.assert_clean(shown(caught.exception) + repr(vars(caught.exception)))

    def test_each_value_is_hidden_whatever_the_field_is_called(self) -> None:
        for name in ("team", "name", "email", "description", "scope", "limit", "client_id"):
            for value, said in (
                ("TEAM-MARKER", "TEAM-MARKER"),
                (8675309123, "8675309123"),
                (True, f'{{"fields":{{"{name}":true}}}}'),
                (False, f'"{name}":false'),
            ):
                for member in ("fields", "Fields"):
                    request = build("POST", "/x", body={member: {name: value}})
                    body = json.dumps({"error": {"code": "invalid_input", "message": f"not {said}"}}).encode()

                    async def later(_: Request, body: bytes = body) -> Response:
                        return Response(400, {}, body)

                    for response in (
                        exchange(lambda _, body=body: Response(400, {}, body), request),
                        asyncio.run(_exchange(later, request)),
                    ):
                        with self.subTest(name=name, value=value, member=member):
                            with self.assertRaises(ChabiApiError) as caught:
                                read(response)
                            self.assertEqual(caught.exception.message, HIDDEN)

    def test_the_name_of_a_field_is_shown(self) -> None:
        request = build("POST", "/x", body={"name": "Ada", "fields": {"team": "TEAM-MARKER", "vip": True}})
        message = "fields.team of Ada: not one of the options; vip is not a field you can set"
        body = json.dumps({"error": {"code": "validation_failed", "message": message}}).encode()
        with self.assertRaises(ChabiApiError) as caught:
            read(exchange(lambda _: Response(400, {}, body), request))
        self.assertEqual(caught.exception.message, message)


class SharedFieldsTest(unittest.TestCase):
    """The section ``fields`` of the cases that the Go and the TypeScript SDK read too."""

    def test_malformed_fields_are_refused_in_an_answer_and_in_a_token(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            payload = payload_of(fake.sign_access_token())
            self.assertTrue(CASES["fields"]["malformed"])
            for text in CASES["fields"]["malformed"]:
                answer = f'{{"data":{{"id":"u","email":"{EMAIL}","fields":{text}}}}}'.encode()
                for client in over(lambda _, answer=answer: Response(200, {}, answer)):
                    with self.subTest(text, client=type(client).__name__):
                        with self.assertRaises(ChabiUnavailableError) as caught:
                            done(client.profile("AT"))
                        self.assertEqual(caught.exception.code, "invalid_response")
                        self.assertNotIn("MARKER", shown(caught.exception))
                with self.subTest(text, client="Verifier"):
                    with self.assertRaises(TokenError) as refused:
                        verifier.verify(sign(fake, {**payload, "fields": json.loads(text)}))
                    self.assertEqual((refused.exception.code, refused.exception.reason), ("invalid_token", "claims"))
                    self.assertNotIn("MARKER", shown(refused.exception))

    def test_a_whole_number_of_64_bits_is_read_exactly(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            for number in (MAX + 2, 2**63 - 1, -(2**63)):
                self.assertEqual(_ops.to_user({"id": "u", "email": EMAIL, "fields": {"a": number}}).fields, {"a": number})
                self.assertEqual(verifier.verify(fake.sign_access_token(fields={"a": number})).fields, {"a": number})

    def test_a_message_that_repeats_a_value_is_not_shown(self) -> None:
        self.assertTrue(CASES["fields"]["repeats"])
        for case in (*CASES["fields"]["repeats"], *MORE_REPEATS):
            body = json.dumps({"error": {"code": "invalid_input", "message": case["text"]}}).encode()
            for client in over(lambda _, body=body: Response(400, {}, body)):
                with self.subTest(case["name"], client=type(client).__name__):
                    with self.assertRaises(ChabiApiError) as caught:
                        done(client.update_profile("AT-MARKER", fields=case["fields"]))
                    self.assertEqual((caught.exception.code, caught.exception.message), ("invalid_input", HIDDEN))

    def test_a_whole_body_whatever_the_case_of_its_members(self) -> None:
        self.assertTrue(CASES["fields"]["bodies"])
        for case in CASES["fields"]["bodies"]:
            answer = json.dumps({"error": {"code": "invalid_input", "message": case["text"]}}).encode()
            for client in over(lambda _, answer=answer: Response(400, {}, answer)):
                with self.subTest(case["name"], client=type(client).__name__):
                    with self.assertRaises(ChabiApiError) as caught:
                        done(client.request("PATCH", ME, body=case["body"], bearer="AT-MARKER"))
                    self.assertEqual((caught.exception.code, caught.exception.message), ("invalid_input", HIDDEN))

    def test_the_request_id_of_a_registration(self) -> None:
        self.assertTrue(CASES["fields"]["request_ids"])
        for case in CASES["fields"]["request_ids"]:
            request_id = case["request_id"]
            error = {"code": "invalid_input", "message": "m"}
            for headers, answer in (
                ({"x-request-id": request_id}, {"error": error}),
                ({}, {"error": error, "meta": {"request_id": request_id}}),
            ):
                body = json.dumps(answer).encode()
                for client in over(lambda _, headers=headers, body=body: Response(400, headers, body)):
                    with self.subTest(case["name"], client=type(client).__name__, headers=headers):
                        with self.assertRaises(ChabiApiError) as caught:
                            done(client.register(EMAIL, PASSWORD, fields=case["fields"]))
                        self.assertEqual(caught.exception.request_id, request_id if case["shown"] else None)



class FieldsClaimTest(unittest.TestCase):
    def test_the_values_of_a_token(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = verifier.verify(fake.sign_access_token(fields=VALUES))
            self.assertEqual((dict(claims.fields), types_of(claims.fields)), (VALUES, TYPES))
            with self.assertRaises(TypeError):
                claims.fields["team"] = "x"  # type: ignore[index]

    def test_a_token_without_them_has_an_empty_mapping(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            payload = payload_of(fake.sign_access_token())
            for more in ({}, {"fields": None}, {"fields": {}}):
                with self.subTest(more=more):
                    self.assertEqual(verifier.verify(sign(fake, {**payload, **more})).fields, {})

    def test_a_claim_of_another_type_is_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            payload = payload_of(fake.sign_access_token())
            for more in (
                {"fields": "TEAM-MARKER"},
                {"fields": ["TEAM-MARKER"]},
                {"fields": []},
                {"fields": ""},
                {"fields": 0},
                {"fields": False},
                {"fields": {"team": ["TEAM-MARKER"]}},
                {"fields": {"team": {"a": "TEAM-MARKER"}}},
                {"fields": {"seats": 1.0}},
                {"fields": {"seats": None}},
                # Go would read it as the claim.
                {"Fields": {"team": "TEAM-MARKER"}},
            ):
                with self.subTest(more=more):
                    with self.assertRaises(TokenError) as caught:
                        verifier.verify(sign(fake, {**payload, **more}))
                    self.assertEqual((caught.exception.code, caught.exception.reason), ("invalid_token", "claims"))
                    self.assertNotIn("TEAM-MARKER", shown(caught.exception) + repr(vars(caught.exception)))


if __name__ == "__main__":
    unittest.main()
