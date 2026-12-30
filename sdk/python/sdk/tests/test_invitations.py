"""The methods for invitations: the administrator's, and those of the person who is invited."""

from __future__ import annotations

import copy
import json
import pickle
import re
import unittest
from typing import Any, Callable

from chabi import (
    ChabiApiError,
    ChabiUnavailableError,
    Codes,
    Forwarded,
    Invitation,
    InvitationInfo,
    SentInvitation,
    User,
    _ops,
)
from chabi._wire import Request, Response
from chabi.aio import AsyncConfidentialClient, AsyncPublicClient
from chabi.client import ConfidentialClient, PublicClient
from tests.fake_chabi import (
    ADMIN_TOKEN,
    CLOSED_INVITATION,
    INVITATION,
    INVITATION_INFO,
    INVITATION_TOKEN,
    FakeChabi,
)
from tests.test_cases import CASES
from tests.test_client import PASSWORD, body_of, having, shown, without
from tests.test_confidential import SECRET, basic, server_side
from tests.test_fields import done, everywhere, over
from tests.test_groups import REFUSED, REPEATS, Call, repeating, use
from tests.test_groups import both as both_confidential

INSPECT = "/api/v1/auth/invitations/inspect"
ACCEPT = "/api/v1/auth/invitations/accept"
MANY = "/api/v1/tenants/{}/invitations"
ONE = MANY + "/{}"
IDS = ("tenant-1", "invitation-1")
HIDDEN = "status 400; the message repeats a secret of the request and is not shown"
FORWARDED = Forwarded(ip="203.0.113.9")
ADDRESS = "grace@example.com"

pending = Invitation(
    id="invitation-1",
    tenant_id="tenant-1",
    email=ADDRESS,
    name="Grace",
    status="pending",
    role_ids=("role-1",),
    group_ids=("group-1", "group-2"),
    fields={"team": "TEAM-MARKER", "seats": 3, "vip": True},
    invited_by_type="root",
    invited_by="admin-key",
    mailed=False,
    user_id=None,
    expires_at="2027-01-06T10:00:00.5Z",
    created_at="2026-12-30T10:00:00Z",
    updated_at="2026-12-30T11:00:00Z",
    closed_at=None,
    raw=INVITATION,
)
closed = Invitation(
    id="invitation-1",
    tenant_id="tenant-1",
    email=ADDRESS,
    name="Grace",
    status="accepted",
    role_ids=("role-1",),
    group_ids=("group-1", "group-2"),
    fields={},
    invited_by_type="root",
    invited_by="admin-key",
    mailed=False,
    user_id="user-9",
    expires_at="2027-01-06T10:00:00.5Z",
    created_at="2026-12-30T10:00:00Z",
    updated_at="2026-12-30T11:00:00Z",
    closed_at="2026-12-30T12:00:00Z",
    raw=CLOSED_INVITATION,
)
sent = SentInvitation(
    invitation=pending, token=INVITATION_TOKEN, raw={"invitation": INVITATION, "token": INVITATION_TOKEN}
)

EVERYTHING: dict[str, Any] = {
    "name": "Grace",
    "role_ids": ["role-1"],
    "group_ids": ["group-1", "group-2"],
    "fields": {"team": "TEAM-MARKER", "seats": 3, "vip": True, "note": None},
    "expires_in_seconds": 3600,
    "send_email": False,
}
CALLS = (
    Call("create_invitation", "POST", MANY, IDS[:1], sent, (ADDRESS,), tuple(EVERYTHING.items()), body={"email": ADDRESS, **EVERYTHING}),
    Call("list_invitations", "GET", MANY, IDS[:1], [pending, closed], (50, 100), (("status", "pending"),), "?limit=50&offset=100&status=pending"),
    Call("get_invitation", "GET", ONE, IDS, pending),
    Call("resend_invitation", "POST", ONE + "/resend", IDS, sent, (), (("expires_in_seconds", 7200), ("send_email", False)), body={"expires_in_seconds": 7200, "send_email": False}),
    Call("revoke_invitation", "DELETE", ONE, IDS, None),
)


def called(name: str) -> Call:
    return next(call for call in CALLS if call.name == name)


def servers(answer: Callable[[Request], Response]) -> tuple[Any, ...]:
    """Both confidential clients, over a transport of the application."""
    return over(answer)[2:]


def answering(status: int, answer: Any) -> Callable[[Request], Response]:
    body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
    return lambda _: Response(status, {}, body)


class AdministratorTest(unittest.TestCase):
    def test_the_calls_are_the_administrators(self) -> None:
        encoded = basic("app_test", SECRET).removeprefix("Basic ")
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for call in CALLS:
                    with self.subTest(client=type(client).__name__, call=call.name):
                        self.assertEqual(use(client, call, forwarded=FORWARDED), call.want)
                        request = fake.requests[-1]
                        self.assertEqual(
                            (request["method"], request["path"]),
                            (call.method, call.path.format(*call.ids) + call.query),
                        )
                        self.assertEqual(body_of(request) if request["body"] else None, call.body)
                        self.assertEqual(request["headers"]["authorization"], f"Bearer {ADMIN_TOKEN}")
                        self.assertEqual(request["headers"]["x-forwarded-for"], FORWARDED.ip)
                        # Chabi refuses the key here: a repeated create replaces the invitation.
                        self.assertNotIn("idempotency-key", request["headers"])
                        for own in (SECRET, encoded, fake.client_id):
                            self.assertNotIn(own, repr((request["path"], request["headers"], request["body"])))
            self.assertEqual(len(fake.requests), 2 * len(CALLS))

    def test_the_calls_are_all_there_are(self) -> None:
        routes = [
            (method, re.sub(r"\{\w+\}", "{}", path))
            for method, path in _ops.ROUTES
            if "/tenants/" in path and "invitations" in path
        ]
        self.assertEqual(sorted((call.method, call.path) for call in CALLS), sorted(routes))

    def test_the_public_clients_have_none_of_it(self) -> None:
        for client in (PublicClient, AsyncPublicClient):
            self.assertEqual([call.name for call in CALLS if hasattr(client, call.name)], [])

    def test_an_id_is_one_path_segment(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for call in CALLS:
                    for i in range(len(call.ids)):

                        def with_id(value: Any) -> tuple[Any, ...]:
                            return (*call.ids[:i], value, *call.ids[i + 1 :])

                        for value, escaped in (("a/b", "a%2Fb"), ("a?b#c", "a%3Fb%23c"), ("100%", "100%25"), ("\u00e9 ", "%C3%A9%20")):
                            with self.subTest(client=type(client).__name__, call=call.name, i=i, value=value):
                                use(client, call, ids=with_id(value))
                                self.assertEqual(
                                    fake.requests[-1]["path"], call.path.format(*with_id(escaped)) + call.query
                                )
                        before = len(fake.requests)
                        for value in (*REFUSED, None, 7):
                            with self.subTest(client=type(client).__name__, call=call.name, i=i, value=value):
                                with self.assertRaises((ValueError, TypeError)) as caught:
                                    use(client, call, ids=with_id(value))
                                self.assertNotIn(ADMIN_TOKEN, shown(caught.exception))
                        self.assertEqual(len(fake.requests), before)

    def test_what_is_left_out_is_not_sent(self) -> None:
        nothing = dict.fromkeys(EVERYTHING)
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for given in (
                    {},
                    {"name": ""},
                    {"expires_in_seconds": 0},
                    {"send_email": True},
                    {"role_ids": [], "group_ids": []},
                    {"fields": {"team": None}},
                ):
                    for more in (given, {**nothing, **given}):
                        with self.subTest(client=type(client).__name__, given=more):
                            done(client.create_invitation(ADMIN_TOKEN, "tenant-1", ADDRESS, **more))
                            self.assertEqual(body_of(fake.requests[-1]), {"email": ADDRESS, **given})
                for given in ({}, {"expires_in_seconds": 0}, {"send_email": True}):
                    for more in (given, {"expires_in_seconds": None, "send_email": None, **given}):
                        with self.subTest(client=type(client).__name__, given=more):
                            done(client.resend_invitation(ADMIN_TOKEN, *IDS, **more))
                            self.assertEqual(json.loads(fake.requests[-1]["body"]), given)
                # A tuple is a list too. An empty mapping of fields says nothing, as at the sign-up.
                done(client.create_invitation(ADMIN_TOKEN, "tenant-1", ADDRESS, role_ids=("a", "b"), fields={}))
                self.assertEqual(body_of(fake.requests[-1]), {"email": ADDRESS, "role_ids": ["a", "b"]})

    def test_pages_and_the_status(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for given, query in (
                    ({}, ""),
                    ({"limit": 7}, "?limit=7"),
                    ({"offset": 40}, "?offset=40"),
                    ({"status": "expired"}, "?status=expired"),
                    ({"status": ""}, ""),
                    ({"limit": 7, "status": ""}, "?limit=7"),
                    ({"limit": 1, "offset": 0, "status": "a&b=\u00e9"}, "?limit=1&offset=0&status=a%26b%3D%C3%A9"),
                ):
                    done(client.list_invitations(ADMIN_TOKEN, "tenant-1", **given))
                    self.assertEqual(fake.requests[-1]["path"], MANY.format("tenant-1") + query)

    def test_what_is_of_another_type_is_refused_before_it_is_sent(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for call in (
                    *(
                        lambda given=given: client.create_invitation(ADMIN_TOKEN, "tenant-1", ADDRESS, **given)
                        for given in (
                            {"name": 7},
                            {"role_ids": "ID-MARKER"},
                            {"group_ids": "ID-MARKER"},
                            {"role_ids": ["ID-MARKER", 7]},
                            {"group_ids": {"ID-MARKER": 1}},
                            {"role_ids": b"ID-MARKER"},
                            {"fields": {"seats": 1.5}},
                            {"fields": "ID-MARKER"},
                            {"expires_in_seconds": 3600.0},
                            {"expires_in_seconds": True},
                            {"expires_in_seconds": "3600"},
                            {"send_email": 0},
                        )
                    ),
                    lambda: client.create_invitation(ADMIN_TOKEN, "tenant-1", ""),
                    lambda: client.create_invitation(ADMIN_TOKEN, "tenant-1", None),
                    lambda: client.resend_invitation(ADMIN_TOKEN, *IDS, expires_in_seconds=1.0),
                    lambda: client.resend_invitation(ADMIN_TOKEN, *IDS, send_email="no"),
                    lambda: client.list_invitations(ADMIN_TOKEN, "tenant-1", status=7),
                    lambda: client.list_invitations(ADMIN_TOKEN, "tenant-1", limit="1"),
                ):
                    with self.assertRaises((ValueError, TypeError)) as caught:
                        done(call())
                    self.assertNotIn("ID-MARKER", str(caught.exception))
            self.assertEqual(fake.requests, [])

    def test_the_token_is_there_only_when_chabi_did_not_mail_it(self) -> None:
        mailed = {**INVITATION, "mailed": True}
        for answer in ({}, {"token": None}, {"token": ""}):
            for name in ("create_invitation", "resend_invitation"):
                for client in servers(answering(201, {"data": {"invitation": mailed, **answer}})):
                    with self.subTest(client=type(client).__name__, call=name, answer=answer):
                        result = use(client, called(name))
                        self.assertIsNone(result.token)
                        self.assertIs(result.invitation.mailed, True)

    def test_send_email_decides_on_the_token(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for name in ("create_invitation", "resend_invitation"):
                    ids = (*called(name).ids, *called(name).arguments)
                    for given, mailed in (({}, True), ({"send_email": True}, True), ({"send_email": False}, False)):
                        with self.subTest(client=type(client).__name__, call=name, given=given):
                            result = done(getattr(client, name)(ADMIN_TOKEN, *ids, **given))
                            self.assertIs(result.invitation.mailed, mailed)
                            self.assertEqual(result.token, None if mailed else INVITATION_TOKEN)

    def test_without_a_bearer_nothing_is_sent(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for call in CALLS:
                    for bearer in ("", None, f"{ADMIN_TOKEN}\n"):
                        with self.subTest(client=type(client).__name__, call=call.name, bearer=bearer):
                            with self.assertRaises((ValueError, TypeError)) as caught:
                                use(client, call, bearer)
                            self.assertNotIn(ADMIN_TOKEN, shown(caught.exception))
            self.assertEqual(fake.requests, [])

    def test_the_administrators_token_is_in_no_error(self) -> None:
        with repeating() as url:
            for client in (ConfidentialClient(url, "app_test", SECRET), AsyncConfidentialClient(url, "app_test", SECRET)):
                for way in REPEATS:
                    for call in CALLS:
                        with self.subTest(client=type(client).__name__, call=call.name, way=way):
                            with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                                use(client, call, ids=(way, *call.ids[1:]))
                            self.assertNotIn(ADMIN_TOKEN, shown(caught.exception) + repr(vars(caught.exception)))

    def test_an_answer_has_to_be_one(self) -> None:
        def wrong_ones() -> list[Any]:
            wrong: list[Any] = [None, "TOKEN-MARKER", 7, [], {}, having(role_ids="r")(INVITATION)]
            for name in ("id", "tenant_id", "email", "status", "invited_by_type", "mailed", "expires_at", "created_at", "updated_at"):
                wrong += [without(name)(INVITATION), having(**{name: ["TOKEN-MARKER"]})(INVITATION)]
            for name in ("role_ids", "group_ids"):
                wrong += [without(name)(INVITATION), having(**{name: None})(INVITATION)]
            for name in ("name", "group_ids", "invited_by", "user_id", "closed_at"):
                wrong.append(having(**{name: 7})(INVITATION))
            return wrong

        cases = [("get_invitation", one) for one in wrong_ones()]
        cases += [("list_invitations", one) for one in ({}, INVITATION, None, *([one] for one in wrong_ones()))]
        for name in ("create_invitation", "resend_invitation"):
            cases += [(name, one) for one in (None, [], "TOKEN-MARKER", {"token": "TOKEN-MARKER"}, INVITATION)]
            cases += [(name, {"invitation": one, "token": "TOKEN-MARKER"}) for one in wrong_ones()]
            cases += [(name, {"invitation": INVITATION, "token": one}) for one in (7, ["TOKEN-MARKER"], True)]
        for name, data in cases:
            for client in servers(answering(200, {"data": data})):
                with self.subTest(client=type(client).__name__, call=name, data=data):
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        use(client, called(name))
                    self.assertEqual(caught.exception.code, "invalid_response")
                    self.assertIsNone(caught.exception.__context__)
                    self.assertNotIn("TOKEN-MARKER", shown(caught.exception))

    def test_malformed_fields_refuse_the_answer(self) -> None:
        self.assertTrue(CASES["fields"]["malformed"])
        for text in CASES["fields"]["malformed"]:
            one = json.dumps(without("fields")(INVITATION))[:-1] + f', "fields": {text}}}'
            for name, data in (
                ("get_invitation", one),
                ("list_invitations", f"[{one}]"),
                ("create_invitation", f'{{"invitation": {one}, "token": "{INVITATION_TOKEN}"}}'),
                ("resend_invitation", f'{{"invitation": {one}, "token": "{INVITATION_TOKEN}"}}'),
            ):
                for client in servers(answering(200, f'{{"data": {data}}}'.encode())):
                    with self.subTest(client=type(client).__name__, call=name, fields=text):
                        with self.assertRaises(ChabiUnavailableError) as caught:
                            use(client, called(name))
                        self.assertEqual(caught.exception.code, "invalid_response")
                        self.assertIn("fields", str(caught.exception))
                        self.assertNotIn("MARKER", shown(caught.exception))


class PersonTest(unittest.TestCase):
    def signed(self, fake: FakeChabi, members: dict[str, Any]) -> None:
        """The last request names the application as a sign-up does, and has these members."""
        request = fake.requests[-1]
        body = body_of(request)
        if fake.confidential:
            self.assertEqual(request["headers"]["authorization"], basic(fake.client_id, SECRET))
            self.assertEqual(body, members)
        else:
            self.assertNotIn("authorization", request["headers"])
            self.assertEqual(body, {**members, "client_id": fake.client_id})
        self.assertNotIn(SECRET, repr((request["path"], body)))

    @everywhere
    def test_inspect(self, fake: FakeChabi, client: Any) -> None:
        self.assertEqual(
            done(client.inspect_invitation(INVITATION_TOKEN)),
            InvitationInfo("Example", ADDRESS, "Grace", "2027-01-06T10:00:00.5Z", INVITATION_INFO),
        )
        request = fake.requests[-1]
        self.assertEqual((request["method"], request["path"]), ("POST", INSPECT))
        self.signed(fake, {"token": INVITATION_TOKEN})
        fake.alter_next(INSPECT, having(name=""))
        self.assertEqual(done(client.inspect_invitation(INVITATION_TOKEN)).name, "")

    @everywhere
    def test_accept(self, fake: FakeChabi, client: Any) -> None:
        for given, name, fields in (
            ({}, "Grace", {"seats": 3}),
            ({"name": None, "fields": None}, "Grace", {"seats": 3}),
            ({"name": ""}, "", {"seats": 3}),
            ({"name": "G. H.", "fields": {"seats": None, "vip": False}}, "G. H.", {"vip": False}),
        ):
            with self.subTest(given=given):
                user = done(client.accept_invitation(INVITATION_TOKEN, PASSWORD, **given))
                self.assertIsInstance(user, User)
                self.assertEqual((user.id, user.email, user.name, user.fields), ("user-9", ADDRESS, name, fields))
                request = fake.requests[-1]
                self.assertEqual((request["method"], request["path"]), ("POST", ACCEPT))
                members = {member: value for member, value in given.items() if value is not None}
                self.signed(fake, {"token": INVITATION_TOKEN, "password": PASSWORD, **members})

    @everywhere
    def test_an_argument_that_cannot_be_sent(self, fake: FakeChabi, client: Any) -> None:
        for call in (
            lambda: client.inspect_invitation(""),
            lambda: client.inspect_invitation(None),
            lambda: client.accept_invitation("", PASSWORD),
            lambda: client.accept_invitation(INVITATION_TOKEN, ""),
            lambda: client.accept_invitation(INVITATION_TOKEN, None),
            lambda: client.accept_invitation(INVITATION_TOKEN, PASSWORD, 7),
            lambda: client.accept_invitation(INVITATION_TOKEN, PASSWORD, fields={"seats": 1.5}),
            lambda: client.accept_invitation([INVITATION_TOKEN], PASSWORD),
        ):
            with self.assertRaises((ValueError, TypeError)) as caught:
                done(call())
            self.assertNotIn("MARKER", shown(caught.exception))
        self.assertEqual(fake.requests, [])

    def test_a_confidential_client_names_the_person(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                done(client.inspect_invitation(INVITATION_TOKEN, forwarded=FORWARDED))
                self.assertEqual(fake.requests[-1]["headers"]["x-forwarded-for"], FORWARDED.ip)
                done(client.accept_invitation(INVITATION_TOKEN, PASSWORD, forwarded=FORWARDED))
                self.assertEqual(fake.requests[-1]["headers"]["x-forwarded-for"], FORWARDED.ip)

    @everywhere
    def test_an_answer_has_to_be_one(self, fake: FakeChabi, client: Any) -> None:
        for change in (
            lambda _: None,
            lambda _: [],
            without("tenant_name"),
            without("email"),
            without("expires_at"),
            having(name=7),
            having(expires_at=["TOKEN-MARKER"]),
        ):
            fake.alter_next(INSPECT, change)
            with self.assertRaises(ChabiUnavailableError) as caught:
                done(client.inspect_invitation(INVITATION_TOKEN))
            self.assertEqual(caught.exception.code, "invalid_response")
            self.assertNotIn("MARKER", shown(caught.exception))

    def test_malformed_fields_refuse_the_answer(self) -> None:
        for text in CASES["fields"]["malformed"]:
            answer = f'{{"data":{{"id":"u","email":"{ADDRESS}","fields":{text}}}}}'.encode()
            for client in over(answering(201, answer)):
                with self.subTest(client=type(client).__name__, fields=text):
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        done(client.accept_invitation(INVITATION_TOKEN, PASSWORD))
                    self.assertEqual(caught.exception.code, "invalid_response")
                    self.assertNotIn("MARKER", shown(caught.exception))


class SecretTest(unittest.TestCase):
    PERSON: tuple[Callable[[Any, str], Any], ...] = (
        lambda client, token: client.inspect_invitation(token),
        lambda client, token: client.accept_invitation(token, PASSWORD, "Grace", fields={"team": "TEAM-MARKER"}),
    )

    def test_no_repr_shows_the_token_or_a_value(self) -> None:
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for name in ("create_invitation", "resend_invitation"):
                    result = use(client, called(name))
                    text = f"{result} {result!r} {[result]} {({'a': (result,)})} {result.invitation!r}"
                    self.assertNotIn("MARKER", text)
                    self.assertNotIn(INVITATION_TOKEN.lower(), text.lower())
                    self.assertIn("invitation-1", text)
                    # Not lost: only not printed.
                    self.assertEqual((result.token, result.raw["token"]), (INVITATION_TOKEN, INVITATION_TOKEN))
                    self.assertEqual(result.invitation.fields["team"], "TEAM-MARKER")
                    self.assertEqual(pickle.loads(pickle.dumps(result)), result)
                    self.assertEqual(copy.deepcopy(result), result)
                self.assertNotIn("MARKER", repr(use(client, called("list_invitations"))))
                self.assertNotIn("MARKER", repr(client))

    def test_the_token_is_in_no_error(self) -> None:
        """Whatever answers, and whatever it repeats of the request."""

        def loud(request: Request) -> Response:
            raise OSError(f"cannot send {request.body!r}")

        def echo(shape: Callable[[str], Any], status: int = 400) -> Callable[[Request], Response]:
            def answer(request: Request) -> Response:
                said = json.loads(request.body or b"{}")["token"]
                return Response(status, {}, json.dumps(shape(said)).encode())

            return answer

        answers: dict[str, Callable[[Request], Response]] = {
            "loud": loud,
            "text": lambda request: Response(400, {}, request.body or b""),
            "success": lambda request: Response(200, {}, request.body or b""),
            "message": echo(lambda said: {"error": {"code": "invalid_json", "message": f"no {said}"}}),
            "upper": echo(lambda said: {"error": {"code": "invalid_json", "message": said.upper()}}),
            "code": echo(lambda said: {"error": {"code": said, "message": "m"}}),
            "part of a code": echo(lambda said: {"error": {"code": f"x{said}", "message": "m"}}),
            "oauth": echo(lambda said: {"error": "invalid", "error_description": said}),
            "data": echo(lambda said: {"data": said}, 200),
            "meta": echo(lambda said: {"error": {"code": "invalid_json", "message": "m"}, "meta": {"request_id": f"r-{said}"}}),
            "header": lambda request: Response(
                400,
                {"x-request-id": json.loads(request.body or b"{}")["token"]},
                b'{"error":{"code":"invalid_json","message":"m"}}',
            ),
        }
        for what, answer in answers.items():
            for client in over(answer):
                for call in self.PERSON:
                    with self.subTest(what=what, client=type(client).__name__):
                        with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                            done(call(client, INVITATION_TOKEN))
                        text = shown(caught.exception) + repr(vars(caught.exception))
                        self.assertNotIn(INVITATION_TOKEN.lower(), text.lower())
                        self.assertNotIn(PASSWORD, text)

    def test_a_message_and_a_request_id_that_repeat_the_token(self) -> None:
        for token, message, request_id, want in (
            (INVITATION_TOKEN, f"no {INVITATION_TOKEN}", f"r-{INVITATION_TOKEN}-1", (HIDDEN, None)),
            (INVITATION_TOKEN, "verification token is invalid", "req-1", ("verification token is invalid", "req-1")),
            # Under 16 bytes it is hidden in a request ID only when it is all of it.
            ("chi_short", "m", "r-chi_short", ("m", "r-chi_short")),
            ("chi_short", "m", "chi_short", ("m", None)),
        ):
            error = {"code": "invalid_verification_token", "message": message}
            for headers, answer in (
                ({"x-request-id": request_id}, {"error": error}),
                ({}, {"error": error, "meta": {"request_id": request_id}}),
            ):
                body = json.dumps(answer).encode()
                for client in over(lambda _, headers=headers, body=body: Response(400, headers, body)):
                    for call in self.PERSON:
                        with self.subTest(client=type(client).__name__, token=token, request_id=request_id):
                            with self.assertRaises(ChabiApiError) as caught:
                                done(call(client, token))
                            self.assertEqual(caught.exception.code, "invalid_verification_token")
                            self.assertEqual((caught.exception.message, caught.exception.request_id), want)

    def test_the_lifetime_and_the_status_hide_nothing(self) -> None:
        def said(text: str) -> Callable[[Request], Response]:
            error = {"code": "validation_failed", "message": f"not {text}"}
            return answering(400, {"error": error, "meta": {"request_id": f"r-{text}"}})

        for text, call in (
            ("2592001", lambda client: client.create_invitation(ADMIN_TOKEN, "tenant-1", ADDRESS, expires_in_seconds=2592001)),
            ("2592001", lambda client: client.resend_invitation(ADMIN_TOKEN, *IDS, expires_in_seconds=2592001)),
            ("pending", lambda client: client.list_invitations(ADMIN_TOKEN, "tenant-1", status="pending")),
        ):
            for client in servers(said(text)):
                with self.subTest(client=type(client).__name__, text=text):
                    with self.assertRaises(ChabiApiError) as caught:
                        done(call(client))
                    self.assertEqual((caught.exception.message, caught.exception.request_id), (f"not {text}", f"r-{text}"))
        # The value of a custom field that has such a name still counts.
        for name, value in (("status", "TEAM-MARKER-LONG"), ("expires_in_seconds", 8675309123)):
            for client in servers(said(str(value))):
                with self.subTest(client=type(client).__name__, field=name):
                    with self.assertRaises(ChabiApiError) as caught:
                        done(client.create_invitation(ADMIN_TOKEN, "tenant-1", ADDRESS, fields={name: value}))
                    self.assertEqual(caught.exception.message, HIDDEN)

    def test_a_new_token_is_in_no_error(self) -> None:
        """The answer has the token, and is cut, is not JSON or is no answer of Chabi."""
        good = json.dumps({"data": {"invitation": INVITATION, "token": INVITATION_TOKEN}}).encode()
        for body in (good[:-1], good + b"}", b"[" + good + b"]", good.replace(b'"data"', b'"date"')):
            for name in ("create_invitation", "resend_invitation"):
                for client in servers(answering(201, body)):
                    with self.subTest(client=type(client).__name__, call=name, body=body[:12]):
                        with self.assertRaises(ChabiUnavailableError) as caught:
                            use(client, called(name))
                        self.assertNotIn("MARKER", shown(caught.exception))
                        self.assertIsNone(caught.exception.__context__)

    def test_the_codes_of_invitations(self) -> None:
        codes = (Codes.SIGN_UP_CLOSED, Codes.INVITATION_CLOSED, Codes.INVITATION_IN_PROGRESS)
        self.assertEqual(codes, ("sign_up_closed", "invitation_closed", "invitation_in_progress"))
        self.assertEqual(Codes.INVALID_VERIFICATION_TOKEN, "invalid_verification_token")
        self.assertEqual(Codes.CONFLICT, "conflict")
        self.assertLessEqual({*codes, Codes.INVALID_VERIFICATION_TOKEN, Codes.CONFLICT}, Codes.ALL)
        with server_side() as (fake, _):
            for client in both_confidential(fake):
                for call, path, code in (
                    (lambda: client.register(ADDRESS, PASSWORD), "/api/v1/auth/register", codes[0]),
                    (lambda: use(client, called("resend_invitation")), ONE.format(*IDS) + "/resend", codes[1]),
                    (lambda: use(client, called("revoke_invitation")), ONE.format(*IDS), codes[1]),
                    (lambda: client.accept_invitation(INVITATION_TOKEN, PASSWORD), ACCEPT, codes[2]),
                ):
                    fake.fail_next(path, 409, code=code)
                    with self.assertRaises(ChabiApiError) as caught:
                        done(call())
                    self.assertEqual((caught.exception.code, caught.exception.status), (code, 409))


if __name__ == "__main__":
    unittest.main()
