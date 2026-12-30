"""The methods for groups, of the blocking client and of the ``asyncio`` one."""

from __future__ import annotations

import asyncio
import inspect
import re
import unittest
from dataclasses import dataclass, replace
from typing import Any

from chabi import ChabiApiError, ChabiUnavailableError, Codes, Forwarded, Group, Role, User
from chabi import _ops
from chabi._wire import Request, Response
from chabi.aio import AsyncConfidentialClient
from chabi.client import ConfidentialClient
from tests.fake_chabi import ADMIN_TOKEN, GROUP, MEMBER, ROLE, FakeChabi
from tests.test_client import body_of, shown
from tests.test_confidential import SECRET, basic, server_side

GROUPS = "/api/v1/tenants/{}/groups"
ONE = GROUPS + "/{}"

group = Group(
    id="group-1",
    tenant_id="tenant-1",
    name="support",
    description="",
    created_at="2026-12-30T10:00:00.5Z",
    updated_at="2026-12-30T11:00:00Z",
    raw=GROUP,
)
role = Role(
    id="role-1",
    tenant_id="tenant-1",
    name="editor",
    description="Edits",
    permissions=("notes:write",),
    created_at="2026-12-30T10:00:00Z",
    updated_at="2026-12-30T11:00:00Z",
    raw=ROLE,
)
member = User(id="user-1", email="ada@example.com", name="Ada", email_verified=True, raw=MEMBER)
described = replace(group, description="Answers mail", raw={**GROUP, "description": "Answers mail"})


@dataclass(frozen=True)
class Call:
    """One method: ``path`` has a place for each of ``ids``, which come right after the bearer."""

    name: str
    method: str
    path: str
    ids: tuple[str, ...]
    want: Any
    arguments: tuple[Any, ...] = ()
    named: tuple[tuple[str, Any], ...] = ()
    query: str = ""
    body: Any = None


IDS = ("tenant-1", "group-1")
CALLS = (
    Call("create_group", "POST", GROUPS, IDS[:1], described, ("support", "Answers mail"), body={"name": "support", "description": "Answers mail"}),
    Call("list_groups", "GET", GROUPS, IDS[:1], [group], (50, 100), query="?limit=50&offset=100"),
    Call("get_group", "GET", ONE, IDS, group),
    Call("update_group", "PATCH", ONE, IDS, described, named=(("description", "Answers mail"),), body={"description": "Answers mail"}),
    Call("delete_group", "DELETE", ONE, IDS, None),
    Call("list_group_roles", "GET", ONE + "/roles", IDS, [role]),
    Call("assign_group_role", "PUT", ONE + "/roles/{}", (*IDS, "role-1"), None),
    Call("unassign_group_role", "DELETE", ONE + "/roles/{}", (*IDS, "role-1"), None),
    Call("list_group_members", "GET", ONE + "/members", IDS, [member], (100,), query="?limit=100"),
    Call("add_group_member", "PUT", ONE + "/members/{}", (*IDS, "user-1"), None),
    Call("remove_group_member", "DELETE", ONE + "/members/{}", (*IDS, "user-1"), None),
    Call("list_user_groups", "GET", "/api/v1/tenants/{}/users/{}/groups", ("tenant-1", "user-1"), [group]),
)


def use(client: Any, call: Call, bearer: Any = ADMIN_TOKEN, ids: tuple[Any, ...] | None = None, **more: Any) -> Any:
    """What the call returns, of either client."""
    result = getattr(client, call.name)(
        bearer, *(call.ids if ids is None else ids), *call.arguments, **dict(call.named), **more
    )
    if not inspect.isawaitable(result):
        return result

    async def waited() -> Any:
        return await result

    return asyncio.run(waited())


def both(fake: FakeChabi) -> tuple[Any, ...]:
    return (
        ConfidentialClient(fake.url, fake.client_id, SECRET),
        AsyncConfidentialClient(fake.url, fake.client_id, SECRET),
    )


def answered(status: int, body: str) -> tuple[Any, ...]:
    """Both clients, over a transport that always gives this answer."""
    response = Response(status, {}, body.encode("utf-8"))

    async def later(_: Request) -> Response:
        return response

    return over(lambda _: response, later)


def over(transport: Any, later: Any) -> tuple[Any, ...]:
    url = "https://id.example.com"
    return (
        ConfidentialClient(url, "app_test", SECRET, transport=transport),
        AsyncConfidentialClient(url, "app_test", SECRET, transport=later),
    )


class GroupsTest(unittest.TestCase):
    def test_the_calls_are_the_administrators(self) -> None:
        encoded = basic("app_test", SECRET).removeprefix("Basic ")
        with server_side() as (fake, _):
            for client in both(fake):
                for call in CALLS:
                    with self.subTest(client=type(client).__name__, call=call.name):
                        result = use(client, call, forwarded=Forwarded(ip="203.0.113.9"))
                        self.assertEqual(result, call.want)
                        request = fake.requests[-1]
                        self.assertEqual(
                            (request["method"], request["path"]),
                            (call.method, call.path.format(*call.ids) + call.query),
                        )
                        self.assertEqual(body_of(request) if request["body"] else None, call.body)
                        self.assertEqual(request["headers"]["authorization"], f"Bearer {ADMIN_TOKEN}")
                        self.assertEqual(request["headers"]["x-forwarded-for"], "203.0.113.9")
                        for own in (SECRET, encoded, fake.client_id):
                            self.assertNotIn(own, repr((request["path"], request["headers"], request["body"])))
            self.assertEqual(len(fake.requests), 2 * 12)

    def test_the_calls_are_all_there_are(self) -> None:
        routes = [(method, re.sub(r"\{\w+\}", "{}", path)) for method, path in _ops.ROUTES if "/tenants/" in path]
        self.assertEqual([(call.method, call.path) for call in CALLS], routes)

    def test_an_id_is_one_path_segment(self) -> None:
        with server_side() as (fake, _):
            for client in both(fake):
                for call in CALLS:
                    for i in range(len(call.ids)):

                        def with_id(value: Any) -> tuple[Any, ...]:
                            return (*call.ids[:i], value, *call.ids[i + 1 :])

                        for value, escaped in (
                            ("a/b", "a%2Fb"),
                            ("a?b", "a%3Fb"),
                            ("a#b", "a%23b"),
                            ("a%2Fb", "a%252Fb"),
                            ("a{}b", "a%7B%7Db"),
                            ("a b", "a%20b"),
                            ("\u00e9", "%C3%A9"),
                        ):
                            with self.subTest(client=type(client).__name__, call=call.name, i=i, value=value):
                                use(client, call, ids=with_id(value))
                                self.assertEqual(
                                    fake.requests[-1]["path"], call.path.format(*with_id(escaped)) + call.query
                                )
                        before = len(fake.requests)
                        for value in ("", ".", "..", "\ud800", None, 7):
                            with self.subTest(client=type(client).__name__, call=call.name, i=i, value=value):
                                with self.assertRaises((ValueError, TypeError)) as caught:
                                    use(client, call, ids=with_id(value))
                                self.assertNotIn(ADMIN_TOKEN, shown(caught.exception))
                                self.assertIsNone(caught.exception.__context__)
                        self.assertEqual(len(fake.requests), before)

    def test_an_update_sends_only_what_is_given(self) -> None:
        with server_side() as (fake, _):
            for client in both(fake):
                for given, body in (
                    ({"name": "help"}, {"name": "help"}),
                    ({"description": ""}, {"description": ""}),
                    ({"name": None, "description": "x"}, {"description": "x"}),
                    ({}, {}),
                ):
                    use(client, Call("update_group", "", "", IDS, None, named=tuple(given.items())))
                    self.assertEqual(body_of(fake.requests[-1]), body)
                use(client, Call("create_group", "", "", IDS[:1], None, ("help",)))
                self.assertEqual(body_of(fake.requests[-1]), {"name": "help"})
                before = len(fake.requests)
                for name, description in (("", None), (None, None), (7, None), ("help", 7)):
                    with self.assertRaises((ValueError, TypeError)):
                        use(client, Call("create_group", "", "", IDS[:1], None, (name, description)))
                self.assertEqual(len(fake.requests), before)

    def test_pages(self) -> None:
        with server_side() as (fake, _):
            for client in both(fake):
                for name, ids, path in (
                    ("list_groups", IDS[:1], GROUPS.format(*IDS)),
                    ("list_group_members", IDS, ONE.format(*IDS) + "/members"),
                ):
                    for page, query in (
                        ({}, ""),
                        ({"limit": 7}, "?limit=7"),
                        ({"offset": 40}, "?offset=40"),
                        ({"limit": 1, "offset": 0}, "?limit=1&offset=0"),
                    ):
                        use(client, Call(name, "", "", ids, None, named=tuple(page.items())))
                        self.assertEqual(fake.requests[-1]["path"], path + query)
                    before = len(fake.requests)
                    for value in ("1&cursor=x", True, 1.5):
                        with self.assertRaises(TypeError):
                            use(client, Call(name, "", "", ids, None, named=(("limit", value),)))
                        with self.assertRaises(TypeError):
                            use(client, Call(name, "", "", ids, None, named=(("offset", value),)))
                    self.assertEqual(len(fake.requests), before)

    def test_the_codes_of_groups(self) -> None:
        self.assertEqual(
            (Codes.NAME_TAKEN, Codes.GROUP_LIMIT_REACHED, Codes.GROUP_ROLE_LIMIT_REACHED, Codes.USER_GROUP_LIMIT_REACHED),
            ("name_taken", "group_limit_reached", "group_role_limit_reached", "user_group_limit_reached"),
        )
        with server_side() as (fake, _):
            for client in both(fake):
                for name, code in (
                    ("create_group", "name_taken"),
                    ("create_group", "group_limit_reached"),
                    ("assign_group_role", "group_role_limit_reached"),
                    ("add_group_member", "user_group_limit_reached"),
                ):
                    call = next(call for call in CALLS if call.name == name)
                    fake.fail_next(call.path.format(*call.ids), 409, code=code)
                    with self.assertRaises(ChabiApiError) as caught:
                        use(client, call)
                    self.assertEqual((caught.exception.code, caught.exception.status), (code, 409))

    def test_the_administrators_token_is_in_no_error(self) -> None:
        def quoting(request: Request) -> Response:
            raise OSError(f"cannot send {dict(request.headers)}")

        async def quoting_later(request: Request) -> Response:
            return quoting(request)

        broken: tuple[Any, ...] = (
            *over(quoting, quoting_later),
            *answered(200, f'"{ADMIN_TOKEN}"'),
            *answered(200, f'{{"data":"{ADMIN_TOKEN}"}}'),
            *answered(403, '{"error":{"code":"forbidden","message":"no"}}'),
        )
        with server_side() as (fake, _):
            for call in CALLS:
                for client in broken:
                    if call.want is None and client in broken[4:6]:
                        continue  # the answer to a call without a result is not read
                    with self.subTest(call=call.name), self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                        use(client, call)
                    self.assertNotIn(ADMIN_TOKEN, shown(caught.exception))
                # Without a token nothing is sent: least of all the application's own secret.
                for client in both(fake):
                    for bearer in ("", None, f"{ADMIN_TOKEN}\n"):
                        with self.subTest(call=call.name, bearer=bearer):
                            with self.assertRaises((ValueError, TypeError)) as refused:
                                use(client, call, bearer)
                            self.assertNotIn(ADMIN_TOKEN, shown(refused.exception))
            self.assertEqual(fake.requests, [])

    def test_an_answer_has_to_be_one(self) -> None:
        good = '{"id":"i","tenant_id":"t","name":"n","description":"","created_at":"c","updated_at":"u"}'
        for call in CALLS:
            if call.want is None:
                continue
            answers = ["null", '"MARKER"', "7", '{"id":"MARKER"}', '[{"id":"MARKER"}]', "[null]"]
            if isinstance(call.want, list):
                answers += ["{}", good]
                for client in answered(200, '{"data":[]}'):
                    self.assertEqual(use(client, call), [])
            else:
                answers += ["[]", f"[{good}]", good.replace('"description":""', '"description":7')]
                for name in ("id", "tenant_id", "name", "created_at", "updated_at"):
                    answers += [good.replace(f'"{name}":', '"other":'), good.replace(f'"{name}":"', f'"{name}":7,"x":"')]
            for data in answers:
                for client in answered(200, f'{{"data":{data}}}'):
                    with self.subTest(call=call.name, data=data):
                        with self.assertRaises(ChabiUnavailableError) as caught:
                            use(client, call)
                        self.assertEqual(caught.exception.code, "invalid_response")
                        self.assertNotIn("MARKER", shown(caught.exception))

    def test_the_public_clients_have_none_of_it(self) -> None:
        from chabi.aio import AsyncPublicClient
        from chabi.client import PublicClient

        for client in (PublicClient, AsyncPublicClient):
            self.assertEqual([call.name for call in CALLS if hasattr(client, call.name)], [])


if __name__ == "__main__":
    unittest.main()
