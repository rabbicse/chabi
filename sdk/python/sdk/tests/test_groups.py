"""The methods for groups, of the blocking client and of the ``asyncio`` one."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re
import threading
import unittest
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

from chabi import ChabiApiError, ChabiUnavailableError, Codes, Forwarded, Group, Role, User
from chabi import _ops
from chabi._wire import Request, Response
from chabi.aio import AsyncConfidentialClient
from chabi.client import ConfidentialClient
from tests.fake_chabi import ADMIN_TOKEN, GROUP, MEMBER, ROLE, FakeChabi
from tests.test_client import body_of, shown
from tests.test_confidential import SECRET, basic, server_side

# The same in the tests of the Go and the TypeScript SDK.
REFUSED = (
    *("", ".", "..", "../x", "a/..", "a/../b", "a/./b", "..\\x", "a\\..", "a\\.\\b"),
    *("%2e%2e", "%2E%2E%2Fx", "a%2f..", "a%5c..", "%252e%252e", "%25252e%25252e"),
    *("a/..;x", "a/.. ", "a/ ..", "..?x", "..#x", "a/..%00"),
    *("a\nb", "a\x00", "\x7f", "\u0085", "\ud800"),
)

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


def ask(client: Any, method: str, path: str, bearer: str | None = None) -> Any:
    """What the generic request returns, of either client."""
    result = client.request(method, path, bearer=bearer)
    if not inspect.isawaitable(result):
        return result

    async def waited() -> Any:
        return await result

    return asyncio.run(waited())


# What each kind of server makes of the Authorization header it got.
REPEATS: dict[str, Any] = {
    "text": lambda said: said.encode(),
    "message": lambda said: json.dumps({"error": {"code": "forbidden", "message": f"not with {said}"}}).encode(),
    "code": lambda said: json.dumps({"error": {"code": said.split(" ")[-1], "message": "m"}}).encode(),
    "whole-code": lambda said: json.dumps({"error": {"code": said, "message": "m"}}).encode(),
    "request-id": lambda said: json.dumps(
        {"error": {"code": "forbidden", "message": "m"}, "meta": {"request_id": said}}
    ).encode(),
    "header": lambda said: b'{"error":{"code":"forbidden","message":"m"}}',
    "oauth": lambda said: json.dumps({"error": "invalid_client", "error_description": said}).encode(),
    "details": lambda said: json.dumps(
        {"error": {"code": "forbidden", "message": said, "details": {}}, "data": said}
    ).encode(),
}


class _Repeats(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("content-length") or 0))
        said = self.headers["authorization"]
        way = next(part for part in self.path.split("?")[0].split("/") if part in REPEATS)
        body = REPEATS[way](said)
        self.send_response(403)
        self.send_header("X-Request-ID", said)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

    def log_message(self, format: str, *args: Any) -> None:
        pass


@contextlib.contextmanager
def repeating() -> Iterator[str]:
    """A server that repeats the Authorization header, in the way that the path names."""
    with ThreadingHTTPServer(("127.0.0.1", 0), _Repeats) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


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
                            ("a\\b", "a%5Cb"),
                            ("a..b", "a..b"),
                            ("...", "..."),
                            ("a/.b", "a%2F.b"),
                            ("100%", "100%25"),
                            ("x" * 4000, "x" * 4000),
                            ("a b", "a%20b"),
                            ("\u00e9", "%C3%A9"),
                        ):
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
                for name in ("", 7):
                    with self.assertRaises((ValueError, TypeError)):
                        use(client, Call("update_group", "", "", IDS, None, named=(("name", name),)))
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

    def test_a_server_that_repeats_the_authorization_header(self) -> None:
        with repeating() as url:
            clients = (ConfidentialClient(url, "app_test", SECRET), AsyncConfidentialClient(url, "app_test", SECRET))
            for client in clients:
                for way in REPEATS:
                    for call in CALLS:
                        with self.subTest(client=type(client).__name__, call=call.name, way=way):
                            with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                                use(client, call, ids=(way, *call.ids[1:]))
                            self.assertNotIn(ADMIN_TOKEN, shown(caught.exception) + repr(vars(caught.exception)))
                    # The generic request, and the own secret of the application with a call that carries it.
                    encoded = basic("app_test", SECRET).removeprefix("Basic ")
                    for method, bearer in (("GET", ADMIN_TOKEN), ("POST", None)):
                        with self.subTest(client=type(client).__name__, method=method, way=way):
                            with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                                ask(client, method, f"/{way}", bearer)
                            for own in (ADMIN_TOKEN, SECRET, encoded):
                                self.assertNotIn(own, shown(caught.exception) + repr(vars(caught.exception)))

    def test_an_id_that_is_the_token_is_not_shown(self) -> None:
        def broken(request: Request) -> Response:
            raise OSError("no")

        async def broken_later(request: Request) -> Response:
            return broken(request)

        for client in (*over(broken, broken_later), *answered(500, ""), *answered(502, "<html>")):
            for call in CALLS:
                for i in range(len(call.ids)):
                    with self.subTest(call=call.name, i=i):
                        with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                            use(client, call, ids=(*call.ids[:i], ADMIN_TOKEN, *call.ids[i + 1 :]))
                        self.assertNotIn(ADMIN_TOKEN, shown(caught.exception))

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
