"""The README's examples for web frameworks, run with stand-ins for the frameworks."""

from __future__ import annotations

import pathlib
import re
import sys
import types
import unittest
from typing import Any
from unittest import mock

from chabi.verify import Verifier
from tests.fake_chabi import FakeChabi

README = pathlib.Path(__file__).resolve().parents[1] / "README.md"


def example(framework: str) -> str:
    blocks = re.findall(r"```python\n(.*?)```", README.read_text(encoding="utf-8"), re.S)
    found = [block for block in blocks if re.search(rf"^from {framework} import", block, re.MULTILINE)]
    assert len(found) == 1, f"{len(found)} examples for {framework}"
    return str(found[0])


class Refused(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(status, detail)
        self.status, self.detail = status, detail


class ReadmeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeChabi()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)
        self.verifier = Verifier(self.fake.issuer, self.fake.client_id)
        token = self.fake.sign_access_token(permissions=["notes:read"])
        self.bearer = f"Bearer {token}"

    def run_example(self, framework: str, module: Any) -> dict[str, Any]:
        names: dict[str, Any] = {"verifier": self.verifier}
        with mock.patch.dict(sys.modules, {framework: module}):
            exec(compile(example(framework), str(README), "exec"), names)
        return names

    def test_the_fastapi_example_answers_403_for_a_missing_permission(self) -> None:
        fastapi = types.ModuleType("fastapi")
        fastapi.HTTPException = Refused  # type: ignore[attr-defined]
        fastapi.Request = object  # type: ignore[attr-defined]
        require = self.run_example("fastapi", fastapi)["require"]

        def answer(permission: str, authorization: str | None) -> Any:
            headers = {} if authorization is None else {"Authorization": authorization}
            try:
                return require(permission)(types.SimpleNamespace(headers=headers))
            except Refused as refused:
                return (refused.status, refused.detail)

        self.assertEqual(answer("notes:read", self.bearer).permissions, ("notes:read",))
        self.assertEqual(answer("notes:write", self.bearer), (403, "forbidden"))
        self.assertEqual(answer("notes:read", None), (401, "missing_token"))

    def test_the_flask_example_answers_403_for_a_missing_permission(self) -> None:
        flask = types.ModuleType("flask")
        flask.g = types.SimpleNamespace()  # type: ignore[attr-defined]
        flask.request = types.SimpleNamespace(headers={})  # type: ignore[attr-defined]
        signed_in = self.run_example("flask", flask)["signed_in"]

        def answer(permission: str, authorization: str | None) -> Any:
            flask.request.headers = {} if authorization is None else {"Authorization": authorization}
            return signed_in(permission)(lambda: "the view")()

        self.assertEqual(answer("notes:read", self.bearer), "the view")
        self.assertEqual(answer("notes:write", self.bearer), ({"error": {"code": "forbidden"}}, 403))
        self.assertEqual(answer("notes:read", None), ({"error": {"code": "missing_token"}}, 401))


if __name__ == "__main__":
    unittest.main()
