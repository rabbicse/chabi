"""The cases that the tests of the Go and the TypeScript SDK read too, so that the three decide the same."""

from __future__ import annotations

import json
import pathlib
import unittest
from typing import Any

from chabi import ChabiApiError, ChabiUnavailableError, _ops
from chabi._http import exchange
from chabi._wire import Request, Response, build, check_path, read

CASES: dict[str, Any] = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "testdata" / "cases.json").read_text("utf-8")
)
HIDDEN = "status 400; the message repeats a secret of the request and is not shown"


def request_of(case: dict[str, str]) -> Request:
    secret = case["secret"]
    if case["as"] == "bearer":
        return build("GET", "/x", bearer=secret)
    if case["as"] == "basic":
        return build("GET", "/x", authorization=f"Basic {secret}")
    if case["as"] == "password":
        return build("POST", "/x", body={"password": secret})
    raise AssertionError(f"a secret cannot be sent as {case['as']}")


class SharedCasesTest(unittest.TestCase):
    def test_paths(self) -> None:
        self.assertTrue(CASES["paths"]["refused"] and CASES["paths"]["sent"])
        for path in CASES["paths"]["refused"]:
            with self.subTest(refused=path), self.assertRaises(ValueError):
                build("GET", path)
            # The transports ask this again.
            with self.subTest(refused=path), self.assertRaises(ValueError):
                check_path(path)
        for path in CASES["paths"]["sent"]:
            with self.subTest(sent=path):
                self.assertEqual(build("GET", path).path, path)

    def test_the_rule_for_ids_refuses_them_itself(self) -> None:
        """And does not leave it to the one for paths, which is not asked here."""
        self.assertTrue(CASES["ids"]["refused"])
        for value in CASES["ids"]["refused"]:
            with self.subTest(value), self.assertRaisesRegex(ValueError, "^group_id "):
                _ops.path_for("/groups/{group_id}", {"group_id": value})

    def test_texts_that_repeat_a_secret_and_those_that_do_not(self) -> None:
        self.assertTrue(CASES["repeats"] and CASES["no_repeats"])
        for case, want in (
            *((case, HIDDEN) for case in CASES["repeats"]),
            *((case, case["text"]) for case in CASES["no_repeats"]),
        ):
            body = json.dumps({"error": {"code": "invalid_input", "message": case["text"]}}).encode()
            with self.subTest(case["name"]):
                with self.assertRaises(ChabiApiError) as caught:
                    read(exchange(lambda _: Response(400, {}, body), request_of(case)))
                self.assertEqual((caught.exception.code, caught.exception.message), ("invalid_input", want))

    def test_paths_in_an_error(self) -> None:
        def broken(_: Request) -> Response:
            raise OSError("no")

        self.assertTrue(CASES["error_paths"])
        for case in CASES["error_paths"]:
            with self.subTest(case["name"]):
                with self.assertRaises(ChabiUnavailableError) as caught:
                    exchange(broken, build("GET", case["path"], bearer=case["bearer"]))
                self.assertEqual(case["path"].split("?")[0] in str(caught.exception), case["shown"])

    def test_requests_and_what_their_errors_show(self) -> None:
        self.assertTrue(CASES["requests"])
        for case in CASES["requests"]:
            request = build(case["method"], case["path"], body=case.get("body"))
            error = {"code": "invalid_input", "message": case["message"]}
            body = json.dumps({"error": error, "meta": {"request_id": case["request_id"]}}).encode()
            with self.subTest(case["name"]):
                with self.assertRaises(ChabiApiError) as caught:
                    read(exchange(lambda _, body=body: Response(400, {}, body), request))
                self.assertEqual(
                    (caught.exception.code, caught.exception.message, caught.exception.request_id),
                    (
                        "invalid_input",
                        case["message"] if case["message_shown"] else HIDDEN,
                        case["request_id"] if case["request_id_shown"] else None,
                    ),
                )


if __name__ == "__main__":
    unittest.main()
