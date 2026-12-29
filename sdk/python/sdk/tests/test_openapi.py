"""The SDK against ``src/api/openapi.yaml``: a route or a code that drifts apart fails here."""

from __future__ import annotations

import pathlib
import re
import unittest

from chabi import Codes
from chabi._ops import ROUTES

# The repository root is three folders above the package's: sdk/python/sdk.
DOCUMENT = pathlib.Path(__file__).resolve().parents[4] / "src" / "api" / "openapi.yaml"


def documented_routes(text: str) -> set[tuple[str, str]]:
    """The method and path of every operation, by the layout ``TestOpenAPIMatchesRoutes`` relies on."""
    routes: set[tuple[str, str]] = set()
    path = None
    for line in text.splitlines():
        found = re.match(r"^  (/[^:]*):$", line)
        if found:
            path = found.group(1)
            continue
        if line and not line.startswith(" "):
            path = None  # past `paths:`
        method = re.match(r"^    (get|post|put|patch|delete):$", line)
        if method and path is not None:
            routes.add((method.group(1).upper(), path))
    return routes


class OpenApiTest(unittest.TestCase):
    def test_the_sdk_matches_the_openapi_document(self) -> None:
        text = DOCUMENT.read_text(encoding="utf-8")
        documented = documented_routes(text)
        self.assertGreater(len(documented), len(ROUTES), "the document was not read")
        self.assertEqual(sorted(set(ROUTES) - documented), [])
        unknown = [
            code
            for code in sorted(Codes.ALL - {"internal_error"})
            if not re.search(rf"\b{re.escape(code)}\b", text)
        ]
        self.assertEqual(unknown, [])


if __name__ == "__main__":
    unittest.main()
