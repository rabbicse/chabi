"""The bearer header, and the permission and role checks on verified claims."""

from __future__ import annotations

import traceback
import unittest
from typing import Callable

from chabi import ForbiddenError, TokenError
from chabi.verify import REASONS, Claims, Verifier, bearer_token

from tests.fake_chabi import FakeChabi


class AuthorizeTest(unittest.TestCase):
    def claims(self, *, permissions: list[str], roles: list[str]) -> Claims:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            return verifier.verify(fake.sign_access_token(permissions=permissions, roles=roles))

    def forbidden(self, call: Callable[[], object], *names: str) -> None:
        """``call`` is forbidden, and the error says nothing about what was asked for."""
        with self.assertRaises(ForbiddenError) as caught:
            call()
        error = caught.exception
        self.assertEqual((error.code, error.status), ("forbidden", 403))
        self.assertEqual((str(error), error.args), ("forbidden", ("forbidden",)))
        shown = [str(error), repr(error), repr(vars(error))]
        shown.append("".join(traceback.format_exception_only(error)))
        for text in shown:
            for name in names:
                self.assertNotIn(name, text)

    def test_the_bearer_token_is_read_from_the_header(self) -> None:
        for header, token in (
            ("Bearer abc", "abc"),
            ("bearer abc", "abc"),
            ("BEARER   abc", "abc"),
            ("bEaReR a.b-c_d", "a.b-c_d"),
        ):
            with self.subTest(header=header):
                self.assertEqual(bearer_token(header), token)
        for header in (
            None,
            "",
            "Basic abc",
            "Bearer",
            "Bearer ",
            "Bearer a b",
            "Bearerabc",
            "abc",
            " Bearer abc",
            "Basic Bearer abc",
            "Bearer abc ",
            "Bearer\tabc",
            "Bearer \tabc",
            "Bearer abc\n",
            "Bearer abc\r\n",
            "Bearer a\tb",
            "Bearer a\nb",
            "Bearer a\u00a0b",
            "Bearer a\u2028b",
        ):
            with self.subTest(header=header):
                self.assertIsNone(bearer_token(header))
        for other in (b"Bearer abc", ["Bearer abc"], 5):
            with self.subTest(other=other):
                self.assertIsNone(bearer_token(other))  # type: ignore[arg-type]

    def test_authenticate_reports_a_missing_token_and_verifies_a_present_one(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            for header in (None, "", "Basic marker-secret", "Bearer marker secret"):
                with self.subTest(header=header):
                    with self.assertRaises(TokenError) as caught:
                        verifier.authenticate(header)
                    error = caught.exception
                    self.assertEqual((error.code, error.status), ("missing_token", 401))
                    self.assertEqual(error.reason, "no bearer token")
                    self.assertIn(error.reason, REASONS)
                    self.assertEqual((str(error), error.args), ("missing_token", ("missing_token",)))
                    self.assertNotIn("marker", repr(error) + repr(vars(error)))
            self.assertEqual(fake.jwks.fetches, 0)

            token = fake.sign_access_token()
            self.assertEqual(verifier.authenticate(f"Bearer {token}").sub, "usr_1")
            with self.assertRaises(TokenError) as caught:
                verifier.authenticate("Bearer not-a-token")
            self.assertEqual(caught.exception.code, "invalid_token")

    def test_every_permission_and_any_role(self) -> None:
        claims = self.claims(permissions=["notes:read", "notes:write"], roles=["editor"])
        self.assertIs(claims.require_permissions("notes:read", "notes:write"), claims)
        self.assertIs(claims.require_permissions("notes:read"), claims)
        self.assertIs(claims.require_permissions(), claims)
        self.assertIs(claims.require_any_role("editor", "admin"), claims)
        self.assertIs(claims.require_any_role("admin", "editor"), claims)
        self.forbidden(
            lambda: claims.require_permissions("notes:read", "notes:delete"),
            "notes:read",
            "notes:delete",
        )
        self.forbidden(lambda: claims.require_any_role("admin", "owner"), "admin", "owner", "editor")
        self.forbidden(lambda: claims.require_any_role())
        self.assertTrue(claims.has_permission("notes:read"))
        self.assertFalse(claims.has_permission("notes:delete"))
        self.assertTrue(claims.has_role("editor"))
        self.assertFalse(claims.has_role("admin"))

        # Names are compared whole and by case, and permissions are not roles.
        for name in ("Notes:Read", "notes", "notes:", "read", "notes:read ", "*", "", "editor"):
            with self.subTest(permission=name):
                self.assertFalse(claims.has_permission(name))
                self.forbidden(lambda: claims.require_permissions(name))
        for name in ("Editor", "edit", "editors", "editor ", "*", "", "notes:read"):
            with self.subTest(role=name):
                self.assertFalse(claims.has_role(name))
                self.forbidden(lambda: claims.require_any_role(name))

        nobody = self.claims(permissions=[], roles=[])
        self.assertIs(nobody.require_permissions(), nobody)
        self.forbidden(lambda: nobody.require_permissions("notes:read"), "notes:read")
        self.forbidden(lambda: nobody.require_any_role("editor"), "editor")


if __name__ == "__main__":
    unittest.main()
