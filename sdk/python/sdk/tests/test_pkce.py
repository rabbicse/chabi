"""PKCE with S256, the comparison of a state, and the token store."""

from __future__ import annotations

import base64
import hashlib
import re
import traceback
import unittest
from pathlib import Path

import chabi
from chabi.pkce import Pkce, challenge_of, create_pkce, random_token, same_string
from chabi.session import MemoryTokenStore, TokenStore

# The pair in RFC 7636 appendix B.
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def _sha256_base64url(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class PkceTest(unittest.TestCase):
    def test_the_verifier_is_32_random_bytes_and_the_challenge_is_its_sha256(self) -> None:
        pkce: Pkce = create_pkce()
        self.assertRegex(pkce.verifier, r"\A[A-Za-z0-9_-]{43}\Z")
        self.assertEqual(pkce.challenge, _sha256_base64url(pkce.verifier))
        self.assertEqual(pkce.method, "S256")

        self.assertEqual(len({create_pkce().verifier for _ in range(1000)}), 1000)
        self.assertEqual(challenge_of(RFC_VERIFIER), RFC_CHALLENGE)

        self.assertEqual(repr(pkce), "Pkce(method='S256')")
        for text in (repr(pkce), str(pkce), f"{pkce}", repr([pkce])):
            self.assertNotIn(pkce.verifier, text)

    def test_a_random_token_has_the_bytes_asked_for(self) -> None:
        self.assertRegex(random_token(), r"\A[A-Za-z0-9_-]{43}\Z")
        self.assertRegex(random_token(16), r"\A[A-Za-z0-9_-]{22}\Z")
        self.assertNotEqual(random_token(), random_token())

    def test_only_what_can_be_a_verifier_has_a_challenge(self) -> None:
        for good in ("a" * 43, "a" * 128, "Az09-._~" * 6):
            self.assertEqual(challenge_of(good), _sha256_base64url(good))

        marker = "VERIFIER-MARKER-" + "a" * 40
        for bad in (
            "",
            "a" * 42,
            "a" * 129,
            marker + "a" * 100,
            marker + " ",
            marker + "\n",
            marker + "+",
            marker + "=",
            marker + "\u00e9",
            marker + "\u0661",
            marker + "\ud800",
        ):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError) as caught:
                    challenge_of(bad)
                error = caught.exception
                text = "".join(
                    traceback.format_exception(type(error), error, error.__traceback__)
                )
                self.assertNotIn("VERIFIER-MARKER-a", text + repr(error) + repr(error.args))

    def test_a_state_is_compared_whole(self) -> None:
        self.assertTrue(same_string("", ""))
        self.assertTrue(same_string("abc", "abc"))
        self.assertTrue(same_string("\u00e9t\u00e9-\U0001f511", "\u00e9t\u00e9-\U0001f511"))
        # A lone surrogate can come out of a JSON answer and has no strict UTF-8 form.
        self.assertTrue(same_string("\ud800", "\ud800"))
        for a, b in (
            ("abc", "abd"),
            ("abc", "abcd"),
            ("abcd", "abc"),
            ("", "a"),
            ("\u00e9", "\u00e8"),
            ("\u00e9", "\u00e9\u00e9"),
            ("\u00e9", "e"),
            ("\u00e9", "e\u0301"),
            ("\ud800", "\ud801"),
            ("\ud800", "?"),
        ):
            with self.subTest(a=ascii(a), b=ascii(b)):
                self.assertFalse(same_string(a, b))
                self.assertFalse(same_string(b, a))

    def test_the_source_uses_the_secrets_module(self) -> None:
        sources = list(Path(chabi.__file__).parent.rglob("*.py"))
        self.assertIn("pkce.py", {path.name for path in sources})
        for path in sources:
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=path.name):
                self.assertNotIn("import random", text)
                self.assertNotIn("random.", text)
                self.assertIsNone(re.search(r"\bfrom\s+random\s+import\b", text))

    def test_the_memory_store_keeps_one_refresh_token(self) -> None:
        store: TokenStore = MemoryTokenStore()
        other = MemoryTokenStore()
        self.assertIsNone(store.load())
        store.save("a")
        self.assertEqual(store.load(), "a")
        store.save("b")
        self.assertEqual(store.load(), "b")
        self.assertIsNone(other.load())
        store.clear()
        self.assertIsNone(store.load())

        store.save("RT-MARKER")
        self.assertNotIn("RT-MARKER", repr(store) + str(store))


if __name__ == "__main__":
    unittest.main()
