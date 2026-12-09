"""Tests for the helpers in verify.py (the checks themselves run against a real stack)."""
import base64
import hashlib
import unittest

import verify

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


class TotpTest(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        # RFC 6238 appendix B, SHA-1; the RFC lists 8 digits, an authenticator shows the last 6.
        vectors = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
                   1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}
        for t, eight in vectors.items():
            self.assertEqual(verify.totp(RFC_SECRET, t), eight[-6:], t)

    def test_step_boundaries(self):
        self.assertEqual(verify.totp(RFC_SECRET, 59), verify.totp(RFC_SECRET, 30))
        self.assertNotEqual(verify.totp(RFC_SECRET, 59), verify.totp(RFC_SECRET, 60))

    def test_secret_formats(self):
        spaced = " ".join(RFC_SECRET[i:i + 4] for i in range(0, len(RFC_SECRET), 4)).lower()
        self.assertEqual(verify.totp(spaced, 59), "287082")
        self.assertEqual(verify.totp(RFC_SECRET.rstrip("="), 59), "287082")
        self.assertEqual(len(verify.totp(RFC_SECRET, 1)), 6)


class CookieTest(unittest.TestCase):
    def test_attributes(self):
        c = verify.parse_set_cookie("chabi-vite-go=abc_DEF-1; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax")
        self.assertEqual((c["name"], c["value"]), ("chabi-vite-go", "abc_DEF-1"))
        self.assertEqual(c["attrs"], {"path": "/", "max-age": "2592000", "httponly": True, "samesite": "Lax"})

    def test_case_order_and_expires(self):
        c = verify.parse_set_cookie("n=v; secure; HTTPONLY; samesite=lax; PATH=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT; max-age=0")
        self.assertEqual(c["attrs"]["secure"], True)
        self.assertEqual(c["attrs"]["httponly"], True)
        self.assertEqual(c["attrs"]["max-age"], "0")
        self.assertEqual(c["attrs"]["expires"], "Wed, 21 Oct 2015 07:28:00 GMT")

    def test_value_with_equals_and_empty_value(self):
        self.assertEqual(verify.parse_set_cookie("a=b=c; Path=/")["value"], "b=c")
        self.assertEqual(verify.parse_set_cookie("a=; Max-Age=0")["value"], "")

    def test_contract_check_accepts_and_rejects(self):
        good = verify.parse_set_cookie("n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax")
        self.assertEqual(verify.cookie_problems(good, secure=False, max_age=300), [])
        self.assertTrue(verify.cookie_problems(good, secure=True, max_age=300))
        for bad in ("n=v; Path=/; Max-Age=300; SameSite=Lax",  # no HttpOnly
                    "n=v; Path=/; Max-Age=300; HttpOnly",  # no SameSite
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Strict",
                    "n=v; Path=/x; Max-Age=300; HttpOnly; SameSite=Lax",
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Domain=example.com",
                    "n=v; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Partitioned",
                    "n=v; Path=/; HttpOnly; SameSite=Lax"):
            self.assertTrue(verify.cookie_problems(verify.parse_set_cookie(bad), secure=False, max_age=None), bad)

    def test_cleared(self):
        self.assertTrue(verify.is_cleared(verify.parse_set_cookie("n=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")))
        self.assertFalse(verify.is_cleared(verify.parse_set_cookie("n=x; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")))
        self.assertFalse(verify.is_cleared(verify.parse_set_cookie("n=; Path=/; Max-Age=5; HttpOnly; SameSite=Lax")))


class PkceTest(unittest.TestCase):
    def test_pair(self):
        verifier, challenge = verify.pkce_pair()
        self.assertTrue(43 <= len(verifier) <= 128)
        self.assertRegex(verifier, r"^[A-Za-z0-9_-]+$")
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        self.assertEqual(challenge, base64.urlsafe_b64encode(digest).decode().rstrip("="))
        self.assertNotEqual(verify.pkce_pair()[0], verifier)

    def test_rfc7636_example(self):
        self.assertEqual(verify.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")


if __name__ == "__main__":
    unittest.main()
