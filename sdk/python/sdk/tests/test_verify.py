"""The verifier against the fake Chabi. Token times are relative to the system clock."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import inspect
import json
import time
import traceback
import unittest
from typing import Any
from unittest import mock

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from chabi import KeysUnavailableError, TokenError
from chabi import verify as verify_module
from chabi.verify import ALGORITHMS, MAX_LEEWAY, MAX_TOKEN_BYTES, REASONS, Claims, Verifier

from tests.fake_chabi import FakeChabi, published_kid
from tests.keys import fresh_rsa_key

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
HASHES = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "RS512": hashes.SHA512}


class Clock:
    """The time the key cache sees. A test moves it by hand."""

    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def as_bytes(part: Any) -> bytes:
    if isinstance(part, bytes):
        return part
    return json.dumps(part, separators=(",", ":")).encode("utf-8")


def compact(header: Any, payload: Any, signature: bytes) -> str:
    """A token put together by hand: nothing checks what goes into it."""
    return f"{b64(as_bytes(header))}.{b64(as_bytes(payload))}.{b64(signature)}"


def payload_of(token: str) -> dict[str, Any]:
    segment = token.split(".")[1]
    decoded: dict[str, Any] = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    return decoded


def sign(fake: FakeChabi, payload: Any, *, alg: str = "RS256", header: Any = None, key: Any = None) -> str:
    """Any header and any payload bytes, really signed with the fake's key.

    PyJWT refuses to encode some of what a test needs signed, and a payload that is
    not signed never gets as far as the rule under test.
    """
    if header is None:
        header = {"alg": alg, "typ": "JWT", "kid": published_kid(fake.jwks.kid, alg)}
    signing_input = f"{b64(as_bytes(header))}.{b64(as_bytes(payload))}"
    private = key if key is not None else fake.jwks.private_key
    signature = private.sign(signing_input.encode("ascii"), padding.PKCS1v15(), HASHES[alg]())
    return f"{signing_input}.{b64(signature)}"


def sign_text(fake: FakeChabi, claims: dict[str, Any], name: str, text: str) -> str:
    """``claims`` signed with the member ``name`` written as this JSON text, e.g. ``1e10``."""
    marked = json.dumps({**claims, name: "@@value@@"}).replace('"@@value@@"', text)
    return sign(fake, marked.encode("utf-8"))


class VerifyTest(unittest.TestCase):
    def refuse(
        self, verifier: Verifier, token: Any, reason: str | None = None, code: str = "invalid_token"
    ) -> TokenError:
        """``token`` is refused with this code and reason, and the error gives nothing away."""
        with self.assertRaises(TokenError) as caught:
            verifier.verify(token)
        error = caught.exception
        self.assertEqual((error.code, error.status), (code, 401))
        self.assertIn(error.reason, REASONS)
        if reason is not None:
            self.assertEqual(error.reason, reason)
        # Nothing of PyJWT's error, whose text may quote a claim, comes along.
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        trace = "".join(traceback.format_exception(error))
        self.assertNotIn("jwt.exceptions", trace)
        self.assertNotIn("During handling", trace)
        self.assertEqual(str(error), code)
        shown = [str(error), repr(error), repr(error.args), error.reason]
        hidden = ["127.0.0.1", "app_test", "key-1", "usr_1", "user@example.com"]
        if isinstance(token, str) and len(token) > 20:
            hidden += [token, *token.split(".")]
        for text in shown:
            for secret in hidden:
                if secret:
                    self.assertNotIn(secret, text)
        return error

    def refused_before_pyjwt(self, verifier: Verifier, token: str) -> None:
        """Refused as malformed by the SDK's own rule: PyJWT, lenient or not, never sees it."""
        with (
            mock.patch("chabi.verify.jwt.get_unverified_header") as header,
            mock.patch("chabi.verify.jwt.decode") as decode,
        ):
            self.refuse(verifier, token, "malformed")
        header.assert_not_called()
        decode.assert_not_called()

    # -- the brief's tests ---------------------------------------------------

    def test_a_valid_access_token_verifies_and_its_claims_are_read(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token(roles=["admin", "support"], permissions=["orders:read"])
            sent = payload_of(token)
            claims = verifier.verify(token)
            self.assertIsInstance(claims, Claims)
            self.assertEqual(claims.iss, fake.issuer)
            self.assertEqual(claims.sub, "usr_1")
            self.assertEqual(claims.aud, (fake.client_id,))
            self.assertEqual(claims.exp, sent["exp"])
            self.assertEqual(claims.nbf, sent["nbf"])
            self.assertEqual(claims.iat, sent["iat"])
            self.assertEqual(claims.jti, sent["jti"])
            self.assertEqual(claims.sid, "ses_1")
            self.assertEqual(claims.tid, fake.tenant_id)
            self.assertEqual(claims.client_id, fake.client_id)
            self.assertEqual(claims.email, "user@example.com")
            self.assertEqual(claims.roles, ("admin", "support"))
            self.assertEqual(claims.permissions, ("orders:read",))
            self.assertEqual(dict(claims.raw), sent)
            for value in (claims.exp, claims.nbf, claims.iat):
                self.assertIs(type(value), int)
            # The result is read-only.
            with self.assertRaises(TypeError):
                claims.raw["sub"] = "usr_2"  # type: ignore[index]
            with self.assertRaises(dataclasses.FrozenInstanceError):
                claims.sub = "usr_2"  # type: ignore[misc]

            # A token of the client credentials grant: no session, no user.
            machine = verifier.verify(
                fake.sign_access_token(
                    sub=fake.client_id, sid=None, email=None, roles=None, permissions=None
                )
            )
            self.assertEqual(machine.sub, fake.client_id)
            self.assertIsNone(machine.sid)
            self.assertIsNone(machine.email)
            self.assertEqual(machine.roles, ())
            self.assertEqual(machine.permissions, ())

            # "aud" may be one string; it is read as a tuple all the same.
            self.assertEqual(
                verifier.verify(fake.sign_access_token(aud=fake.client_id)).aud, (fake.client_id,)
            )
            # Claims the SDK has no name for are in raw, whatever their type.
            extra = verifier.verify(sign(fake, {**sent, "extra": {"a": [1, 2.5, None]}}))
            self.assertEqual(extra.raw["extra"], {"a": [1, 2.5, None]})
            # All of that with one fetch of the keys, from the default place.
            self.assertEqual(fake.jwks.fetches, 1)
            self.assertEqual(fake.requests[0]["path"], "/.well-known/jwks.json")

    def test_only_the_three_rsa_algorithms_are_accepted(self) -> None:
        self.assertEqual(ALGORITHMS, ("RS256", "RS384", "RS512"))
        with FakeChabi() as fake:
            payload = payload_of(fake.sign_access_token())
            kid = fake.jwks.kid
            pem = fake.jwks.private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )

            def forged(alg: Any, signature: bytes = b"junk" * 64) -> str:
                return compact({"alg": alg, "typ": "JWT", "kid": kid}, payload, signature)

            hs_header = {"alg": "HS256", "typ": "JWT", "kid": kid}
            hs_input = f"{b64(as_bytes(hs_header))}.{b64(as_bytes(payload))}"
            hs256 = f"{hs_input}.{b64(hmac.new(pem, hs_input.encode(), hashlib.sha256).digest())}"

            verifier = Verifier(fake.issuer, fake.client_id)
            # No signature at all is not even the form of a token.
            self.refuse(verifier, forged("none", b""), "malformed")
            self.refuse(verifier, forged("none"), "algorithm")
            self.refuse(verifier, hs256, "algorithm")
            self.refuse(verifier, forged("PS256"), "algorithm")
            self.refuse(verifier, forged("ES256"), "algorithm")
            for alg in ("rs256", "RS256 ", "", None, 5, ["RS256"], "HS512", "EdDSA"):
                self.refuse(verifier, forged(alg), "algorithm")
            self.refuse(verifier, compact({"typ": "JWT", "kid": kid}, payload, b"junk" * 64), "algorithm")
            # The algorithm was settled before the key cache was touched.
            self.assertEqual(fake.jwks.fetches, 0)

            for algorithms in (["HS256"], [], ["RS256", "none"], ["RS256", 5], "RS256", None, ["rs256"]):
                with self.assertRaises(ValueError, msg=repr(algorithms)):
                    Verifier(fake.issuer, fake.client_id, algorithms=algorithms)  # type: ignore[arg-type]

            pinned = Verifier(fake.issuer, fake.client_id, algorithms=["RS512"])
            self.refuse(pinned, fake.sign_access_token(alg="RS256"), "algorithm")
            self.assertEqual(fake.jwks.fetches, 0)
            self.assertEqual(pinned.verify(fake.sign_access_token(alg="RS512")).sub, "usr_1")
            for alg in ("RS256", "RS384", "RS512"):
                self.assertEqual(verifier.verify(fake.sign_access_token(alg=alg)).sub, "usr_1")

    def test_a_key_verifies_only_the_algorithm_it_is_published_for(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            # The same RSA key is behind every key ID, so only the rule refuses these.
            self.refuse(
                verifier,
                fake.sign_access_token(alg="RS256", kid=published_kid(fake.jwks.kid, "RS512")),
                "unknown key",
            )
            self.refuse(
                verifier,
                fake.sign_access_token(alg="RS512", kid=published_kid(fake.jwks.kid, "RS256")),
                "unknown key",
            )
            self.refuse(
                verifier,
                fake.sign_access_token(alg="RS384", kid=published_kid(fake.jwks.kid, "RS512")),
                "unknown key",
            )
            self.assertEqual(verifier.verify(fake.sign_access_token(alg="RS512")).sub, "usr_1")

    def test_a_token_of_another_issuer_is_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            self.refuse(verifier, fake.sign_access_token(iss=fake.issuer + "/"), "iss")
            self.refuse(verifier, fake.sign_access_token(iss="https://other.example.com"), "iss")
            self.refuse(verifier, fake.sign_access_token(iss=fake.issuer.upper()), "iss")
            self.refuse(verifier, fake.sign_access_token(iss=None), "iss")
            self.refuse(verifier, sign(fake, {**payload_of(fake.sign_access_token()), "iss": ""}), "iss")
            # The configured issuer loses its trailing slashes, as in src/guard.
            slashed = Verifier(fake.issuer + "//", fake.client_id)
            self.assertEqual(slashed.verify(fake.sign_access_token()).iss, fake.issuer)
            for issuer in ("", "/", "///", None, 5):
                with self.assertRaises(ValueError, msg=repr(issuer)):
                    Verifier(issuer, fake.client_id)  # type: ignore[arg-type]

    def test_the_issuer_is_compared_exactly_by_the_sdk_itself(self) -> None:
        # PyJWT 2.10.0 asked whether "iss" is a substring of the issuer (CVE-2024-53861).
        # Its check is made to pass here, so only the SDK's own comparison can refuse.
        issuer = "https://id.example.com"
        with FakeChabi() as fake:
            verifier = Verifier(issuer, fake.client_id, jwks_url=fake.url + "/.well-known/jwks.json")
            with mock.patch.object(jwt.api_jwt.PyJWT, "_validate_iss"):
                self.assertEqual(verifier.verify(fake.sign_access_token(iss=issuer)).iss, issuer)
                for other in ("", "https://", "id.example.com", issuer[:-1], issuer + "x", issuer + "/"):
                    with self.subTest(iss=other):
                        claims = {**payload_of(fake.sign_access_token()), "iss": other}
                        self.refuse(verifier, sign(fake, claims), "iss")
                self.refuse(verifier, fake.sign_access_token(iss=None), "iss")

    def test_a_token_for_another_application_is_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            self.refuse(verifier, fake.sign_access_token(aud=["app_other"]), "aud")
            self.refuse(verifier, fake.sign_access_token(aud="app_other"), "aud")
            self.refuse(verifier, fake.sign_access_token(aud=[]), "aud")
            self.refuse(verifier, fake.sign_access_token(aud=""), "aud")
            self.refuse(verifier, fake.sign_access_token(aud=None), "aud")
            # The client_id claim is not the audience.
            self.refuse(verifier, fake.sign_access_token(aud=["app_other"], client_id=fake.client_id), "aud")
            for audience in ("", [], (), ["a", ""], ["a", 5], None, 5, b"app_test"):
                with self.assertRaises(ValueError, msg=repr(audience)):
                    Verifier(fake.issuer, audience)  # type: ignore[arg-type]
            both = Verifier(fake.issuer, ["a", "b"])
            self.assertEqual(both.verify(fake.sign_access_token(aud=["b"])).aud, ("b",))
            self.assertEqual(both.verify(fake.sign_access_token(aud="a")).aud, ("a",))
            self.refuse(both, fake.sign_access_token(), "aud")
            self.assertEqual(
                verifier.verify(fake.sign_access_token(aud=["x", fake.client_id])).aud,
                ("x", fake.client_id),
            )

    def test_an_id_token_is_not_an_access_token(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            self.refuse(verifier, fake.sign_id_token(), "token_use")
            self.refuse(verifier, fake.sign_access_token(token_use=None), "token_use")
            self.refuse(verifier, fake.sign_access_token(token_use="refresh"), "token_use")
            self.refuse(verifier, fake.sign_access_token(token_use="id"), "token_use")
            self.refuse(verifier, fake.sign_access_token(token_use="ACCESS"), "token_use")
            self.refuse(verifier, fake.sign_access_token(token_use=""), "token_use")

    def test_a_token_bound_to_a_key_is_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = payload_of(fake.sign_access_token())
            self.assertEqual(verifier.verify(sign(fake, claims)).sub, "usr_1")
            bound = {"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
            # What names no key is no bearer token either: Chabi signs none like these.
            odd: tuple[Any, ...] = (None, {}, {"jkt": ""}, {"jkt": None}, {"jkt": 7}, {"x5t#S256": "x"}, "x", "", 7, 0, False, [])
            for cnf in (bound, *odd):
                with self.subTest(cnf=cnf):
                    self.refuse(verifier, sign(fake, {**claims, "cnf": cnf}), "cnf")
            # Go's decoder reads this as cnf.
            self.refuse(verifier, sign(fake, {**claims, "CNF": bound}), "claims")
            # A refresh would give another token that is refused here.
            past = {"exp": int(time.time()) - 60}
            self.refuse(verifier, sign(fake, {**claims, **past, "cnf": bound}), "cnf")
            self.refuse(verifier, fake.sign_id_token(cnf=bound), "token_use")

            token = fake.sign_access_token(cnf=bound)
            for authorization, code in ((f"Bearer {token}", "invalid_token"), (f"DPoP {token}", "missing_token")):
                with self.assertRaises(TokenError) as caught:
                    verifier.authenticate(authorization)
                self.assertEqual(caught.exception.code, code)

    def test_amr_is_a_list_of_strings_as_chabis_verifier_reads_it(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = payload_of(fake.sign_access_token())
            self.assertEqual(verifier.verify(sign(fake, claims)).amr, ())
            self.assertEqual(verifier.verify(sign(fake, {**claims, "amr": ["pwd", "mfa"]})).amr, ("pwd", "mfa"))
            for wrong in ({"amr": "pwd"}, {"amr": ["pwd", 5]}, {"amr": {"pwd": True}}, {"AMR": ["mfa"]}):
                with self.subTest(wrong=wrong):
                    self.refuse(verifier, sign(fake, {**claims, **wrong}), "claims")

    def test_expiry_and_not_before_are_enforced(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            now = int(time.time())
            self.refuse(verifier, fake.sign_access_token(exp=now - 1), "exp", code="token_expired")
            self.refuse(verifier, fake.sign_access_token(exp=0), "exp", code="token_expired")
            self.refuse(verifier, fake.sign_access_token(exp=None), "exp")
            self.refuse(verifier, fake.sign_access_token(nbf=now + 60), "nbf")
            self.refuse(verifier, fake.sign_access_token(sub=None), "sub")
            self.refuse(verifier, sign(fake, {**payload_of(fake.sign_access_token()), "sub": ""}), "sub")
            # nbf and iat are not required, as in src/jwt.
            self.assertIsNone(verifier.verify(fake.sign_access_token(nbf=None, iat=None)).nbf)

            lenient = Verifier(fake.issuer, fake.client_id, leeway=120)
            self.assertEqual(lenient.verify(fake.sign_access_token(nbf=now + 60)).sub, "usr_1")
            self.assertEqual(lenient.verify(fake.sign_access_token(exp=now - 60)).sub, "usr_1")
            self.refuse(lenient, fake.sign_access_token(exp=now - 180), "exp", code="token_expired")
            self.refuse(lenient, fake.sign_access_token(nbf=now + 180), "nbf")

            self.assertEqual(MAX_LEEWAY, 300.0)
            Verifier(fake.issuer, fake.client_id, leeway=300)
            for leeway in (301, 300.001, -1, -0.001, float("nan"), float("inf"), "60", None, True):
                with self.assertRaises(ValueError, msg=repr(leeway)):
                    Verifier(fake.issuer, fake.client_id, leeway=leeway)  # type: ignore[arg-type]

    def test_only_a_token_that_was_good_is_expired(self) -> None:
        # "token_expired" tells a client to refresh. A token that was never good for this
        # service is not made good by a refresh, so it is invalid, expired or not.
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id, leeway=5)
            now = int(time.time())
            past = {"exp": now - 60, "iat": now - 960, "nbf": now - 960}
            self.refuse(verifier, fake.sign_access_token(**past), "exp", code="token_expired")
            for wrong, reason in (
                ({"iss": "https://other.example.com"}, "iss"),
                ({"iss": None}, "iss"),
                ({"aud": ["app_other"]}, "aud"),
                ({"aud": None}, "aud"),
                ({"sub": ""}, "sub"),
                ({"sub": None}, "sub"),
                ({"token_use": "id"}, "token_use"),
                ({"token_use": None}, "token_use"),
                ({"nbf": now + 60}, "nbf"),
                ({"roles": "admin"}, "claims"),
            ):
                with self.subTest(wrong=wrong):
                    claims = {**payload_of(fake.sign_access_token()), **past, **wrong}
                    self.refuse(verifier, sign(fake, claims), reason)
            self.refuse(verifier, fake.sign_id_token(exp=now - 60), "token_use")
            stranger, _ = fresh_rsa_key()
            self.refuse(verifier, fake.sign_access_token(key=stranger, **past), "signature")

    def test_an_issue_time_in_the_future_is_not_refused(self) -> None:
        # src/jwt and the TypeScript SDK ignore "iat"; "nbf" is the claim that says "not yet".
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            now = int(time.time())
            token = fake.sign_access_token(iat=now + 60, nbf=now - 10, exp=now + 900)
            self.assertEqual(verifier.verify(token).iat, now + 60)

    def test_tampered_tokens_are_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            head, payload, signature = token.split(".")
            flipped = "A" if signature[10] != "A" else "B"
            self.refuse(verifier, ".".join([head, payload, signature[:10] + flipped + signature[11:]]), "signature")
            promoted = b64(as_bytes({**payload_of(token), "roles": ["admin"]}))
            self.refuse(verifier, ".".join([head, promoted, signature]), "signature")
            self.refuse(verifier, f"{head}.{payload}.", "malformed")
            self.refuse(verifier, f"{head}.{payload}", "malformed")
            # Signed, by somebody else, under the name of the real key.
            stranger, _ = fresh_rsa_key()
            self.refuse(verifier, fake.sign_access_token(key=stranger), "signature")
            self.refuse(verifier, sign(fake, payload_of(token), key=stranger), "signature")
            # A signature for RS256 does not pass as one for RS512.
            self.refuse(
                verifier,
                compact(
                    {"alg": "RS512", "typ": "JWT", "kid": published_kid(fake.jwks.kid, "RS512")},
                    payload_of(token),
                    base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
                ),
                "signature",
            )
            self.assertEqual(verifier.verify(token).sub, "usr_1")

    def test_an_oversized_token_is_refused_unparsed(self) -> None:
        self.assertEqual(MAX_TOKEN_BYTES, 16 * 1024)
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            head, payload, signature = token.split(".")
            self.refuse(verifier, token + "A" * (17 * 1024 - len(token)), "size")
            # Real claims, really signed, and too long.
            self.refuse(verifier, fake.sign_access_token(name="n" * 17 * 1024), "size")
            self.refuse(verifier, "A" * (MAX_TOKEN_BYTES + 1), "size")
            # At the limit the size is not the reason.
            self.refuse(verifier, "A" * MAX_TOKEN_BYTES, "malformed")
            # The limit counts bytes: fewer characters than the limit, more bytes.
            self.refuse(verifier, "\u00e9" * 9000, "size")
            self.refuse(verifier, "\u20ac" * 6000, "size")
            self.refuse(verifier, "\ud800" * 6000, "size")
            self.refuse(verifier, "\u00e9" * 100, "malformed")
            self.refuse(verifier, "\ud800" * 100, "malformed")
            self.assertEqual(fake.jwks.fetches, 0)
            # With the header of a real token in front, still no fetch.
            self.refuse(verifier, f"{head}.{payload}.{signature}" + "A" * 17 * 1024, "size")
            self.assertEqual(fake.jwks.fetches, 0)

    def test_the_caller_is_not_told_why_a_token_was_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            head, payload, signature = token.split(".")
            flipped = "A" if signature[10] != "A" else "B"
            errors = [
                self.refuse(verifier, fake.sign_access_token(iss="https://other.example.com")),
                self.refuse(verifier, fake.sign_access_token(aud=["app_other"])),
                self.refuse(verifier, ".".join([head, payload, signature[:10] + flipped + signature[11:]])),
                self.refuse(verifier, fake.sign_id_token()),
                self.refuse(verifier, compact({"alg": "HS256", "kid": fake.jwks.kid}, payload_of(token), b"x" * 32)),
            ]
            self.assertEqual({str(error) for error in errors}, {"invalid_token"})
            self.assertEqual(
                [error.reason for error in errors], ["iss", "aud", "signature", "token_use", "algorithm"]
            )
            for error in errors:
                for text in (str(error), repr(error), repr(error.args)):
                    for secret in (fake.issuer, "other.example.com", fake.client_id, "app_other", fake.jwks.kid):
                        self.assertNotIn(secret, text)
                    # Not the reason either: that is for the server's own records.
                    self.assertNotIn(error.reason, text.replace("invalid_token", ""))

    def test_an_outage_does_not_turn_valid_tokens_into_invalid_ones(self) -> None:
        with FakeChabi() as fake:
            token = fake.sign_access_token()
            fake.jwks.fail(True)
            fresh = Verifier(fake.issuer, fake.client_id)
            for _ in range(2):
                with self.assertRaises(KeysUnavailableError) as caught:
                    fresh.verify(token)
                self.assertNotIsInstance(caught.exception, TokenError)
                self.assertEqual((caught.exception.status, caught.exception.code), (503, "identity_unavailable"))
            # A token that could never verify is still told apart without the keys.
            self.refuse(fresh, "not-a-token", "malformed")
            fake.jwks.fail(False)
            self.assertEqual(fresh.verify(token).sub, "usr_1")

            clock = Clock()
            verifier = Verifier(fake.issuer, fake.client_id, stale_wait=0.02, now=clock)
            self.assertEqual(verifier.verify(token).sub, "usr_1")
            fetched = fake.jwks.fetches
            fake.jwks.fail(True)

            def idle() -> bool:
                with verifier._cache._lock:  # the end of a fetch is recorded under it
                    return verifier._cache._current is None

            for step in (301, 31, 3600):
                clock.t += step
                self.assertEqual(verifier.verify(token).sub, "usr_1")
                deadline = time.monotonic() + 5
                while not idle() and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertTrue(idle())
            # It did ask again each time, and the outage did not cost the tokens.
            self.assertEqual(fake.jwks.fetches, fetched + 3)
            # A key ID nobody has seen may be a new key: during the outage nobody can tell.
            for step in (1, 31, 1):
                clock.t += step
                with self.assertRaises(KeysUnavailableError):
                    verifier.verify(fake.sign_access_token(kid="made-up"))
            self.assertEqual(fake.jwks.fetches, fetched + 4)
            fake.jwks.fail(False)
            clock.t += 31
            self.refuse(verifier, fake.sign_access_token(kid="made-up"), "unknown key")
            self.assertEqual(verifier.verify(token).sub, "usr_1")

    def test_garbage_is_invalid_token(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            for junk in ("", None, b"bytes", 5, 1.5, [], {}):
                self.refuse(verifier, junk, "size")
            self.refuse(verifier, fake.sign_access_token().encode("ascii"), "size")
            for junk in ("not-a-token", "a.b.c", "..", "a..c", ".", "aa.bb", "aa.bb.cc.dd", "a.b.c.d", "...."):
                self.refuse(verifier, junk, "malformed")
            # Three well-formed segments that are not a header.
            for head in (b"not json", b"[]", b'"RS256"', b"7", b"null", b"\xff\xfe", b'{"alg":"RS256",}'):
                self.refuse(verifier, compact(head, {}, b"junk"))
            # Well-formed and empty: there is no algorithm to accept.
            self.refuse(verifier, "e30.e30.e30e", "algorithm")
            self.assertEqual(fake.jwks.fetches, 0)

    # -- the form of the token string ------------------------------------------

    def test_the_token_string_has_exactly_one_form(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            head, payload, signature = token.split(".")
            self.assertEqual(verifier.verify(token).sub, "usr_1")

            # A 2048-bit signature is 256 bytes: 342 characters, of which the last one
            # carries two bits of the signature and four bits of nothing. A lenient
            # decoder reads sixteen different last characters as the same signature.
            self.assertEqual(len(signature) % 4, 2)
            last = ALPHABET.index(signature[-1])
            self.assertEqual(last & 0b1111, 0)
            same_bytes = [ALPHABET[last | bits] for bits in range(1, 16)]
            for other in same_bytes:
                altered = token[:-1] + other
                self.assertEqual(
                    base64.urlsafe_b64decode(altered.split(".")[2] + "=="),
                    base64.urlsafe_b64decode(signature + "=="),
                )
                self.assertFalse(verify_module._well_formed(altered))
                self.refused_before_pyjwt(verifier, altered)

            # The same in a segment with two characters left over: two unused bits.
            for name in ("n", "nn", "nnn", "nnnn"):
                signed = fake.sign_access_token(name=name)
                self.assertEqual(verifier.verify(signed).sub, "usr_1")
                for part in range(3):
                    parts = signed.split(".")
                    unused = {0: 0, 2: 4, 3: 2}[len(parts[part]) % 4]
                    if not unused:
                        continue
                    index = ALPHABET.index(parts[part][-1])
                    parts[part] = parts[part][:-1] + ALPHABET[index | 1]
                    self.refused_before_pyjwt(verifier, ".".join(parts))

            for altered in (
                " " + token,
                token + " ",
                token + "\n",
                token + "\r\n",
                "\t" + token,
                token + "=",
                token + "==",
                f"{head}=.{payload}.{signature}",
                f"{head}.{payload}=.{signature}",
                f"{head}.{payload}.{signature}.",
                f".{head}.{payload}.{signature}",
                f"{head}. {payload}.{signature}",
                f"{head}.{payload}.{signature[:100]}\n{signature[100:]}",
                f"{head}.{payload}.{signature[:100]} {signature[100:]}",
                token.replace("-", "+").replace("_", "/") + "+",
                token + "\x00",
                token + "\u00e9",
                "Bearer " + token,
                # A segment of 4n + 1 characters decodes to nothing whole.
                f"{head}.{payload}.{signature}AAA",
            ):
                self.refused_before_pyjwt(verifier, altered)
            self.assertEqual(fake.jwks.fetches, 1)

    # -- the header -------------------------------------------------------------

    def test_the_header_is_read_as_chabis_verifier_reads_it(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = payload_of(fake.sign_access_token())
            kid = fake.jwks.kid

            def headed(header: Any) -> str:
                return sign(fake, claims, header=header)

            self.assertEqual(verifier.verify(headed({"alg": "RS256", "kid": kid})).sub, "usr_1")
            self.assertEqual(verifier.verify(headed({"alg": "RS256", "kid": kid, "typ": None})).sub, "usr_1")
            self.assertEqual(verifier.verify(headed({"alg": "RS256", "kid": kid, "x": [1]})).sub, "usr_1")
            self.refuse(verifier, headed({"alg": "RS256"}), "kid")
            self.refuse(verifier, headed({"alg": "RS256", "kid": ""}), "kid")
            for wrong in (5, ["key-1"], {"k": 1}, True):
                self.refuse(verifier, headed({"alg": "RS256", "kid": wrong}), "malformed")
                self.refuse(verifier, headed({"alg": "RS256", "kid": kid, "typ": wrong}), "malformed")
            # Go's decoder reads a name in any letter case, and the last one wins.
            self.refuse(verifier, headed(b'{"alg":"RS256","ALG":"none","kid":"%s"}' % kid.encode()), "malformed")
            self.refuse(verifier, headed(b'{"alg":"RS256","kid":"%s","Kid":"other"}' % kid.encode()), "malformed")
            self.refuse(verifier, headed(b'{"alg":"RS256","kid":"%s","\\u212aid":"other"}' % kid.encode()), "malformed")
            self.refuse(verifier, headed({"alg": "RS256", "kid": "made-up"}), "unknown key")
            # Numbers that are not JSON: Python reads them and Go does not.
            for text in (b"NaN", b"Infinity", b"-Infinity"):
                self.refuse(verifier, headed(b'{"alg":"RS256","kid":"%s","x":%s}' % (kid.encode(), text)), "malformed")
            # JSON nested as deep as a token has room for is read or refused, and
            # either way it is no crash. (What PyJWT cannot read at all is in
            # test_no_error_of_pyjwt_comes_along_with_a_refusal.)
            deep = b'{"alg":"RS256","kid":"%s","x":%s%s}' % (kid.encode(), b"[" * 5000, b"]" * 5000)
            try:
                self.assertEqual(verifier.verify(headed(deep)).sub, "usr_1")
            except TokenError as error:
                self.assertIn(error.reason, REASONS)

    # -- the types of the claims --------------------------------------------------

    def test_claims_of_the_wrong_type_are_refused(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = payload_of(fake.sign_access_token())
            now = int(time.time())
            self.assertEqual(verifier.verify(sign(fake, claims)).sub, "usr_1")
            wrong: list[tuple[str, Any]] = []
            for name in ("roles", "permissions"):
                wrong += [(name, "admin"), (name, ["a", 5]), (name, {"a": 1}), (name, [None]), (name, 5)]
                wrong += [(name, [["admin"]]), (name, True), (name, ["a", None])]
            wrong += [
                ("aud", 5),
                ("aud", ["x", 5, fake.client_id]),
                ("aud", [fake.client_id, None]),
                ("aud", {fake.client_id: True}),
                ("aud", True),
                ("aud", [[fake.client_id]]),
            ]
            for name in ("exp", "nbf", "iat", "auth_time"):
                at = now + 900 if name == "exp" else now - 10
                wrong += [(name, at + 0.5), (name, float(at)), (name, True), (name, str(at))]
                wrong += [(name, [at]), (name, {"t": at}), (name, 2**63), (name, -(2**63) - 1)]
            for name in ("iss", "sub", "jti", "sid", "tid", "client_id", "email", "token_use", "name", "nonce", "at_hash"):
                wrong += [(name, 5), (name, ["x"]), (name, {"x": 1}), (name, False), (name, 1.5)]
            wrong += [("email_verified", "true"), ("email_verified", 1), ("email_verified", [True])]
            for name, value in wrong:
                with self.subTest(name=name, value=value):
                    self.refuse(verifier, sign(fake, {**claims, name: value}), "claims")
            # The same number written in a way Go does not read as a whole number.
            for name, text in (
                ("exp", f"{now + 900}.0"),
                ("exp", "1e10"),
                ("exp", "1E+10"),
                ("exp", f"{now + 900}.5"),
                ("nbf", "0.0"),
                ("nbf", "1e3"),
                ("iat", "1e3"),
                ("iat", "-0.0"),
                ("auth_time", "1.5e3"),
            ):
                with self.subTest(name=name, text=text):
                    self.refuse(verifier, sign_text(fake, claims, name, text), "claims")
            # A name in other letter case is the claim to Go, and to Python another member.
            for extra in ({"EXP": 0}, {"Roles": ["admin"]}, {"Sub": "usr_2"}, {"Token_Use": "id"}, {"\u017fub": "x"}, {"AUD": "x"}):
                with self.subTest(extra=extra):
                    self.refuse(verifier, sign(fake, {**claims, **extra}), "claims")
            # Numbers that are not JSON, in a member the SDK has no name for.
            for text in ("NaN", "Infinity", "-Infinity", "[1, NaN]"):
                with self.subTest(text=text):
                    self.refuse(verifier, sign_text(fake, claims, "x", text), "malformed")
            # A payload that is not an object, or not JSON, behind a good signature.
            for body in (b"[]", b'"sub"', b"7", b"null", b"not json", b"", b"\xff\xfe"):
                with self.subTest(body=body):
                    if body:
                        self.refuse(verifier, sign(fake, body))
            nested = json.dumps(claims)[:-1].encode() + b',"x":' + b"[" * 3000 + b"]" * 3000 + b"}"
            try:
                self.assertEqual(verifier.verify(sign(fake, nested)).sub, "usr_1")
            except TokenError as error:
                self.assertIn(error.reason, REASONS)
            # A wrong type behind a bad signature is a bad signature.
            stranger, _ = fresh_rsa_key()
            self.refuse(verifier, sign(fake, {**claims, "roles": "admin"}, key=stranger), "signature")

    def test_a_null_claim_is_an_absent_claim(self) -> None:
        # As Go's decoder: null leaves the member as it was, which is empty.
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            claims = payload_of(fake.sign_access_token(roles=["admin"], permissions=["orders:read"]))
            for name in ("roles", "permissions", "jti", "sid", "tid", "client_id", "email", "nbf", "iat"):
                with self.subTest(name=name):
                    read = verifier.verify(sign(fake, {**claims, name: None}))
                    self.assertEqual(getattr(read, name), () if name in ("roles", "permissions") else None)
            for name in ("name", "nonce", "at_hash", "auth_time", "email_verified"):
                with self.subTest(name=name):
                    self.assertEqual(verifier.verify(sign(fake, {**claims, name: None})).sub, "usr_1")
            # What must be there is not there when it is null.
            self.refuse(verifier, sign(fake, {**claims, "exp": None}), "exp")
            self.refuse(verifier, sign(fake, {**claims, "aud": None}), "aud")
            self.refuse(verifier, sign(fake, {**claims, "iss": None}), "iss")
            self.refuse(verifier, sign(fake, {**claims, "sub": None}), "sub")
            self.refuse(verifier, sign(fake, {**claims, "token_use": None}), "token_use")

    # -- reasons and errors ---------------------------------------------------------

    def test_the_reason_is_one_of_a_fixed_vocabulary(self) -> None:
        self.assertEqual(
            REASONS,
            (
                "size",
                "malformed",
                "algorithm",
                "kid",
                "unknown key",
                "signature",
                "iss",
                "aud",
                "sub",
                "exp",
                "nbf",
                "claims",
                "token_use",
                "cnf",
                "verification",
                "no bearer token",
            ),
        )

        class Unheard(jwt.PyJWTError):
            pass

        marker = "marker-claim-value"
        for error, code, reason in (
            (jwt.ExpiredSignatureError(marker), "token_expired", "exp"),
            (jwt.InvalidSignatureError(marker), "invalid_token", "signature"),
            (jwt.ImmatureSignatureError("The token is not yet valid (nbf)"), "invalid_token", "nbf"),
            (jwt.ImmatureSignatureError(marker), "invalid_token", "nbf"),
            (jwt.InvalidIssuerError(marker), "invalid_token", "iss"),
            (jwt.InvalidAudienceError(marker), "invalid_token", "aud"),
            (jwt.MissingRequiredClaimError("exp"), "invalid_token", "exp"),
            (jwt.MissingRequiredClaimError("sub"), "invalid_token", "sub"),
            (jwt.MissingRequiredClaimError("iss"), "invalid_token", "iss"),
            (jwt.MissingRequiredClaimError("aud"), "invalid_token", "aud"),
            (jwt.MissingRequiredClaimError(marker), "invalid_token", "claims"),
            (jwt.InvalidAlgorithmError(marker), "invalid_token", "algorithm"),
            (jwt.InvalidKeyError(marker), "invalid_token", "verification"),
            (jwt.DecodeError(marker), "invalid_token", "malformed"),
            (jwt.InvalidTokenError(marker), "invalid_token", "verification"),
            (jwt.PyJWTError(marker), "invalid_token", "verification"),
            (Unheard(marker), "invalid_token", "verification"),
        ):
            with self.subTest(error=type(error).__name__):
                made = verify_module._refusal(error)
                self.assertEqual((made.code, made.reason), (code, reason))
                self.assertIsNone(made.__cause__)
                self.assertIsNone(made.__context__)
                for text in (str(made), repr(made), repr(made.args), repr(vars(made))):
                    self.assertNotIn(marker, text)
                    self.assertNotIn(type(error).__name__, text)

    def test_no_error_of_pyjwt_comes_along_with_a_refusal(self) -> None:
        with FakeChabi() as fake:
            verifier = Verifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            self.assertEqual(verifier.verify(token).sub, "usr_1")
            marker = "marker-claim-value"
            # Whatever PyJWT raises, at any of the places it is called.
            for raised, reason in (
                (jwt.InvalidTokenError(marker), "verification"),
                (jwt.InvalidAudienceError(marker), "aud"),
                (RuntimeError(marker), "verification"),
                (RecursionError(marker), "verification"),
            ):
                with mock.patch("chabi.verify.jwt.decode", side_effect=raised):
                    error = self.refuse(verifier, token, reason)
                self.assertNotIn(marker, "".join(traceback.format_exception(error)))
            with mock.patch("chabi.verify.jwt.get_unverified_header", side_effect=RuntimeError(marker)):
                self.refuse(verifier, token, "malformed")
            with mock.patch("chabi.verify.jwt.get_unverified_header", side_effect=jwt.InvalidTokenError(marker)):
                self.refuse(verifier, token, "malformed")
            with mock.patch("chabi.verify.jwt.PyJWK", side_effect=jwt.InvalidKeyError(marker)):
                self.refuse(verifier, token, "verification")
            with mock.patch("chabi.verify.jwt.PyJWK", side_effect=ValueError(marker)):
                self.refuse(verifier, token, "verification")
            # The real ones, one of each kind (refuse() checks each).
            now = int(time.time())
            self.refuse(verifier, fake.sign_access_token(exp=now - 5), "exp", code="token_expired")
            self.refuse(verifier, fake.sign_access_token(aud=["marker-audience"]), "aud")
            self.refuse(verifier, fake.sign_access_token(iss="https://marker.example.com"), "iss")
            self.refuse(verifier, fake.sign_access_token(nbf=now + 500), "nbf")
            # And none of this is an outage.
            self.assertEqual(verifier.verify(token).sub, "usr_1")

    # -- options ----------------------------------------------------------------------

    def test_options_are_copied_at_construction(self) -> None:
        with FakeChabi() as fake:
            audience = [fake.client_id]
            algorithms = ["RS256"]
            verifier = Verifier(fake.issuer, audience, algorithms=algorithms)
            token = fake.sign_access_token()
            self.assertEqual(verifier.verify(token).sub, "usr_1")
            audience[0] = "app_other"
            audience.append("app_third")
            algorithms[0] = "RS512"
            algorithms.append("RS384")
            self.assertEqual(verifier.verify(token).sub, "usr_1")
            self.refuse(verifier, fake.sign_access_token(aud=["app_other"]), "aud")
            self.refuse(verifier, fake.sign_access_token(aud=["app_third"]), "aud")
            self.refuse(verifier, fake.sign_access_token(alg="RS512"), "algorithm")
            self.refuse(verifier, fake.sign_access_token(alg="RS384"), "algorithm")
            audience.clear()
            algorithms.clear()
            self.assertEqual(verifier.verify(token).sub, "usr_1")

    def test_options_are_checked_at_construction(self) -> None:
        with FakeChabi() as fake:
            bad: list[dict[str, Any]] = []
            for name in ("cache_ttl", "timeout"):
                bad += [{name: value} for value in (0, -1, float("nan"), float("inf"), "5", None, True)]
            bad += [{"stale_wait": value} for value in (-1, -0.001, float("nan"), float("inf"), "1", None, True)]
            bad += [{"now": 5}, {"now": None}, {"jwks_url": 5}, {"jwks_url": ""}]
            bad += [
                {"jwks_url": "http://id.example.com/.well-known/jwks.json"},
                {"jwks_url": "ftp://id.example.com/keys"},
                {"jwks_url": "https://user:secret-marker@id.example.com/keys"},
            ]
            for options in bad:
                with self.subTest(options=options):
                    with self.assertRaises(ValueError) as caught:
                        Verifier(fake.issuer, fake.client_id, **options)
                    self.assertNotIn("example.com", str(caught.exception))
                    self.assertNotIn("secret-marker", str(caught.exception))
                    self.assertNotIn("127.0.0.1", str(caught.exception))
            # An issuer on plain HTTP that is not this machine: its keys are not fetched.
            with self.assertRaises(ValueError) as caught:
                Verifier("http://id.example.com", "app_test")
            self.assertNotIn("example.com", str(caught.exception))
            Verifier("http://id.example.com", "app_test", allow_insecure_http=True)
            Verifier("https://id.example.com", "app_test", stale_wait=0, cache_ttl=0.5, timeout=0.5)
            self.assertEqual(fake.jwks.fetches, 0)

            # The key set may live elsewhere than under the issuer.
            fake.garbage = json.dumps(fake.jwks.document()).encode()
            elsewhere = Verifier("https://id.example.com", fake.client_id, jwks_url=fake.url + "/garbage")
            token = fake.sign_access_token(iss="https://id.example.com")
            self.assertEqual(elsewhere.verify(token).iss, "https://id.example.com")
            self.assertEqual([request["path"] for request in fake.requests], ["/garbage"])

    def test_the_key_cache_does_not_follow_the_wall_clock(self) -> None:
        # A wall clock set back must not make the cache think its last fetch is in
        # the future and hold off the next one. The default clock only moves forward.
        default = inspect.signature(Verifier.__init__).parameters["now"].default
        self.assertIs(default, time.monotonic)
        with FakeChabi() as fake:
            # A clock that does not start at the epoch is all the cache needs.
            verifier = Verifier(fake.issuer, fake.client_id)
            self.assertEqual(verifier.verify(fake.sign_access_token()).sub, "usr_1")
            self.assertEqual(fake.jwks.fetches, 1)


if __name__ == "__main__":
    unittest.main()
