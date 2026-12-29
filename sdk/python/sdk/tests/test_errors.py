"""Errors, codes and result types: what they keep and what they never show."""

from __future__ import annotations

import dataclasses
import re
import sys
import traceback
import unittest
from pathlib import Path

import chabi
from chabi import (
    Authorization,
    ChabiApiError,
    ChabiError,
    Codes,
    DeviceGrant,
    ForbiddenError,
    KeysUnavailableError,
    MfaRequiredError,
    TokenError,
    Tokens,
)
from chabi.errors import api_error

MARKERS = (
    "MFA-MARKER",
    "PW-MARKER",
    "AT-MARKER",
    "RT-MARKER",
    "ID-MARKER",
    "CODE-MARKER",
    "DT-MARKER",
)


def _raised(error: BaseException) -> BaseException:
    """The error after a real raise, so that it carries a traceback."""
    try:
        raise error
    except BaseException as caught:  # noqa: BLE001
        return caught


class ErrorsTest(unittest.TestCase):
    def assert_no_marker(self, text: str) -> None:
        for marker in MARKERS:
            self.assertNotIn(marker, text)

    def test_errors_keep_chabis_code_and_status(self) -> None:
        e = api_error(409, "email_taken", "m")
        self.assertIs(type(e), ChabiApiError)
        self.assertIsInstance(e, ChabiError)
        self.assertIsInstance(e, Exception)
        self.assertEqual(e.code, "email_taken")
        self.assertEqual(e.status, 409)
        self.assertEqual(e.message, "m")
        self.assertEqual(e.args, ("email_taken",))
        self.assertEqual(str(e), "409 email_taken: m")
        self.assertEqual(repr(e), "ChabiApiError(status=409, code='email_taken')")
        self.assertIsNone(e.request_id)
        self.assertIsNone(e.retry_after)
        self.assertEqual(dict(e.details), {})

        unknown = api_error(418, "brand_new_code", "m")
        self.assertEqual(unknown.code, "brand_new_code")
        self.assertNotIn(unknown.code, Codes.ALL)

        limited = api_error(429, "rate_limited", "slow down", request_id="req-1", retry_after=7)
        self.assertEqual(limited.retry_after, 7)
        self.assertEqual(limited.request_id, "req-1")

    def test_mfa_required_becomes_mfa_required_error(self) -> None:
        e = api_error(
            401, "mfa_required", "m", details={"mfa_token": "MFA-MARKER", "expires_in": "300"}
        )
        self.assertIsInstance(e, MfaRequiredError)
        assert isinstance(e, MfaRequiredError)
        self.assertEqual(e.mfa_token, "MFA-MARKER")
        self.assertEqual(e.expires_in, 300)
        self.assertEqual(e.code, "mfa_required")
        self.assertEqual(e.status, 401)
        self.assertEqual(repr(e), "MfaRequiredError(status=401, code='mfa_required')")

        for details in (None, {}, {"expires_in": "300"}, {"mfa_token": ""}):
            plain = api_error(401, "mfa_required", "m", details=details)
            self.assertIs(type(plain), ChabiApiError)

        other = api_error(401, "invalid_credentials", "m", details={"mfa_token": "MFA-MARKER"})
        self.assertIs(type(other), ChabiApiError)

        for expires_in in ("soon", ""):
            vague = api_error(
                401, "mfa_required", "m", details={"mfa_token": "MFA-MARKER", "expires_in": expires_in}
            )
            assert isinstance(vague, MfaRequiredError)
            self.assertEqual(vague.expires_in, 0)
        missing = api_error(401, "mfa_required", "m", details={"mfa_token": "MFA-MARKER"})
        assert isinstance(missing, MfaRequiredError)
        self.assertEqual(missing.expires_in, 0)

    def test_errors_do_not_carry_secrets(self) -> None:
        mfa = api_error(
            401, "mfa_required", "m", details={"mfa_token": "MFA-MARKER", "expires_in": "300"}
        )
        password = api_error(400, "validation_failed", "m", details={"password": "PW-MARKER"})
        for error in (mfa, password):
            e = _raised(error)
            self.assert_no_marker(str(e))
            self.assert_no_marker(repr(e))
            self.assert_no_marker(repr(e.args))
            self.assert_no_marker("".join(traceback.format_exception(e)))

        self.assertEqual(password.details["password"], "PW-MARKER")
        self.assertEqual(mfa.details["mfa_token"], "MFA-MARKER")
        with self.assertRaises(TypeError):
            password.details["password"] = "x"  # type: ignore[index]
        with self.assertRaises(AttributeError):
            password.details = {}  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            mfa.mfa_token = "x"  # type: ignore[misc]

        # The error keeps its own copy: a later change to the caller's dict does not reach it.
        given = {"field": "reason"}
        kept = api_error(400, "validation_failed", "m", details=given)
        given["field"] = "changed"
        self.assertEqual(kept.details["field"], "reason")

    def test_results_do_not_show_tokens_in_repr(self) -> None:
        device = DeviceGrant(id="dev-1", token="DT-MARKER")
        tokens = Tokens(
            access_token="AT-MARKER",
            token_type="Bearer",
            expires_in=900,
            expires_at=1_000_900.0,
            refresh_token="RT-MARKER",
            refresh_expires_in=3600,
            session_id="sess-1",
            scope="openid",
            id_token="ID-MARKER",
            device=device,
            user=None,
            raw={"access_token": "AT-MARKER", "refresh_token": "RT-MARKER", "id_token": "ID-MARKER"},
        )
        authorization = Authorization(
            code="CODE-MARKER",
            state="state-1",
            redirect_uri="https://app.example/callback",
            redirect_to="https://app.example/callback?code=CODE-MARKER&state=state-1",
            expires_in=60,
            iss="https://chabi.example",
            device=device,
            raw={"code": "CODE-MARKER"},
        )
        for result in (tokens, authorization, device):
            self.assert_no_marker(repr(result))
            self.assert_no_marker(str(result))
            self.assert_no_marker(f"{result}")
        self.assertEqual(repr(tokens), "Tokens(session_id='sess-1', expires_in=900)")
        self.assertEqual(
            repr(authorization),
            "Authorization(redirect_uri='https://app.example/callback', expires_in=60)",
        )
        self.assertEqual(tokens.access_token, "AT-MARKER")
        self.assertEqual(authorization.code, "CODE-MARKER")
        self.assertEqual(device.token, "DT-MARKER")

        with self.assertRaises(dataclasses.FrozenInstanceError):
            tokens.access_token = "x"  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            authorization.code = "x"  # type: ignore[misc]

    def test_token_errors_have_the_statuses_the_examples_use(self) -> None:
        expired = TokenError("token_expired", "exp")
        self.assertIsInstance(expired, ChabiError)
        self.assertEqual(expired.status, 401)
        self.assertEqual(expired.code, "token_expired")
        self.assertEqual(expired.reason, "exp")

        one = TokenError("invalid_token", "REASON-ONE")
        two = TokenError("invalid_token", "REASON-TWO")
        self.assertEqual(str(one), str(two))
        self.assertEqual(repr(one), repr(two))
        for text in (str(one), repr(one), repr(one.args)):
            self.assertNotIn("REASON-ONE", text)
            self.assertNotIn("REASON-TWO", text)
        self.assertIn("invalid_token", str(one))

        forbidden = ForbiddenError()
        self.assertIsInstance(forbidden, ChabiError)
        self.assertEqual((forbidden.status, forbidden.code), (403, "forbidden"))

        keys = KeysUnavailableError()
        self.assertIsInstance(keys, ChabiError)
        self.assertEqual((keys.status, keys.code), (503, "identity_unavailable"))

    def test_codes_are_snake_case_strings(self) -> None:
        self.assertEqual(Codes.MFA_REQUIRED, "mfa_required")
        for code in (
            "mfa_enrollment_required",
            "invalid_enrollment_token",
            "mfa_required_by_policy",
            "mfa_unavailable",
            "mfa_not_started",
        ):
            self.assertIn(code, Codes.ALL)
        self.assertIsInstance(Codes.ALL, frozenset)
        self.assertGreaterEqual(len(Codes.ALL), 25)
        for code in Codes.ALL:
            self.assertIsInstance(code, str)
            self.assertRegex(code, r"^[a-z_]+$")
        # Every constant is its own name in lower case, and ALL holds exactly the constants.
        constants = {
            name: value
            for name, value in vars(Codes).items()
            if name.isupper() and name != "ALL"
        }
        self.assertEqual(Codes.ALL, frozenset(constants.values()))
        for name, value in constants.items():
            self.assertEqual(value, name.lower())

    def test_version_equals_pyproject(self) -> None:
        text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text("utf-8")
        if sys.version_info >= (3, 11):
            import tomllib

            version = tomllib.loads(text)["project"]["version"]
        else:
            found = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', text)
            assert found is not None
            version = found.group(1)
        self.assertEqual(chabi.__version__, version)


if __name__ == "__main__":
    unittest.main()
