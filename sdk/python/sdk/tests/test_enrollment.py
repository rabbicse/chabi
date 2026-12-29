"""Setting up a second factor while signing in, for a tenant whose rule requires one."""

from __future__ import annotations

import json
import traceback
import unittest
from typing import Any

from chabi import (
    ChabiApiError,
    ChabiUnavailableError,
    Forwarded,
    MfaEnrollmentRequiredError,
    TotpSetup,
)
from chabi.aio import AsyncConfidentialClient, AsyncPublicClient
from chabi.client import ConfidentialClient, PublicClient
from chabi.pkce import create_pkce
from tests.fake_chabi import FakeChabi

EMAIL = "new@example.com"
PASSWORD = "a long enough password"
REDIRECT = "https://app.example.com/callback"
ENROLL = "/api/v1/auth/login/mfa/enroll"
CODES = tuple(f"RECOVERY-MARKER-{n}" for n in range(10))


def shown(value: object) -> str:
    text = str(value) + repr(value)
    if isinstance(value, BaseException):
        text += repr(value.args) + "".join(traceback.format_exception(value))
    return text


def body_of(fake: FakeChabi, path: str) -> dict[str, Any]:
    body = [request for request in fake.requests if request["path"] == path][-1]["body"]
    value = json.loads(body)
    assert isinstance(value, dict)
    return value


class EnrollmentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeChabi()
        self.fake.__enter__()
        self.addCleanup(self.fake.__exit__, None, None, None)
        self.fake.add_user(EMAIL, PASSWORD, enroll=True)
        self.public = PublicClient(self.fake.url, self.fake.client_id)
        self.server = ConfidentialClient(self.fake.url, self.fake.client_id, self.fake.client_secret)

    def required(self, call: Any) -> MfaEnrollmentRequiredError:
        with self.assertRaises(MfaEnrollmentRequiredError) as caught:
            call()
        return caught.exception

    def test_a_sign_in_that_needs_a_second_factor_set_up_has_an_error_of_its_own(self) -> None:
        pkce = create_pkce()
        for call in (
            lambda: self.public.login(EMAIL, PASSWORD),
            lambda: self.server.login(EMAIL, PASSWORD),
            lambda: self.public.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD),
            lambda: self.server.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD),
        ):
            error = self.required(call)
            self.assertIsInstance(error, ChabiApiError)
            self.assertEqual((error.status, error.code, error.expires_in), (401, "mfa_enrollment_required", 600))
            self.assertTrue(error.enrollment_token.startswith("enr_"))
            self.assertNotIn(error.enrollment_token, shown(error))

    def test_a_server_sets_up_the_second_factor_and_signs_the_user_in(self) -> None:
        user = Forwarded(ip="203.0.113.7")
        token = self.required(lambda: self.server.login(EMAIL, PASSWORD)).enrollment_token

        setup = self.server.begin_mfa_enrollment(token, forwarded=user)
        self.assertIsInstance(setup, TotpSetup)
        self.assertEqual((setup.secret, setup.expires_in), ("TOTPSECRETMARKER234567", 600))
        self.assertIn(setup.secret, setup.otpauth_uri)
        self.assertNotIn("TOTPSECRETMARKER", shown(setup))
        self.assertEqual(body_of(self.fake, ENROLL), {"enrollment_token": token})
        self.assertEqual(self.fake.requests[-1]["headers"]["x-forwarded-for"], "203.0.113.7")

        tokens = self.server.login_mfa(enrollment_token=token, mfa_code=self.fake.mfa_code)
        self.assertEqual(tokens.recovery_codes, CODES)
        self.assertNotIn("RECOVERY-MARKER", shown(tokens))
        self.assertEqual(
            body_of(self.fake, "/api/v1/auth/login/mfa"),
            {"enrollment_token": token, "mfa_code": self.fake.mfa_code},
        )

    def test_a_session_takes_the_tokens_of_an_enrollment(self) -> None:
        session = self.public.session()
        token = self.required(lambda: self.public.login(EMAIL, PASSWORD)).enrollment_token
        self.public.begin_mfa_enrollment(token)
        session.adopt(self.public.login_mfa(enrollment_token=token, mfa_code=self.fake.mfa_code))
        self.assertTrue(session.access_token())

    def test_pkce_sign_in_finishes_an_enrollment_and_keeps_the_recovery_codes(self) -> None:
        def sign_in() -> Any:
            return self.public.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)

        token = self.required(sign_in).enrollment_token
        self.public.begin_mfa_enrollment(token)
        tokens = self.public.sign_in_with_pkce(REDIRECT, enrollment_token=token, mfa_code=self.fake.mfa_code)
        # Chabi puts the codes in the authorization answer, not in the token answer.
        self.assertEqual(tokens.recovery_codes, CODES)
        session = self.public.session()
        session.adopt(tokens)
        self.assertTrue(session.access_token())

    def test_authorize_returns_the_recovery_codes_and_still_checks_state_and_issuer(self) -> None:
        pkce = create_pkce()

        def authorize(**more: Any) -> Any:
            token = self.required(
                lambda: self.server.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD)
            ).enrollment_token
            self.server.begin_mfa_enrollment(token)
            self.fake.authorize_overrides = more
            try:
                return self.server.authorize(
                    REDIRECT, pkce, enrollment_token=token, mfa_code=self.fake.mfa_code
                )
            finally:
                self.fake._users[EMAIL].update(enroll=True, mfa=False)

        answer = authorize()
        self.assertEqual(answer.recovery_codes, CODES)
        self.assertNotIn("RECOVERY-MARKER", shown(answer))
        for wrong in ({"state": "another"}, {"iss": "https://elsewhere.example"}):
            with self.subTest(wrong=wrong), self.assertRaises(ChabiUnavailableError):
                authorize(**wrong)

    def test_the_second_step_takes_one_token_and_a_code(self) -> None:
        pkce = create_pkce()
        before = len(self.fake.requests)
        for call in (
            lambda: self.public.login_mfa(mfa_code="123456"),
            lambda: self.public.login_mfa("mfa", "123456", enrollment_token="enr"),
            lambda: self.public.login_mfa(enrollment_token="enr"),
            lambda: self.public.login_mfa("mfa"),
            lambda: self.public.authorize(REDIRECT, pkce, enrollment_token="enr"),
            lambda: self.public.authorize(
                REDIRECT, pkce, enrollment_token="enr", mfa_token="mfa", mfa_code="1"
            ),
            lambda: self.public.begin_mfa_enrollment(""),
        ):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(self.fake.requests), before)

    def test_recovery_codes_of_another_shape_are_invalid_response(self) -> None:
        token = self.required(lambda: self.public.login(EMAIL, PASSWORD)).enrollment_token
        self.public.begin_mfa_enrollment(token)
        self.fake.alter_next("/api/v1/auth/login/mfa", lambda data: {**data, "recovery_codes": "one"})
        with self.assertRaises(ChabiUnavailableError) as caught:
            self.public.login_mfa(enrollment_token=token, mfa_code=self.fake.mfa_code)
        self.assertEqual(caught.exception.code, "invalid_response")


class AsyncEnrollmentTest(unittest.IsolatedAsyncioTestCase):
    async def test_the_asyncio_clients_set_up_a_second_factor_async(self) -> None:
        with FakeChabi() as fake:
            fake.add_user(EMAIL, PASSWORD, enroll=True)
            public = AsyncPublicClient(fake.url, fake.client_id)
            server = AsyncConfidentialClient(fake.url, fake.client_id, fake.client_secret)
            pkce = create_pkce()
            for client in (public, server):
                for finish in ("login_mfa", "sign_in_with_pkce", "authorize"):
                    with self.subTest(client=type(client).__name__, finish=finish):
                        fake._users[EMAIL].update(enroll=True, mfa=False)
                        with self.assertRaises(MfaEnrollmentRequiredError) as caught:
                            await client.login(EMAIL, PASSWORD)
                        token = caught.exception.enrollment_token
                        setup = await client.begin_mfa_enrollment(token)
                        self.assertEqual(setup.expires_in, 600)
                        given: dict[str, Any] = {"enrollment_token": token, "mfa_code": fake.mfa_code}
                        if finish == "login_mfa":
                            result: Any = await client.login_mfa(**given)
                        elif finish == "sign_in_with_pkce":
                            result = await client.sign_in_with_pkce(REDIRECT, **given)
                        else:
                            result = await client.authorize(REDIRECT, pkce, **given)
                        self.assertEqual(result.recovery_codes, CODES)


if __name__ == "__main__":
    unittest.main()
