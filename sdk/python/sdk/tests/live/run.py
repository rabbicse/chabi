"""Runs the live tests. Exit 0 means that every one of them ran and passed: a skip is a failure.

    CHABI_SDK_LIVE=1 PYTHONPATH=src python -m tests.live.run

``examples/setup.sh`` writes the settings (see ``env.py``) for a running Chabi.
"""

from __future__ import annotations

import os
import sys
import unittest
from typing import Any

from tests.live import env

REQUIRED = (
    "test_live_register_and_sign_in",
    "test_live_a_real_access_token_verifies_and_carries_the_claims",
    "test_live_a_token_of_another_application_is_refused",
    "test_live_a_real_id_token_is_refused",
    "test_live_tampered_and_garbage_tokens_are_refused",
    "test_live_refresh_rotates_and_reuse_ends_the_session",
    "test_live_introspection_sees_a_sign_out_that_offline_verification_cannot",
    "test_live_client_credentials",
    "test_live_pkce_sign_in_as_a_public_application",
    "test_live_twenty_threads_cause_one_refresh_and_the_session_survives",
    "test_live_twenty_tasks_cause_one_refresh_async",
    "test_live_the_mfa_step_with_a_recovery_code",
    "test_live_a_server_sets_up_the_second_factor_a_tenant_requires",
    "test_live_pkce_sets_up_the_second_factor_and_a_session_takes_the_tokens",
    "test_live_custom_fields_from_the_form_to_the_token",
    "test_live_an_invitation_while_sign_up_is_closed",
)


class Result(unittest.TextTestResult):
    """Notes which tests passed: a list of failures alone does not show one that never ran."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.passed: set[str] = set()

    def addSuccess(self, test: unittest.TestCase) -> None:  # noqa: N802
        super().addSuccess(test)
        self.passed.add(test.id().rsplit(".", 1)[-1])


def main() -> int:
    if os.environ.get("CHABI_SDK_LIVE") != "1":
        print("live tests: set CHABI_SDK_LIVE=1, with a Chabi running for them", file=sys.stderr)
        return 1
    _, missing = env.load()
    if missing:
        print(f"live tests: not set: {', '.join(missing)}", file=sys.stderr)
        return 1
    from tests.live.live_cases import LiveTests

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LiveTests)
    result = unittest.TextTestRunner(verbosity=2, resultclass=Result).run(suite)
    assert isinstance(result, Result)
    not_passed = [name for name in REQUIRED if name not in result.passed]
    if not_passed:
        print(f"live tests: did not run and pass: {', '.join(not_passed)}", file=sys.stderr)
    clean = not (
        not_passed
        or result.failures
        or result.errors
        or result.skipped
        or result.expectedFailures
        or result.unexpectedSuccesses
    )
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
