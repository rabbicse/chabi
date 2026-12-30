"""The errors the SDK raises.

No error's ``str()``, ``repr()`` or ``args`` holds a token, a password, a secret or
``details``: an error is often formatted into a log line. ``details`` and
``mfa_token`` are readable as properties only.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping


class ChabiError(Exception):
    """The base of every error of the SDK. ``code`` is a stable string."""

    code: str

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ChabiApiError(ChabiError):
    """An answer from Chabi that is an error. ``code`` is Chabi's code, unchanged."""

    status: int
    message: str
    request_id: str | None
    retry_after: int | None

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        details: Mapping[str, str] | None = None,
        request_id: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        # Only the code goes to Exception: args is printed by tracebacks and loggers.
        super().__init__(code)
        self.status = status
        self.message = message
        self.request_id = request_id
        self.retry_after = retry_after
        self.__details: Mapping[str, str] = MappingProxyType(dict(details or {}))

    @property
    def details(self) -> Mapping[str, str]:
        """Chabi's ``details``, read-only. May hold an ``mfa_token``: do not log it."""
        return self.__details

    def __str__(self) -> str:
        return f"{self.status} {self.code}: {self.message}"

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status={self.status!r}, code={self.code!r})"


class MfaRequiredError(ChabiApiError):
    """The password is right and the user has MFA: finish with ``mfa_token`` and a code."""

    expires_in: int

    def __init__(
        self,
        status: int,
        message: str,
        *,
        mfa_token: str,
        expires_in: int,
        details: Mapping[str, str] | None = None,
        request_id: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(
            status,
            "mfa_required",
            message,
            details=details,
            request_id=request_id,
            retry_after=retry_after,
        )
        self.expires_in = expires_in
        self.__mfa_token = mfa_token

    @property
    def mfa_token(self) -> str:
        return self.__mfa_token


class MfaEnrollmentRequiredError(ChabiApiError):
    """The password is right, the tenant requires MFA and the user has none set up.

    Give ``enrollment_token`` to ``begin_mfa_enrollment``, let the user add the secret to an
    authenticator app, and finish with that token and the app's first code.
    """

    expires_in: int

    def __init__(
        self,
        status: int,
        message: str,
        *,
        enrollment_token: str,
        expires_in: int,
        details: Mapping[str, str] | None = None,
        request_id: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(
            status,
            "mfa_enrollment_required",
            message,
            details=details,
            request_id=request_id,
            retry_after=retry_after,
        )
        self.expires_in = expires_in
        self.__enrollment_token = enrollment_token

    @property
    def enrollment_token(self) -> str:
        return self.__enrollment_token


class ChabiUnavailableError(ChabiError):
    """No usable answer from Chabi.

    ``code`` is ``unavailable`` (network, timeout, redirect) or ``invalid_response``
    (an answer that is not the documented shape).
    """

    message: str

    def __init__(self, code: str = "unavailable", message: str = "") -> None:
        super().__init__(code)
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}" if self.message else self.code


class SpentRefreshError(ChabiUnavailableError):
    """Chabi answered a refresh with success, and its data cannot be used as tokens.

    The refresh token is used up all the same, so this ends a session: sent again, the
    token would look stolen. Applications see it as the ``ChabiUnavailableError`` it is,
    with ``code`` ``invalid_response``; the class only marks it for the session and the gate.
    """


class SignedOutError(ChabiError):
    """There is no session, or not the one the call was made for.

    When Chabi ended it with a refusal, ``__cause__`` is that ``ChabiApiError``. There is no
    cause when Chabi answered a refresh with success and no tokens to go on with. It can also mean
    that another user has signed in since, so do not answer it with ``sign_out``: that would
    end the new user's session. Look at ``has_session`` first, and ask for a sign-in only
    when there is none.
    """

    def __init__(self) -> None:
        super().__init__("signed_out")


class TokenError(ChabiError):
    """An access token was refused: answer 401 with ``code``.

    ``code`` is ``missing_token``, ``invalid_token`` or ``token_expired``. ``reason``
    says why, for the server's own records; it is not part of ``str()`` and must not be
    sent to the caller.
    """

    status: int = 401
    reason: str

    def __init__(self, code: str, reason: str = "") -> None:
        super().__init__(code)
        self.reason = reason


class ForbiddenError(ChabiError):
    """The token is valid and lacks a permission or role: answer 403."""

    status: int = 403

    def __init__(self) -> None:
        super().__init__("forbidden")


class KeysUnavailableError(ChabiError):
    """The key of a token is not cached and the signing keys could not be fetched: answer 503.

    It says nothing about the token.
    """

    status: int = 503

    def __init__(self) -> None:
        super().__init__("identity_unavailable")


def api_error(
    status: int,
    code: str,
    message: str,
    *,
    details: Mapping[str, str] | None = None,
    request_id: str | None = None,
    retry_after: int | None = None,
) -> ChabiApiError:
    """The error for an answer from Chabi; one of its own class when it asks for a second step."""
    # The member of ``details`` that the class of each of the two codes is made with.
    steps: dict[str, tuple[type[MfaRequiredError] | type[MfaEnrollmentRequiredError], str]] = {
        "mfa_required": (MfaRequiredError, "mfa_token"),
        "mfa_enrollment_required": (MfaEnrollmentRequiredError, "enrollment_token"),
    }
    if code in steps and details is not None:
        kind, member = steps[code]
        token = details.get(member)
        if isinstance(token, str) and token:
            try:
                expires_in = int(details.get("expires_in", "0") or 0)
            except (TypeError, ValueError):
                expires_in = 0
            made: ChabiApiError = kind(
                status,
                message,
                **{member: token},
                expires_in=expires_in,
                details=details,
                request_id=request_id,
                retry_after=retry_after,
            )
            return made
    return ChabiApiError(
        status, code, message, details=details, request_id=request_id, retry_after=retry_after
    )
