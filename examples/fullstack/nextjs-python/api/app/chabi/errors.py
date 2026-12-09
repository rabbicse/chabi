"""Errors from Chabi and the backend's own (CONTRACT.md section 8)."""

from __future__ import annotations

# Section 8.3: Chabi's codes, passed through with the status from this table whatever
# the transport.
CHABI_STATUS: dict[str, int] = {}
for _status, _codes in {
    400: "validation_failed invalid_json invalid_input invalid_request",
    401: "invalid_client invalid_credentials invalid_token unauthenticated invalid_refresh_token "
    "refresh_token_reused invalid_mfa_token invalid_mfa_code recent_sign_in_required",
    403: "forbidden account_disabled email_not_verified mfa_unavailable origin_not_allowed",
    404: "not_found",
    409: "email_taken conflict mfa_already_enabled mfa_not_enabled mfa_not_started mfa_busy",
    413: "payload_too_large",
    423: "account_locked",
    429: "rate_limited",
}.items():
    for _code in _codes.split():
        CHABI_STATUS[_code] = _status

# Section 8.2: codes the backend adds.
BACKEND_STATUS: dict[str, int] = {
    "missing_session": 401,
    "missing_token": 401,
    "invalid_token": 401,
    "token_expired": 401,
    "invalid_mfa_token": 401,
    "forbidden": 403,
    "forbidden_origin": 403,
    "not_found": 404,
    "method_not_allowed": 405,
    "invalid_json": 400,
    "validation_failed": 400,
    "payload_too_large": 413,
    "chabi_unavailable": 503,
    "upstream_error": 502,
}

MESSAGES = {
    "chabi_unavailable": "the sign-in service did not answer",
    "upstream_error": "the sign-in service answered in an unexpected way",
}


class ChabiError(Exception):
    """An error read from any transport: Chabi's code and details as sent.

    ``code`` may be one Chabi sends that is not in section 8.3 (such as
    ``mfa_required`` or ``internal_error``); ``status`` maps it for the browser.
    """

    def __init__(self, code: str, message: str = "", details: dict[str, str] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.message = message
        self.details = dict(details or {})

    @property
    def status(self) -> int:
        return status_of(self.code)

    def __repr__(self) -> str:  # never shows details: they may hold an MFA token
        return f"ChabiError({self.code!r})"

    __str__ = __repr__


def status_of(code: str) -> int:
    if code in CHABI_STATUS:
        return CHABI_STATUS[code]
    if code in ("chabi_unavailable", "upstream_error"):
        return BACKEND_STATUS[code]
    return BACKEND_STATUS["upstream_error"]


def unavailable() -> ChabiError:
    return ChabiError("chabi_unavailable", MESSAGES["chabi_unavailable"])


def upstream() -> ChabiError:
    return ChabiError("upstream_error", MESSAGES["upstream_error"])


def from_parts(code: object, message: object, details: object) -> ChabiError:
    """Builds the error from what a transport carried; a missing code is upstream_error."""
    if not isinstance(code, str) or not code:
        return upstream()
    clean: dict[str, str] = {}
    if isinstance(details, dict):
        clean = {str(k): v for k, v in details.items() if isinstance(v, str) and k != "request_id"}
    return ChabiError(code, message if isinstance(message, str) else "", clean)
