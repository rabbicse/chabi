"""Chabi's error codes, as constants.

``/api/v1`` may add codes, so an error's ``code`` is any string: compare it with
these constants, and treat one that is not here as an error you do not know.
"""

from __future__ import annotations

from typing import ClassVar


class Codes:
    """The error codes the SDK knows. ``Codes.ALL`` holds every one."""

    INVALID_JSON = "invalid_json"
    VALIDATION_FAILED = "validation_failed"
    INVALID_INPUT = "invalid_input"
    INVALID_REQUEST = "invalid_request"
    UNAUTHENTICATED = "unauthenticated"
    INVALID_TOKEN = "invalid_token"
    INVALID_CLIENT = "invalid_client"
    INVALID_CREDENTIALS = "invalid_credentials"
    MFA_REQUIRED = "mfa_required"
    MFA_ENROLLMENT_REQUIRED = "mfa_enrollment_required"
    INVALID_ENROLLMENT_TOKEN = "invalid_enrollment_token"
    MFA_REQUIRED_BY_POLICY = "mfa_required_by_policy"
    MFA_UNAVAILABLE = "mfa_unavailable"
    MFA_NOT_STARTED = "mfa_not_started"
    INVALID_MFA_TOKEN = "invalid_mfa_token"
    INVALID_MFA_CODE = "invalid_mfa_code"
    INVALID_REFRESH_TOKEN = "invalid_refresh_token"
    REFRESH_TOKEN_REUSED = "refresh_token_reused"
    FORBIDDEN = "forbidden"
    ORIGIN_NOT_ALLOWED = "origin_not_allowed"
    ACCOUNT_DISABLED = "account_disabled"
    EMAIL_NOT_VERIFIED = "email_not_verified"
    SIGN_UP_CLOSED = "sign_up_closed"
    CONFLICT = "conflict"
    INVALID_VERIFICATION_TOKEN = "invalid_verification_token"
    INVITATION_CLOSED = "invitation_closed"
    INVITATION_IN_PROGRESS = "invitation_in_progress"
    NOT_FOUND = "not_found"
    EMAIL_TAKEN = "email_taken"
    NAME_TAKEN = "name_taken"
    GROUP_LIMIT_REACHED = "group_limit_reached"
    GROUP_ROLE_LIMIT_REACHED = "group_role_limit_reached"
    USER_GROUP_LIMIT_REACHED = "user_group_limit_reached"
    USER_FIELD_LIMIT_REACHED = "user_field_limit_reached"
    USER_FIELD_IN_TOKEN = "user_field_in_token"
    ACCOUNT_LOCKED = "account_locked"
    RATE_LIMITED = "rate_limited"
    INVALID_GRANT = "invalid_grant"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
    INVALID_REDIRECT_URI = "invalid_redirect_uri"
    INTERNAL_ERROR = "internal_error"

    ALL: ClassVar[frozenset[str]]


Codes.ALL = frozenset(
    value for name, value in vars(Codes).items() if name.isupper() and isinstance(value, str)
)
