/**
 * The error codes of Chabi that this SDK names (docs/api.md, "Error codes", and the
 * token endpoint's RFC 6749 errors). `error.code` is the stable contract; a message is
 * for people and may change. Chabi may add codes within /api/v1, so an error's `code`
 * is typed as one of these or any other string.
 */
export const Codes = Object.freeze({
  invalidJson: "invalid_json",
  validationFailed: "validation_failed",
  invalidInput: "invalid_input",
  invalidRequest: "invalid_request",
  unauthenticated: "unauthenticated",
  invalidToken: "invalid_token",
  invalidClient: "invalid_client",
  invalidCredentials: "invalid_credentials",
  mfaRequired: "mfa_required",
  invalidMfaToken: "invalid_mfa_token",
  invalidMfaCode: "invalid_mfa_code",
  mfaEnrollmentRequired: "mfa_enrollment_required",
  invalidEnrollmentToken: "invalid_enrollment_token",
  invalidVerificationToken: "invalid_verification_token",
  invalidRefreshToken: "invalid_refresh_token",
  refreshTokenReused: "refresh_token_reused",
  forbidden: "forbidden",
  originNotAllowed: "origin_not_allowed",
  accountDisabled: "account_disabled",
  emailNotVerified: "email_not_verified",
  signUpClosed: "sign_up_closed",
  notFound: "not_found",
  emailTaken: "email_taken",
  nameTaken: "name_taken",
  conflict: "conflict",
  groupLimitReached: "group_limit_reached",
  groupRoleLimitReached: "group_role_limit_reached",
  userGroupLimitReached: "user_group_limit_reached",
  invitationClosed: "invitation_closed",
  invitationInProgress: "invitation_in_progress",
  userFieldLimitReached: "user_field_limit_reached",
  userFieldInToken: "user_field_in_token",
  accountLocked: "account_locked",
  rateLimited: "rate_limited",
  invalidGrant: "invalid_grant",
  unsupportedGrantType: "unsupported_grant_type",
  invalidRedirectUri: "invalid_redirect_uri",
  internalError: "internal_error",
} as const);

export type KnownCode = (typeof Codes)[keyof typeof Codes];
/** A known code, or a code this version of the SDK has not heard of. */
export type ErrorCode = KnownCode | (string & {});
