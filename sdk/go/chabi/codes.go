package chabi

// The error codes of Chabi that this SDK names. Error.Code is the stable contract; a
// message is for people and may change. Chabi has more codes than these and may add some
// within /api/v1, so a switch over them needs a default.
const (
	CodeInvalidJSON              = "invalid_json"
	CodeValidationFailed         = "validation_failed"
	CodeInvalidInput             = "invalid_input"
	CodeInvalidVerificationToken = "invalid_verification_token"
	CodeInvalidRequest           = "invalid_request"
	CodeUnauthenticated          = "unauthenticated"
	CodeInvalidToken             = "invalid_token"
	CodeInvalidClient            = "invalid_client"
	CodeInvalidCredentials       = "invalid_credentials"
	CodeMFARequired              = "mfa_required"
	CodeInvalidMFAToken          = "invalid_mfa_token"
	CodeInvalidMFACode           = "invalid_mfa_code"
	CodeInvalidRefreshToken      = "invalid_refresh_token"
	CodeRefreshTokenReused       = "refresh_token_reused"
	CodeForbidden                = "forbidden"
	CodeOriginNotAllowed         = "origin_not_allowed"
	CodeAccountDisabled          = "account_disabled"
	CodeEmailNotVerified         = "email_not_verified"
	CodeSignUpClosed             = "sign_up_closed"
	CodeNotFound                 = "not_found"
	CodeEmailTaken               = "email_taken"
	CodeConflict                 = "conflict"
	CodeInvitationClosed         = "invitation_closed"
	CodeInvitationInProgress     = "invitation_in_progress"
	CodeNameTaken                = "name_taken"
	CodeGroupLimitReached        = "group_limit_reached"
	CodeGroupRoleLimitReached    = "group_role_limit_reached"
	CodeUserGroupLimitReached    = "user_group_limit_reached"
	CodeUserFieldLimitReached    = "user_field_limit_reached"
	CodeUserFieldInToken         = "user_field_in_token"
	CodeAccountLocked            = "account_locked"
	CodeRateLimited              = "rate_limited"
	CodeInvalidGrant             = "invalid_grant"
	CodeUnsupportedGrantType     = "unsupported_grant_type"
	CodeInvalidRedirectURI       = "invalid_redirect_uri"
	CodeInternalError            = "internal_error"
)

// The codes of the SDK's own errors.
const (
	// CodeUnavailable: no answer (the network failed or the time ran out), or a redirect,
	// which is not followed.
	CodeUnavailable = "unavailable"
	// CodeInvalidResponse: an answer that is not Chabi's, or does not match the request.
	CodeInvalidResponse = "invalid_response"
	// CodeUnexpected: an error answer with no error code in it.
	CodeUnexpected = "unexpected"
	// CodeSignedOut: the session is over and the user has to sign in again.
	CodeSignedOut = "signed_out"
	// CodeMissingToken: a request without a bearer token.
	CodeMissingToken = "missing_token"
	// CodeTokenExpired: an access token that was good and has expired.
	CodeTokenExpired = "token_expired"
	// CodeIdentityUnavailable: the signing keys could not be fetched and the one that
	// is needed is not cached.
	CodeIdentityUnavailable = "identity_unavailable"
)
