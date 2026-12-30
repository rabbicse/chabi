// Package domain holds Chabi's core entities and error vocabulary. It has no
// knowledge of HTTP, SQL or any framework.
package domain

import "errors"

// Kind classifies an error so delivery layers can map it to a transport status.
type Kind int

const (
	KindInternal Kind = iota
	KindInvalid
	KindUnauthenticated
	KindForbidden
	KindNotFound
	KindConflict
	KindLocked
	KindRateLimited
	KindPreconditionFailed
	KindUnprocessable
)

// Error is a stable, machine-readable error. Code is part of the public API.
type Error struct {
	Kind    Kind
	Code    string
	Message string
	Details map[string]string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Is matches on Code so wrapped or re-created errors compare equal.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Code == e.Code
}

// E builds an Error.
func E(kind Kind, code, message string) *Error {
	return &Error{Kind: kind, Code: code, Message: message}
}

// Invalid builds a validation error pointing at one field.
func Invalid(field, message string) *Error {
	return &Error{Kind: KindInvalid, Code: "validation_failed", Message: "request validation failed",
		Details: map[string]string{field: message}}
}

var (
	ErrNotFound = E(KindNotFound, "not_found", "resource not found")
	ErrConflict = E(KindConflict, "conflict", "resource already exists")

	ErrInvalidCredentials          = E(KindUnauthenticated, "invalid_credentials", "invalid email or password")
	ErrInvalidClient               = E(KindUnauthenticated, "invalid_client", "client authentication failed")
	ErrInvalidToken                = E(KindUnauthenticated, "invalid_token", "token is invalid or expired")
	ErrInvalidDPoPProof            = E(KindUnauthenticated, "invalid_dpop_proof", "the DPoP proof is missing, invalid or was already used")
	ErrInvalidRefreshToken         = E(KindUnauthenticated, "invalid_refresh_token", "refresh token is invalid or expired")
	ErrRefreshTokenReused          = E(KindUnauthenticated, "refresh_token_reused", "refresh token was already used; the session has been revoked")
	ErrUnauthenticated             = E(KindUnauthenticated, "unauthenticated", "authentication required")
	ErrForbidden                   = E(KindForbidden, "forbidden", "you do not have permission to perform this action")
	ErrOriginNotAllowed            = E(KindForbidden, "origin_not_allowed", "request origin is not allowed for this application")
	ErrRecentSignInRequired        = E(KindUnauthenticated, "recent_sign_in_required", "sign in again to do this")
	ErrAccountLocked               = E(KindLocked, "account_locked", "account is temporarily locked after too many failed sign-in attempts")
	ErrAccountDisabled             = E(KindForbidden, "account_disabled", "account is disabled")
	ErrEmailNotVerified            = E(KindForbidden, "email_not_verified", "email address has not been verified")
	ErrSignUpClosed                = E(KindForbidden, "sign_up_closed", "sign-up is closed; if you have an account, sign in and link this provider")
	ErrMFARequired                 = E(KindUnauthenticated, "mfa_required", "a second step is required; send the mfa_token with a code")
	ErrInvalidMFAToken             = E(KindUnauthenticated, "invalid_mfa_token", "the mfa_token is invalid or expired; sign in again")
	ErrInvalidMFACode              = E(KindUnauthenticated, "invalid_mfa_code", "the code is incorrect or was already used")
	ErrMFAUnavailable              = E(KindForbidden, "mfa_unavailable", "multi-factor authentication is not available on this server")
	ErrMFAAlreadyEnabled           = E(KindConflict, "mfa_already_enabled", "multi-factor authentication is already on")
	ErrMFANotEnabled               = E(KindConflict, "mfa_not_enabled", "multi-factor authentication is not on")
	ErrMFANotStarted               = E(KindConflict, "mfa_not_started", "setup was not started or has expired; start again")
	ErrMFABusy                     = E(KindConflict, "mfa_busy", "another request changed the MFA settings; try again")
	ErrMFAEnrollmentRequired       = E(KindUnauthenticated, "mfa_enrollment_required", "this tenant requires a second step; set one up with the enrollment_token")
	ErrInvalidEnrollmentToken      = E(KindUnauthenticated, "invalid_enrollment_token", "the enrollment_token is invalid or expired; sign in again")
	ErrMFARequiredByPolicy         = E(KindForbidden, "mfa_required_by_policy", "this tenant requires two-step sign-in, so it cannot be turned off")
	ErrWebAuthnNotConfigured       = E(KindConflict, "webauthn_not_configured", "this application has no WebAuthn relying party")
	ErrWebAuthnNotAvailable        = E(KindConflict, "webauthn_not_available", "the user has no security key for this application")
	ErrInvalidWebAuthnCredential   = E(KindUnauthenticated, "invalid_webauthn_credential", "the security key response is invalid or expired")
	ErrInvalidWebAuthnRegistration = E(KindInvalid, "invalid_webauthn_registration", "the registration is invalid, expired or already used; start again")
	ErrTooManyWebAuthnCredentials  = E(KindConflict, "too_many_webauthn_credentials", "at most 10 security keys can be registered")
	ErrWebAuthnCredentialExists    = E(KindConflict, "webauthn_credential_exists", "this security key is already registered")
	ErrInvalidPasskey              = E(KindUnauthenticated, "invalid_passkey", "the passkey response is invalid or expired")
	ErrInvalidPasskeyRegistration  = E(KindInvalid, "invalid_passkey_registration", "the registration is invalid, expired or already used; start again")
	ErrTooManyPasskeys             = E(KindConflict, "too_many_passkeys", "at most 10 passkeys can be registered")
	ErrPasskeyExists               = E(KindConflict, "passkey_exists", "this passkey is already registered")
	ErrPasskeyNotDiscoverable      = E(KindInvalid, "passkey_not_discoverable", "the authenticator did not store a passkey it can offer at sign-in")
	ErrSocialLoginUnavailable      = E(KindForbidden, "social_login_unavailable", "social sign-in is not available on this server")
	ErrWebhooksUnavailable         = E(KindForbidden, "webhooks_unavailable", "webhooks are not available on this server")
	ErrWebhookLimitReached         = E(KindConflict, "webhook_limit_reached", "the maximum number of webhook endpoints has been reached")
	ErrWebhookDisabled             = E(KindConflict, "webhook_disabled", "the endpoint is disabled")
	ErrGroupLimitReached           = E(KindConflict, "group_limit_reached", "the maximum number of groups in the tenant has been reached")
	ErrGroupRoleLimitReached       = E(KindConflict, "group_role_limit_reached", "the maximum number of roles in the group has been reached")
	ErrUserGroupLimitReached       = E(KindConflict, "user_group_limit_reached", "the user is in the maximum number of groups")
	ErrUserFieldLimitReached       = E(KindConflict, "user_field_limit_reached", "the maximum number of user fields in the tenant has been reached")
	ErrUserFieldInToken            = E(KindConflict, "user_field_in_token", "an application lists this field in token_fields")
	ErrProviderNotConfigured       = E(KindConflict, "provider_not_configured", "this tenant has no such sign-in provider, or it is turned off")
	ErrProviderDiscoveryFailed     = E(KindUnprocessable, "provider_discovery_failed", "the provider's discovery document could not be read or was not accepted")
	ErrInvalidExternalState        = E(KindInvalid, "invalid_external_state", "the sign-in is invalid, expired or already used; start again")
	ErrExternalSignInFailed        = E(KindUnauthenticated, "external_sign_in_failed", "the sign-in with the provider failed")
	ErrExternalAccountNotLinked    = E(KindForbidden, "external_account_not_linked", "this provider account is not linked to a user; sign in another way and link it")
	ErrExternalIdentityInUse       = E(KindConflict, "external_identity_in_use", "this provider account is already linked to another user")
	ErrLastSignInMethod            = E(KindConflict, "last_sign_in_method", "this is the only way to sign in; set a password first")
	ErrEmailTaken                  = E(KindConflict, "email_taken", "an account with this email already exists")
	ErrRateLimited                 = E(KindRateLimited, "rate_limited", "too many requests")
	ErrUnstorable                  = E(KindInvalid, "invalid_input", "input contains characters that cannot be stored")
	ErrInvalidGrant                = E(KindInvalid, "invalid_grant", "authorization code is invalid, expired, already used, or does not match this request")
	ErrInvalidScope                = E(KindInvalid, "invalid_scope", "the application does not hold every requested scope")
	ErrUnsupportedTokenType        = E(KindInvalid, "unsupported_token_type", "a client-credentials token cannot be revoked; it expires on its own")
	ErrInvalidRedirectURI          = E(KindInvalid, "invalid_redirect_uri", "redirect_uri is not registered for this application")
	ErrTokenTooLarge               = E(KindUnprocessable, "token_too_large", "the token would be too large to be accepted; reduce the roles or permissions, or the fields in token_fields")
	ErrInvalidVerification         = E(KindInvalid, "invalid_verification_token", "verification token is invalid or expired")
	ErrInvitationClosed            = E(KindConflict, "invitation_closed", "the invitation was already accepted or revoked")
	ErrInvitationInProgress        = E(KindConflict, "invitation_in_progress", "the invitation is being accepted at this moment; try again in a minute")

	// The OpenID Connect prompt answers (Core section 3.1.2.6), with the same
	// kind as the authorization request gives them.
	ErrLoginRequired            = E(KindInvalid, "login_required", "the user must sign in")
	ErrAccountSelectionRequired = E(KindInvalid, "account_selection_required", "the user must choose an account and sign in")
	ErrConsentRequired          = E(KindInvalid, "consent_required", "Chabi cannot ask for consent")
	ErrSSONotAllowed            = E(KindForbidden, "sso_not_allowed", "this application cannot use single sign-on")
)
