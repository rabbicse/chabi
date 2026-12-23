// Package chabi is the console backend's one view of Chabi: the sign-in calls
// and the tenant management API, over REST. Copied from
// examples/fullstack/vite-go/api/chabi and cut down to what the console uses,
// plus Manage for the management API.
//
// Every failure is a *Error whose Code is Chabi's code (or one the backend
// makes up about Chabi) and whose Status is the HTTP status the backend
// answers with.
package chabi

import (
	"context"
	"fmt"
	"net/url"
	"time"
)

// Client is the set of Chabi operations the console needs. App calls
// authenticate with the console application's client ID and secret; Manage
// carries the signed-in administrator's access token.
type Client interface {
	// Login answers a *Error with code "mfa_required" when the user has
	// two-step sign-in on; its Details hold "mfa_token" and "expires_in".
	Login(ctx context.Context, email, password string, c ClientMeta) (Tokens, error)
	LoginMFA(ctx context.Context, mfaToken, code string, c ClientMeta) (Tokens, error)
	Refresh(ctx context.Context, refreshToken string, c ClientMeta) (Tokens, error)
	Logout(ctx context.Context, refreshToken string, c ClientMeta) error
	Introspect(ctx context.Context, token string) (Introspection, error)

	// Manage sends one request to the management API under
	// /api/v1/tenants/. The caller builds the path; the client refuses any
	// other prefix.
	Manage(ctx context.Context, access string, r ManageRequest) (ManageResponse, error)
}

// ManageRequest is one management API call.
type ManageRequest struct {
	Method string
	Path   string     // escaped, starting /api/v1/tenants/
	Query  url.Values // nil for none
	Body   []byte     // JSON; nil for none
	// Forwarded request headers; empty ones are not sent.
	IfMatch, IdempotencyKey string
}

// ManageResponse is a 2xx answer: the status, the whole JSON body (empty for
// 204) and the ETag header.
type ManageResponse struct {
	Status int
	Body   []byte
	ETag   string
}

// ClientMeta describes the browser a call is made for, so Chabi records the
// browser rather than the backend (CONTRACT.md section 4.4). Calls whose
// signature has no ClientMeta take it from the context (WithMeta).
type ClientMeta struct {
	UserAgent    string // the browser's User-Agent, at most 512 bytes
	ForwardedFor string // one IP address, sent as X-Forwarded-For
}

type metaKey struct{}

// WithMeta returns a context whose calls carry m.
func WithMeta(ctx context.Context, m ClientMeta) context.Context {
	return context.WithValue(ctx, metaKey{}, m)
}

// MetaFrom returns the ClientMeta stored by WithMeta, or the zero value.
func MetaFrom(ctx context.Context) ClientMeta {
	m, _ := ctx.Value(metaKey{}).(ClientMeta)
	return m
}

// Tokens is what sign-in, the MFA step and refresh return.
type Tokens struct {
	AccessToken      string
	ExpiresIn        int64 // seconds
	RefreshToken     string
	RefreshExpiresIn int64 // seconds; 0 when Chabi sent none
	SessionID        string
}

type Introspection struct {
	Active      bool
	Sub, Email  string
	TenantID    string // tid
	ClientID    string
	Roles       []string
	Permissions []string
	SessionID   string
}

// Timeout bounds every call to Chabi.
const Timeout = 5 * time.Second

// Error is a failure in the contract's terms. Details holds Chabi's details
// (all strings). They can be secret (mfa_required carries the MFA token), so
// the backend never copies them into a response except for
// validation_failed.
type Error struct {
	Status  int
	Code    string
	Message string
	Details map[string]string
}

func (e *Error) Error() string { return fmt.Sprintf("chabi: %s (%d): %s", e.Code, e.Status, e.Message) }

// Codes the backend itself produces about Chabi (CONTRACT.md section 8.2).
const (
	CodeUnavailable   = "chabi_unavailable"
	CodeUpstreamError = "upstream_error"
	CodeMFARequired   = "mfa_required"
)

// statuses is CONTRACT.md section 8.3 plus the management API's codes:
// Chabi's codes that pass through, with
// the status the backend answers them with.
var statuses = map[string]int{
	"validation_failed": 400, "invalid_json": 400, "invalid_input": 400, "invalid_request": 400,
	"invalid_client": 401, "invalid_credentials": 401, "invalid_token": 401, "unauthenticated": 401,
	"invalid_refresh_token": 401, "refresh_token_reused": 401, "invalid_mfa_token": 401,
	"invalid_mfa_code": 401, "recent_sign_in_required": 401,
	"forbidden": 403, "account_disabled": 403, "email_not_verified": 403, "mfa_unavailable": 403,
	"origin_not_allowed": 403,
	"not_found":          404,
	"email_taken":        409, "conflict": 409, "mfa_already_enabled": 409, "mfa_not_enabled": 409,
	"mfa_not_started": 409, "mfa_busy": 409,
	// The management API's codes.
	"reserved": 403, "invalid_redirect_uri": 400, "invalid_put_condition": 400,
	"precondition_not_supported": 400, "unsupported_media_type": 400, "not_confidential": 400,
	"name_taken": 409, "user_exists": 409, "slug_taken": 409, "idempotency_key_in_use": 409,
	"last_sign_in_method": 409, "precondition_failed": 412, "idempotency_key_reused": 422,
	"payload_too_large": 413,
	"account_locked":    423,
	"rate_limited":      429,
}

// FromChabi turns an error code Chabi sent into an *Error.
// Known codes keep Chabi's message and details; mfa_required is kept for the
// sign-in handlers to turn into a status; anything else (internal_error,
// invalid_query, a code added later) becomes upstream_error without details.
func FromChabi(code, message string, details map[string]string) *Error {
	if code == CodeMFARequired {
		return &Error{Status: 401, Code: code, Message: message, Details: details}
	}
	if status, ok := statuses[code]; ok {
		return &Error{Status: status, Code: code, Message: message, Details: details}
	}
	return Upstream("Chabi answered with an error the backend does not know")
}

// Unavailable is the error for no answer at all: connection refused or reset,
// timeout, or a proxy's 502/503/504 without Chabi's error body.
func Unavailable() *Error {
	return &Error{Status: 503, Code: CodeUnavailable, Message: "the sign-in service did not answer"}
}

// Upstream is the error for an answer that cannot be read.
func Upstream(message string) *Error {
	return &Error{Status: 502, Code: CodeUpstreamError, Message: message}
}
