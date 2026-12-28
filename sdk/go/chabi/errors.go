package chabi

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"strconv"
	"time"
)

// The kinds of error. Compare with errors.Is; errors.As with an [*Error] gives the rest.
var (
	// ErrAPI is an error answer from Chabi. An ErrSignedOut matches it too when such an
	// answer ended the session, so test for ErrSignedOut first.
	ErrAPI = errors.New("chabi: an error answer")
	// ErrMFARequired is the answer to a right password when the user has MFA: finish the
	// sign-in with the token from Error.MFA and a code. It is an ErrAPI too.
	ErrMFARequired = errors.New("chabi: multi-factor authentication is required")
	// ErrUnavailable is no usable answer: see CodeUnavailable and CodeInvalidResponse.
	ErrUnavailable = errors.New("chabi: no usable answer")
	// ErrSignedOut is the end of a session: the user has to sign in again. Test for it before
	// the other kinds: the error wraps the answer of Chabi that ended the session, when there
	// is one, and then matches ErrAPI too, or ErrUnavailable for an answer without tokens.
	ErrSignedOut = errors.New("chabi: signed out")
	// ErrToken is an access token that was refused.
	ErrToken = errors.New("chabi: the access token was not accepted")
	// ErrForbidden is a valid access token without the permission or role that is needed.
	ErrForbidden = errors.New("chabi: the token does not allow this")
	// ErrKeysUnavailable is signing keys that could not be fetched, when the one that is
	// needed is not cached. It says nothing about the token.
	ErrKeysUnavailable = errors.New("chabi: the signing keys are not available")
)

// kind says who made an Error. It is not worked out from the code: an answer from Chabi
// with the code "signed_out" is still an answer from Chabi.
type kind uint8

const (
	// kindAPI is the zero value, so an application's own code can write an answer of Chabi
	// as &Error{Status: 401, Code: "…"}.
	kindAPI kind = iota
	kindUnavailable
	kindSignedOut
	kindToken
	kindForbidden
	kindKeysUnavailable
)

// Error is every failure this package reports about Chabi, a session or a token. It is
// always used as a pointer.
//
// No printed form of it (Error, any fmt verb, JSON, log/slog) shows Details, Reason or the
// MFA token: an application that logs or returns the error as it is does not leak them.
type Error struct {
	// Code is Chabi's error code, unchanged, or one of the SDK's own.
	Code string
	// Status is the HTTP status of the answer, or the one to answer with for a refused
	// token (401), a missing permission (403) and missing keys (503). Otherwise it is 0.
	Status int
	// Message is for people and may change. One from the server is cut to 256 bytes, and
	// one with a secret of the request in it is replaced (the package's comment says which
	// are noticed), but the text is still the server's.
	Message string
	// RequestID is Chabi's ID for the request, when it gave one.
	RequestID string
	// RetryAfter is the Retry-After header of the answer, or 0.
	RetryAfter time.Duration

	kind kind
	// tokenUsedUp is set for the answer to a refresh that used the refresh token up and brought
	// no tokens. See endsSession.
	tokenUsedUp bool
	cause       error
	// hidden gives the parts that are never printed, or is nil. They are behind a function
	// because fmt cannot call Format for an error in an unexported field of another struct:
	// there it prints the fields, also those behind a pointer, but a function as an address.
	hidden func() hidden
}

type hidden struct {
	details map[string]string
	reason  string
}

func (e *Error) secrets() hidden {
	if e.hidden == nil {
		return hidden{}
	}
	return e.hidden()
}

func apiError(status int, code, message string, details map[string]string) *Error {
	return &Error{Code: code, Status: status, Message: message, hidden: func() hidden { return hidden{details: details} }}
}

// unavailable is an error with the code CodeUnavailable or CodeInvalidResponse. The cause
// must be one that is safe to print: never the transport's own error.
func unavailable(code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, kind: kindUnavailable, cause: cause}
}

// signedOut is the end of a session; answer is what ended it, or nil. Through Unwrap the
// error matches ErrAPI too when there is an answer.
func signedOut(answer *Error) *Error {
	e := &Error{Code: CodeSignedOut, Message: "the session has ended; sign in again", kind: kindSignedOut}
	if answer != nil { // a nil *Error in an error would not be nil
		e.cause = answer
	}
	return e
}

// tokenRefused is a refused access token. The message is the same whatever the reason.
func tokenRefused(code, reason string) *Error {
	return &Error{
		Code: code, Status: 401, Message: "the access token was not accepted", kind: kindToken,
		hidden: func() hidden { return hidden{reason: reason} },
	}
}

func forbidden() *Error {
	return &Error{Code: CodeForbidden, Status: 403, Message: "the token does not allow this", kind: kindForbidden}
}

// keysUnavailable takes a cause under the same rule as unavailable.
func keysUnavailable(cause error) *Error {
	return &Error{Code: CodeIdentityUnavailable, Status: 503, Message: "the identity server's keys are not available", kind: kindKeysUnavailable, cause: cause}
}

// Error is "chabi: <status> <code>: <message>", without the parts that are not there.
func (e *Error) Error() string {
	text := "chabi: "
	if e.Status != 0 {
		text += strconv.Itoa(e.Status) + " "
	}
	text += e.Code
	if e.Message != "" {
		text += ": " + e.Message
	}
	return text
}

// Is reports whether e is of the kind that target, one of the sentinels, stands for.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrAPI:
		return e.kind == kindAPI
	case ErrMFARequired:
		_, _, ok := e.MFA()
		return ok
	case ErrUnavailable:
		return e.kind == kindUnavailable
	case ErrSignedOut:
		return e.kind == kindSignedOut
	case ErrToken:
		return e.kind == kindToken
	case ErrForbidden:
		return e.kind == kindForbidden
	case ErrKeysUnavailable:
		return e.kind == kindKeysUnavailable
	}
	return false
}

// Unwrap gives what is behind the error, or nil. For a session that ended it is Chabi's
// answer, when there was one. For no answer it is context.Canceled,
// context.DeadlineExceeded, a syscall.Errno or a short text of the SDK; the transport's
// own error is not kept, because it can quote what was sent.
func (e *Error) Unwrap() error { return e.cause }

// Details gives a copy of the answer's details: for validation_failed, the reason by
// field. They can hold what a user typed, so no printed form of the error shows them.
func (e *Error) Details() map[string]string { return maps.Clone(e.secrets().details) }

// Reason says why an access token was refused. It is for the application's own log, never
// for the caller.
func (e *Error) Reason() string { return e.secrets().reason }

// MFA gives the token that finishes the sign-in together with a code, and how long it is
// good for (0 when Chabi did not say). ok is false when the error is not that answer.
func (e *Error) MFA() (token Secret, expiresIn time.Duration, ok bool) {
	details := e.secrets().details
	token = NewSecret(details["mfa_token"])
	if e.kind != kindAPI || e.Code != CodeMFARequired || token.Reveal() == "" {
		return Secret{}, 0, false
	}
	seconds, err := strconv.ParseInt(details["expires_in"], 10, 64)
	if err != nil || seconds < 0 || seconds > math.MaxInt64/int64(time.Second) {
		seconds = 0
	}
	return token, time.Duration(seconds) * time.Second, true
}

// Format implements fmt.Formatter: every verb prints the text of Error and nothing else.
// Without it, %+v and %#v would print the fields of the struct.
func (e Error) Format(s fmt.State, verb rune) { formatText(s, verb, e.Error()) }

// LogValue implements slog.LogValuer.
func (e *Error) LogValue() slog.Value {
	if e == nil {
		return slog.StringValue("<nil>")
	}
	return logShown([]shown{
		{"code", e.Code}, {"status", e.Status}, {"message", e.Message}, {"request_id", e.RequestID}, {"retry_after", e.RetryAfter},
	})
}

// endsSession gives the answer of Chabi in the error of a refresh when it says that the
// refresh token is worth nothing from now on, and nil for every other error. It decides for
// a Session and for a RefreshGate.
//
// A disabled account is among them because Chabi has used the token up before it looks at
// the account (src/internal/service/auth.go, Refresh): to send it again would look like
// theft. So has it when it answers with 200 but there are no tokens in the answer. A wrong
// client secret (invalid_client) is not: it says nothing about the user.
func endsSession(err error) *Error {
	var answer *Error
	if !errors.As(err, &answer) {
		return nil
	}
	if answer.tokenUsedUp {
		return answer
	}
	if answer.kind != kindAPI {
		return nil
	}
	switch answer.Code {
	case CodeInvalidRefreshToken, CodeRefreshTokenReused, CodeInvalidGrant, CodeAccountDisabled:
		return answer
	}
	return nil
}
