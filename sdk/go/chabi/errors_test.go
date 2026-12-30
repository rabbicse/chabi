package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

// sentinels are all of them, by name.
var sentinels = map[string]error{
	"ErrAPI":             ErrAPI,
	"ErrMFARequired":     ErrMFARequired,
	"ErrUnavailable":     ErrUnavailable,
	"ErrSignedOut":       ErrSignedOut,
	"ErrToken":           ErrToken,
	"ErrForbidden":       ErrForbidden,
	"ErrKeysUnavailable": ErrKeysUnavailable,
}

// matches checks that err matches the named sentinels and no other.
func matches(t *testing.T, err error, want ...string) {
	t.Helper()
	for name, sentinel := range sentinels {
		expected := false
		for _, w := range want {
			expected = expected || w == name
		}
		if got := errors.Is(err, sentinel); got != expected {
			t.Errorf("errors.Is(%v, %s) = %v, want %v", err, name, got, expected)
		}
	}
}

func mfaRequired(details map[string]string) *Error {
	return apiError(401, CodeMFARequired, "multi-factor authentication is required", details)
}

func TestErrorsKeepChabisCodeAndStatus(t *testing.T) {
	var err error = fmt.Errorf("signing in: %w", apiError(401, CodeInvalidCredentials, "invalid email or password", nil))
	var e *Error
	if !errors.As(err, &e) {
		t.Fatal("errors.As does not find the *Error behind a wrapper")
	}
	if e.Code != "invalid_credentials" || e.Status != 401 || e.Message != "invalid email or password" {
		t.Fatalf("got %q %d %q", e.Code, e.Status, e.Message)
	}
	if got, want := e.Error(), "chabi: 401 invalid_credentials: invalid email or password"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got, want := unavailable(CodeUnavailable, "GET /x: no answer", nil).Error(), "chabi: unavailable: GET /x: no answer"; got != want {
		t.Errorf("Error() with no status = %q, want %q", got, want)
	}
	// As an application's own SessionAPI may write it.
	if got, want := (&Error{Status: 401, Code: CodeInvalidRefreshToken}).Error(), "chabi: 401 invalid_refresh_token"; got != want {
		t.Errorf("Error() with no message = %q, want %q", got, want)
	}

	// A code this version has not heard of is kept as it is.
	if e := apiError(418, "from_the_future", "?", nil); e.Code != "from_the_future" || !errors.Is(e, ErrAPI) {
		t.Errorf("an unknown code became %q", e.Code)
	}

	matches(t, err, "ErrAPI")
	matches(t, &Error{Status: 401, Code: CodeInvalidRefreshToken}, "ErrAPI")
	matches(t, mfaRequired(map[string]string{"mfa_token": "t"}), "ErrAPI", "ErrMFARequired")
	matches(t, mfaRequired(nil), "ErrAPI")
	matches(t, unavailable(CodeUnavailable, "m", nil), "ErrUnavailable")
	matches(t, unavailable(CodeInvalidResponse, "m", nil), "ErrUnavailable")
	matches(t, signedOut(nil), "ErrSignedOut")
	matches(t, signedOut(apiError(401, CodeInvalidRefreshToken, "m", nil)), "ErrSignedOut", "ErrAPI")
	matches(t, tokenRefused(CodeInvalidToken, "signature"), "ErrToken")
	matches(t, forbidden(), "ErrForbidden")
	matches(t, keysUnavailable(nil), "ErrKeysUnavailable")

	// The kind is not read from the code: Chabi's answers stay Chabi's answers.
	for _, code := range []string{CodeSignedOut, CodeUnavailable, CodeInvalidToken, CodeForbidden, CodeIdentityUnavailable} {
		matches(t, apiError(400, code, "m", nil), "ErrAPI")
	}

	for _, c := range []struct {
		err    *Error
		code   string
		status int
	}{
		{tokenRefused(CodeTokenExpired, "exp"), "token_expired", 401},
		{forbidden(), "forbidden", 403},
		{keysUnavailable(nil), "identity_unavailable", 503},
		{signedOut(nil), "signed_out", 0},
	} {
		if c.err.Code != c.code || c.err.Status != c.status {
			t.Errorf("got %q %d, want %q %d", c.err.Code, c.err.Status, c.code, c.status)
		}
	}
}

func TestUnwrapGivesTheCause(t *testing.T) {
	if err := unavailable(CodeUnavailable, "m", context.Canceled); !errors.Is(err, context.Canceled) {
		t.Error("the cause of an unavailable error is not reachable")
	}
	// The answer that ended the session, and nil (not a typed nil) when there was none.
	ended := signedOut(apiError(401, CodeRefreshTokenReused, "m", nil))
	var answer *Error
	if !errors.As(errors.Unwrap(ended), &answer) || answer.Code != CodeRefreshTokenReused {
		t.Errorf("the answer behind a signed-out error is %v", errors.Unwrap(ended))
	}
	if ended.Code != CodeSignedOut || !errors.Is(ended, ErrSignedOut) {
		t.Errorf("a signed-out error took the code of its cause: %v", ended)
	}
	if cause := errors.Unwrap(signedOut(nil)); cause != nil {
		t.Errorf("no cause came out as %#v", cause)
	}
}

func TestMFARequiredCarriesTheToken(t *testing.T) {
	for _, c := range []struct {
		name      string
		err       *Error
		token     string
		expiresIn time.Duration
		ok        bool
	}{
		{"as Chabi sends it", mfaRequired(map[string]string{"mfa_token": "mfa_1", "expires_in": "300"}), "mfa_1", 300 * time.Second, true},
		{"a lifetime that is not a number", mfaRequired(map[string]string{"mfa_token": "mfa_1", "expires_in": "soon"}), "mfa_1", 0, true},
		{"no lifetime", mfaRequired(map[string]string{"mfa_token": "mfa_1"}), "mfa_1", 0, true},
		{"a negative lifetime", mfaRequired(map[string]string{"mfa_token": "mfa_1", "expires_in": "-5"}), "mfa_1", 0, true},
		{"a lifetime no duration can hold", mfaRequired(map[string]string{"mfa_token": "mfa_1", "expires_in": "9223372036854775807"}), "mfa_1", 0, true},
		{"no token", mfaRequired(map[string]string{"expires_in": "300"}), "", 0, false},
		{"an empty token", mfaRequired(map[string]string{"mfa_token": ""}), "", 0, false},
		{"another code", apiError(401, CodeInvalidCredentials, "m", map[string]string{"mfa_token": "mfa_1"}), "", 0, false},
	} {
		token, expiresIn, ok := c.err.MFA()
		if token.Reveal() != c.token || expiresIn != c.expiresIn || ok != c.ok {
			t.Errorf("%s: MFA() = %q, %v, %v; want %q, %v, %v", c.name, token.Reveal(), expiresIn, ok, c.token, c.expiresIn, c.ok)
		}
	}
}

func TestErrorsDoNotCarrySecrets(t *testing.T) {
	mfa := mfaRequired(map[string]string{"mfa_token": "MFA-MARKER", "expires_in": "300", "typed": "DETAIL-MARKER"})
	refused := tokenRefused(CodeInvalidToken, "REASON-MARKER")
	markers := []string{"MFA-MARKER", "DETAIL-MARKER", "REASON-MARKER"}

	for name, e := range map[string]*Error{"mfa": mfa, "token": refused, "signed out": signedOut(mfa)} {
		for _, v := range []any{e, *e, fmt.Errorf("wrapped: %w", e), holder{e}, holder{*e}, hider{e}, hider{*e}} {
			forms := printed(v)
			encoded, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			forms["json.Marshal"] = string(encoded)
			for form, text := range forms {
				noMarker(t, fmt.Sprintf("%s, %T, %s", name, v, form), text, markers...)
			}
		}
	}

	// They are there for who asks.
	details := mfa.Details()
	if details["typed"] != "DETAIL-MARKER" || refused.Reason() != "REASON-MARKER" {
		t.Error("the details or the reason cannot be read")
	}
	details["typed"] = "changed"
	delete(details, "mfa_token")
	if token, _, ok := mfa.MFA(); mfa.Details()["typed"] != "DETAIL-MARKER" || !ok || token.Reveal() != "MFA-MARKER" {
		t.Error("changing the map from Details changed the error")
	}

	// What is printed is still of use.
	want := "chabi: 401 mfa_required: multi-factor authentication is required"
	for _, verb := range []string{"%v", "%+v", "%s"} {
		if got := fmt.Sprintf(verb, mfa); got != want {
			t.Errorf("%s gives %q, want %q", verb, got, want)
		}
	}
	for _, verb := range []string{"%q", "%#v"} {
		if got := fmt.Sprintf(verb, mfa); got != `"`+want+`"` {
			t.Errorf("%s gives %s", verb, got)
		}
	}
}
