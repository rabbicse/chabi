package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

func TestTheBearerTokenIsReadFromTheHeader(t *testing.T) {
	for header, want := range map[string]string{
		"Bearer a.b.c": "a.b.c", "bearer a.b.c": "a.b.c", "BEARER a.b.c": "a.b.c", "bEaReR a.b.c": "a.b.c",
		"Bearer    a.b.c": "a.b.c", "Bearer x": "x", "Bearer Bearer": "Bearer", "Bearer a,b=": "a,b=",
	} {
		if token, ok := BearerToken(header); !ok || token != want {
			t.Errorf("%q gave %q, %v", header, token, ok)
		}
	}
	for _, header := range []string{
		"", " ", "Bearer", "Bearer ", "Bearer    ", "Bearera.b.c", "a.b.c", "Basic a.b.c", "Token a.b.c", " Bearer a.b.c", "Bearer\ta.b.c", "Bearer \ta.b.c",
		"Bearer a.b.c ", "Bearer a b", "Bearer a\tb", "Bearer a\nb", "Bearer a\rb", "Bearer a\u00a0b", "Bearer a\u2003b", "Bearer a, Bearer b", "Bear a.b.c",
	} {
		if token, ok := BearerToken(header); ok || token != "" {
			t.Errorf("%q gave %q, %v; want none", header, token, ok)
		}
	}
}

func TestEveryPermissionAndAnyRole(t *testing.T) {
	claims := &Claims{Roles: []string{"editor", "member"}, Permissions: []string{"notes:read", "notes:write"}}
	refused := func(what string, err error) {
		t.Helper()
		e := failed(t, err, ErrForbidden, CodeForbidden)
		matches(t, err, "ErrForbidden")
		if e.Status != 403 || e.Error() != "chabi: 403 forbidden: the token does not allow this" || e.Reason() != "" || e.Details() != nil {
			t.Errorf("%s: got %v, %q, %v", what, err, e.Reason(), e.Details())
		}
	}
	allowed := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	allowed("one permission", claims.RequirePermissions("notes:write"))
	allowed("every permission", claims.RequirePermissions("notes:read", "notes:write"))
	allowed("no permission asked for", claims.RequirePermissions())
	refused("one of two", claims.RequirePermissions("notes:read", "secret:purge"))
	refused("one of two, the other way round", claims.RequirePermissions("secret:purge", "notes:read"))
	refused("other letters", claims.RequirePermissions("Notes:Read"))
	refused("a prefix", claims.RequirePermissions("notes"))
	refused("an empty name", claims.RequirePermissions(""))
	refused("a role as a permission", claims.RequirePermissions("editor"))

	allowed("one role", claims.RequireAnyRole("editor"))
	allowed("one of two roles", claims.RequireAnyRole("admin", "editor"))
	allowed("one of two roles, the other way round", claims.RequireAnyRole("editor", "admin"))
	refused("no role of two", claims.RequireAnyRole("admin", "owner"))
	refused("other letters", claims.RequireAnyRole("Editor"))
	refused("no role listed", claims.RequireAnyRole())
	refused("a permission as a role", claims.RequireAnyRole("notes:read"))

	if !claims.HasPermission("notes:read") || claims.HasPermission("editor") || !claims.HasRole("editor") || claims.HasRole("notes:read") {
		t.Error("HasPermission or HasRole is wrong")
	}
	none := &Claims{}
	refused("a token with no permissions", none.RequirePermissions("notes:read"))
	refused("a token with no roles", none.RequireAnyRole("editor"))

	// What ClaimsFrom gives without the middleware, when the application does not look at ok.
	missing, ok := ClaimsFrom(t.Context())
	if missing != nil || ok || missing.HasPermission("") || missing.HasRole("") {
		t.Error("a context without claims has some")
	}
	for _, err := range []error{missing.RequirePermissions(), missing.RequirePermissions("notes:read"), missing.RequireAnyRole(), missing.RequireAnyRole("editor")} {
		failed(t, err, ErrToken, CodeMissingToken)
	}
}

// guarded sends a request with these Authorization headers through a handler, and reports
// whether the request reached the end of it.
func guarded(t *testing.T, wrap func(http.Handler) http.Handler, authorization ...string) (answer *httptest.ResponseRecorder, reached bool) {
	t.Helper()
	handler := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		claims, ok := ClaimsFrom(r.Context())
		if !ok || claims == nil {
			t.Error("the handler was called without claims")
			return
		}
		fmt.Fprint(w, claims.Subject)
	}))
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/notes", nil)
	for _, value := range authorization {
		r.Header.Add("Authorization", value)
	}
	answer = httptest.NewRecorder()
	handler.ServeHTTP(answer, r)
	return answer, reached
}

// says checks an error answer to the byte. A challenge belongs to a 401 and to nothing else.
func says(t *testing.T, what string, answer *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	body := fmt.Sprintf(`{"error":{"code":%q,"message":%q}}`, code, message)
	if got := strings.TrimSpace(answer.Body.String()); answer.Code != status || got != body {
		t.Errorf("%s: got %d %s, want %d %s", what, answer.Code, got, status, body)
	}
	header := http.Header{"Content-Type": {"application/json; charset=utf-8"}}
	if status == 401 {
		header.Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	}
	if !maps.EqualFunc(answer.Header(), header, func(a, b []string) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
		t.Errorf("%s: the headers are %v, want %v", what, answer.Header(), header)
	}
}

const notAccepted, notAllowed = "the access token was not accepted", "the token does not allow this"

func TestTheMiddlewareAnswersWithTheRightStatus(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	good := "Bearer " + signed(t, c, RS512, nil, nil)

	// Before the keys are there, a token cannot be judged.
	c.FailJWKS(true)
	answer, reached := guarded(t, verifierOf(t, c).Middleware, good)
	says(t, "an outage", answer, 503, "identity_unavailable", "the identity server's keys are not available")
	if reached {
		t.Error("an outage: the handler was called")
	}
	c.FailJWKS(false)

	answer, reached = guarded(t, v.Middleware, good)
	if answer.Code != 200 || !reached || answer.Body.String() != c.User.ID {
		t.Errorf("a good token: got %d %s", answer.Code, answer.Body)
	}
	for _, refused := range []struct{ what, code, authorization string }{
		{"no scheme", "missing_token", strings.TrimPrefix(good, "Bearer ")},
		{"another scheme", "missing_token", "Basic YTpi"},
		{"an empty header", "missing_token", ""},
		{"no token", "invalid_token", "Bearer x"},
		{"an ID token", "invalid_token", "Bearer " + c.SignIDToken(nil)},
		{"an expired token", "token_expired", "Bearer " + signed(t, c, RS512, nil, map[string]any{"exp": time.Now().Unix() - 1})},
	} {
		answer, reached := guarded(t, v.Middleware, refused.authorization)
		says(t, refused.what, answer, 401, refused.code, notAccepted)
		if reached {
			t.Errorf("%s: the handler was called", refused.what)
		}
	}
	answer, reached = guarded(t, v.Middleware)
	says(t, "no header", answer, 401, "missing_token", notAccepted)
	if reached {
		t.Error("no header: the handler was called")
	}

	// The fake's user is a member and may read notes.
	both := func(inner func(http.Handler) http.Handler) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler { return v.Middleware(inner(next)) }
	}
	for what, wrap := range map[string]func(http.Handler) http.Handler{
		"the permission": v.RequirePermissions("notes:read"), "no permission asked for": v.RequirePermissions(), "one of the roles": v.RequireAnyRole("admin", "member"),
	} {
		if answer, reached := guarded(t, both(wrap), good); answer.Code != 200 || !reached {
			t.Errorf("%s: got %d %s", what, answer.Code, answer.Body)
		}
	}
	for what, wrap := range map[string]func(http.Handler) http.Handler{
		"another permission": v.RequirePermissions("notes:read", "notes:write"), "another role": v.RequireAnyRole("admin"), "no role listed": v.RequireAnyRole(),
	} {
		answer, reached := guarded(t, both(wrap), good)
		says(t, what, answer, 403, "forbidden", notAllowed)
		if reached {
			t.Errorf("%s: the handler was called", what)
		}
	}

	// What the application does with its slices afterwards changes nothing.
	permissions, roles := []string{"notes:write"}, []string{"admin"}
	needsPermission, needsRole := v.RequirePermissions(permissions...), v.RequireAnyRole(roles...)
	permissions[0], roles[0] = "notes:read", "member"
	for what, wrap := range map[string]func(http.Handler) http.Handler{"permissions": needsPermission, "roles": needsRole} {
		if answer, reached := guarded(t, both(wrap), good); answer.Code != 403 || reached {
			t.Errorf("%s: changing the slice changed what is required", what)
		}
	}
}

func TestRequireWithoutTheMiddlewareRefuses(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	good := "Bearer " + signed(t, c, RS512, nil, nil)
	for what, wrap := range map[string]func(http.Handler) http.Handler{
		"a permission": v.RequirePermissions("notes:read"), "no permission": v.RequirePermissions(),
		"a role": v.RequireAnyRole("member"), "no role": v.RequireAnyRole(),
	} {
		answer, reached := guarded(t, wrap, good)
		says(t, what, answer, 401, "missing_token", notAccepted)
		if reached {
			t.Errorf("%s: the handler was called", what)
		}
	}
}

// A service may have a verifier for each application whose tokens it takes. A role in the
// one says nothing about the other.
func TestTheClaimsOfAnotherVerifierDoNotCount(t *testing.T) {
	c := fakechabi.New(t)
	v, other := verifierOf(t, c), verifierOf(t, c)
	good := "Bearer " + signed(t, c, RS512, nil, nil)
	for what, wrap := range map[string]func(http.Handler) http.Handler{
		"a permission": v.RequirePermissions("notes:read"), "no permission": v.RequirePermissions(), "a role": v.RequireAnyRole("member"),
	} {
		if answer, reached := guarded(t, func(next http.Handler) http.Handler { return v.Middleware(wrap(next)) }, good); !reached {
			t.Errorf("%s: its own verifier got %d", what, answer.Code)
		}
		for order, middleware := range map[string]func(http.Handler) http.Handler{
			"another verifier":            other.Middleware,
			"another verifier in between": func(next http.Handler) http.Handler { return v.Middleware(other.Middleware(next)) },
		} {
			answer, reached := guarded(t, func(next http.Handler) http.Handler { return middleware(wrap(next)) }, good)
			says(t, what+", "+order, answer, 401, "missing_token", notAccepted)
			if reached {
				t.Errorf("%s, %s: the handler was called", what, order)
			}
		}
	}
}

func TestTwoAuthorizationHeadersAreRefused(t *testing.T) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	good := "Bearer " + signed(t, c, RS512, nil, nil)
	for what, values := range map[string][]string{
		"none": nil, "the same twice": {good, good}, "another after it": {good, "Basic YTpi"}, "another before it": {"Basic YTpi", good}, "an empty one after it": {good, ""},
	} {
		claims, err := v.Authenticate(t.Context(), http.Header{"Authorization": values})
		e := failed(t, err, ErrToken, CodeMissingToken)
		if claims != nil || e.Status != 401 || e.Reason() != "no bearer token" {
			t.Errorf("%s: got %v because of %q", what, err, e.Reason())
		}
		answer, reached := guarded(t, v.Middleware, values...)
		says(t, what, answer, 401, "missing_token", notAccepted)
		if reached {
			t.Errorf("%s: the handler was called", what)
		}
	}
	if n := c.JWKSFetches(); n != 0 {
		t.Errorf("%d fetches of the key set, want none", n)
	}
	claims, err := v.Authenticate(t.Context(), http.Header{"Authorization": {good}})
	if err != nil || claims.Subject != c.User.ID {
		t.Errorf("one header: %v", err)
	}
}

func TestTheAnswerDoesNotSayWhy(t *testing.T) {
	c := fakechabi.New(t)
	good := signed(t, c, RS512, nil, nil)
	change := func(claim string, value any) string { return signed(t, c, RS512, nil, map[string]any{claim: value}) }
	var seen *Error
	var path string
	v := mustVerifier(t, VerifierConfig{Issuer: c.Issuer, Audience: []string{c.ClientID}, OnError: func(w http.ResponseWriter, r *http.Request, e *Error) {
		seen, path = e, r.URL.Path
		WriteError(w, e)
	}})
	silent := verifierOf(t, c)
	for reason, token := range map[string]string{
		"malformed": "x", "unknown key": signed(t, c, RS512, map[string]any{"kid": "other"}, nil), "signature": good[:strings.LastIndex(good, ".")+1] + strings.Repeat("A", 342),
		"iss": change("iss", "other"), "aud": change("aud", "other"), "token_use": change("token_use", "id"), "sub": change("sub", nil),
	} {
		seen, path = nil, ""
		answer, _ := guarded(t, v.Middleware, "Bearer "+token)
		says(t, reason, answer, 401, "invalid_token", notAccepted)
		if seen == nil || seen.Reason() != reason || path != "/notes" {
			t.Errorf("%s: OnError got %v at %q", reason, seen, path)
			continue
		}
		if token != "x" {
			noMarkerIn(t, seen, token)
		}
		answer, _ = guarded(t, silent.Middleware, "Bearer "+token)
		says(t, reason+", without an OnError", answer, 401, "invalid_token", notAccepted)
	}

	// Every refusal goes the same way.
	guarded(t, v.Middleware)
	if seen.Code != CodeMissingToken || seen.Reason() != "no bearer token" {
		t.Errorf("no header: OnError got %v because of %q", seen, seen.Reason())
	}
	guarded(t, v.RequireAnyRole("member"), "Bearer "+good)
	if seen.Code != CodeMissingToken {
		t.Errorf("without the middleware: OnError got %v", seen)
	}
	guarded(t, func(next http.Handler) http.Handler { return v.Middleware(v.RequirePermissions("admin")(next)) }, "Bearer "+good)
	if !errors.Is(seen, ErrForbidden) {
		t.Errorf("no permission: OnError got %v", seen)
	}
}

func TestWriteErrorKeepsTheRestToItself(t *testing.T) {
	const internal = "an internal error"
	details := map[string]string{"mfa_token": "DETAIL-MARKER"}
	for what, c := range map[string]struct {
		err           error
		status        int
		code, message string
	}{
		"an answer of Chabi":         {apiError(409, CodeEmailTaken, "the email is taken", details), 409, "email_taken", "the email is taken"},
		"a 401 of Chabi":             {mfaRequired(details), 401, "mfa_required", "multi-factor authentication is required"},
		"a wrapped error":            {fmt.Errorf("WRAPPER-MARKER: %w", tokenRefused(CodeInvalidToken, "REASON-MARKER")), 401, "invalid_token", notAccepted},
		"no status":                  {unavailable(CodeUnavailable, "no answer", context.DeadlineExceeded), 502, "unavailable", "no answer"},
		"a signed-out error":         {signedOut(mfaRequired(details)), 401, "signed_out", "the session has ended; sign in again"},
		"a wrapped signed-out error": {fmt.Errorf("WRAPPER-MARKER: %w", signedOut(nil)), 401, "signed_out", "the session has ended; sign in again"},
		"another error":              {errors.New("OTHER-MARKER"), 500, "internal_error", internal},
		"no error":                   {nil, 500, "internal_error", internal},
		"a nil *Error":               {(*Error)(nil), 500, "internal_error", internal},
		// net/http panics for the first two, and the third would say that all is well.
		"a status that is none": {&Error{Status: 42, Code: "x", Message: "m"}, 502, "x", "m"},
		"a negative status":     {&Error{Status: -1, Code: "x", Message: "m"}, 502, "x", "m"},
		"a status of success":   {&Error{Status: 200, Code: "x", Message: "m"}, 502, "x", "m"},
	} {
		answer := httptest.NewRecorder()
		WriteError(answer, c.err)
		says(t, what, answer, c.status, c.code, c.message)
		noMarker(t, what, fmt.Sprint(answer.Header(), answer.Body), "MARKER")
	}

	// A code that an application made up cannot add to the header.
	for _, code := range []string{"", `a", scope="b`, "a\r\nX-Other: b"} {
		answer := httptest.NewRecorder()
		WriteError(answer, &Error{Status: 401, Code: code, Message: "m"})
		var body struct{ Error struct{ Code string } }
		if err := json.Unmarshal(answer.Body.Bytes(), &body); err != nil || body.Error.Code != code {
			t.Errorf("%q: the body is %s (%v)", code, answer.Body, err)
		}
		if got := answer.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Errorf("%q: the challenge is %q", code, got)
		}
	}
}
