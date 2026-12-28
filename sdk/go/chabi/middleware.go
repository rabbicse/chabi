package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"
)

// HasPermission reports whether the token carries a permission. Names are compared exactly.
func (c *Claims) HasPermission(permission string) bool {
	return c != nil && slices.Contains(c.Permissions, permission)
}

// HasRole reports whether the token carries a role. Names are compared exactly.
func (c *Claims) HasRole(role string) bool { return c != nil && slices.Contains(c.Roles, role) }

// RequirePermissions gives an ErrForbidden unless the token carries every one of the
// permissions. The error does not name them. With no permission listed, every token will
// do. Nil claims, which is what a request that was not authenticated has, give an ErrToken
// with the code CodeMissingToken whatever is listed.
func (c *Claims) RequirePermissions(permissions ...string) error {
	if c == nil {
		return missingToken()
	}
	for _, permission := range permissions {
		if !c.HasPermission(permission) {
			return forbidden()
		}
	}
	return nil
}

// RequireAnyRole gives an ErrForbidden unless the token carries at least one of the roles,
// and so always when none is listed. Nil claims are as with RequirePermissions.
func (c *Claims) RequireAnyRole(roles ...string) error {
	if c == nil {
		return missingToken()
	}
	if !slices.ContainsFunc(roles, c.HasRole) {
		return forbidden()
	}
	return nil
}

func missingToken() *Error { return tokenRefused(CodeMissingToken, "no bearer token") }

// BearerToken gives the token of an Authorization header's value: the scheme Bearer in any
// letter case, one or more spaces, and a token without white space. Anything else is no
// token. It does not check the token; [Verifier.Verify] does.
func BearerToken(header string) (string, bool) {
	scheme, rest, _ := strings.Cut(header, " ")
	token := strings.TrimLeft(rest, " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsFunc(token, unicode.IsSpace) {
		return "", false
	}
	return token, true
}

// Authenticate is Verify for the headers of a request. Without a bearer token, or with
// more than one Authorization header, the error is an ErrToken with the code
// CodeMissingToken: with two, another program on the way may have looked at the other one.
func (v *Verifier) Authenticate(ctx context.Context, h http.Header) (*Claims, error) {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return nil, missingToken()
	}
	token, ok := BearerToken(values[0])
	if !ok {
		return nil, missingToken()
	}
	return v.Verify(ctx, token)
}

type claimsKey struct{}

// verified is what Middleware puts into a request's context: the claims, and who says so.
type verified struct {
	by     *Verifier
	claims *Claims
}

// ClaimsFrom gives the claims that [Verifier.Middleware] put into a request's context: of
// the innermost one, when the request went through several. ok is false, and the claims are
// nil, when it went through none.
func ClaimsFrom(ctx context.Context) (claims *Claims, ok bool) {
	from, ok := ctx.Value(claimsKey{}).(verified)
	return from.claims, ok
}

// Middleware lets a request through only with an access token that verifies, and makes the
// token's claims available to next through [ClaimsFrom]. It answers any other request
// itself, through VerifierConfig.OnError:
//
//	mux.Handle("GET /notes", v.Middleware(v.RequirePermissions("notes:read")(notes)))
//
// The answer is a 401 for a token that is missing, not accepted or expired, and a 503 when
// Chabi's keys could not be had, because then the token may be a good one.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := v.Authenticate(r.Context(), r.Header)
		if err != nil {
			v.refuse(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, verified{v, claims})))
	})
}

// RequirePermissions lets a request through only when its token carries every one of the
// permissions, and answers 403 otherwise. It goes inside the Middleware of the same
// verifier: a request that did not go through that, or went through the Middleware of
// another verifier after it, gets a 401, whatever it carries.
func (v *Verifier) RequirePermissions(permissions ...string) func(http.Handler) http.Handler {
	permissions = slices.Clone(permissions)
	return v.require(func(c *Claims) error { return c.RequirePermissions(permissions...) })
}

// RequireAnyRole is RequirePermissions for a token that must carry at least one of the
// roles. With no role listed it lets nobody through.
func (v *Verifier) RequireAnyRole(roles ...string) func(http.Handler) http.Handler {
	roles = slices.Clone(roles)
	return v.require(func(c *Claims) error { return c.RequireAnyRole(roles...) })
}

func (v *Verifier) require(check func(*Claims) error) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			from, _ := r.Context().Value(claimsKey{}).(verified)
			if from.by != v { // a role for another application is none for this one
				from.claims = nil // which check refuses
			}
			if err := check(from.claims); err != nil {
				v.refuse(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// refuse answers a request that does not get through.
func (v *Verifier) refuse(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	errors.As(err, &e) // what verification and the checks give always is one
	v.onError(w, r, e)
}

// WriteError answers a request with an error: the JSON {"error":{"code","message"}} and
// the error's status. An ErrSignedOut is a 401, because the user has to sign in again. Any
// other error that has no status, or none that stands for an error, becomes a 502. One that
// is not an [*Error] becomes a 500 with the code CodeInternalError, and its text is not
// written. A 401 also has the header WWW-Authenticate with the code.
//
// Error.Reason and Error.Details are never written. The message is, and for an answer from
// Chabi that is Chabi's text.
func WriteError(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) || e == nil {
		e = &Error{Code: CodeInternalError, Status: http.StatusInternalServerError, Message: "an internal error"}
	}
	status := e.Status
	if e.kind == kindSignedOut {
		status = http.StatusUnauthorized
	} else if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	if status == http.StatusUnauthorized {
		challenge := "Bearer"
		if isCode(e.Code) { // it stands between quotation marks
			challenge += ` error="` + e.Code + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// It fails only when the caller has gone.
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": e.Code, "message": e.Message}})
}
