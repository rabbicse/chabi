package service_test

import (
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// A code from single sign-on needs its PKCE verifier, as a code from a normal
// sign-in does. A wrong one is refused, spends the code and revokes the
// session that the code was for. The shared sign-in and the sessions opened
// from it before stay. Single sign-on is not ready to use.
func TestSSOCodeNeedsItsVerifier(t *testing.T) {
	codes := map[string]func(w *ssoWorld, token string) string{
		"code from a use": func(w *ssoWorld, token string) string {
			a, err := w.use(token)
			must(w.t, err)
			return a.Code
		},
		"code from a sign-in": func(w *ssoWorld, _ string) string { return w.start(w.user).Code },
		"code from a normal sign-in, to compare": func(w *ssoWorld, _ string) string {
			return w.linkedCode(nil, "openid")
		},
	}
	verifiers := map[string]string{"wrong": strings.Repeat("a", len(ssoVerifier)), "missing": ""}
	for name, newCode := range codes {
		for kind, verifier := range verifiers {
			t.Run(name+"/"+kind, func(t *testing.T) {
				w := newSSOWorld(t)
				first := w.start(w.user)
				kept := w.redeem(first.Code)
				before := w.liveTargetSessions()

				code := newCode(w, first.SSOToken)
				if got := w.liveTargetSessions(); got != before+1 {
					t.Fatalf("%d open sessions after the code, want %d", got, before+1)
				}
				tok, _, err := w.Svc.ExchangeCode(ctx, w.target, code, ssoRedirect, verifier, meta)
				wantErr(t, err, domain.ErrInvalidGrant)
				if tok != nil {
					t.Fatal("a refused exchange returned tokens")
				}
				if got := w.liveTargetSessions(); got != before {
					t.Errorf("%d open sessions after the refused exchange, want %d", got, before)
				}
				// The right verifier gets no second chance.
				tok, err = w.exchange(code)
				wantErr(t, err, domain.ErrInvalidGrant)
				if tok != nil {
					t.Fatal("a spent code returned tokens")
				}

				if !w.stillOpen(kept) {
					t.Error("a session opened before was revoked")
				}
				if _, err := w.use(first.SSOToken); err != nil {
					t.Errorf("the shared sign-in stopped working: %v", err)
				}
			})
		}
	}
}
