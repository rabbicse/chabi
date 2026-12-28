package service_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Single sign-on together with token revocation and the audit export. Single
// sign-on is not ready to use.

// Revoking a token of a session opened from a shared sign-in ends that session
// only, as the application's own logout does: the shared sign-in goes on, and
// so do the other sessions opened from it.
func TestSSORevokedTokenEndsOnlyItsSession(t *testing.T) {
	ends := map[string]func(w *ssoWorld, tok *service.Tokens) error{
		"logout": func(w *ssoWorld, tok *service.Tokens) error {
			return w.Svc.Logout(ctx, w.target, tok.RefreshToken, meta)
		},
		"refresh token": func(w *ssoWorld, tok *service.Tokens) error {
			return w.Svc.RevokeToken(ctx, w.target, tok.RefreshToken, "", meta)
		},
		"access token": func(w *ssoWorld, tok *service.Tokens) error {
			return w.Svc.RevokeToken(ctx, w.target, tok.AccessToken, service.HintAccessToken, meta)
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			x := w.shared(a.SSOToken)
			first := w.redeem(a.Code)
			b, err := w.use(a.SSOToken)
			must(t, err)
			second := w.redeem(b.Code)

			// Another application's request changes nothing.
			must(t, w.Svc.RevokeToken(ctx, w.app, first.RefreshToken, "", meta))
			if w.revoked(first.SessionID) {
				t.Fatal("another application revoked the session")
			}

			must(t, end(w, first))
			if !w.revoked(first.SessionID) || w.stillOpen(first) {
				t.Fatal("the session is still open")
			}
			if w.ended(x) || w.revoked(second.SessionID) || w.events("sso.ended") != 0 {
				t.Fatal("ending one session ended the shared sign-in or another session")
			}
			if !w.stillOpen(second) {
				t.Fatal("the other session cannot refresh")
			}
			c, err := w.use(a.SSOToken)
			must(t, err)
			third := w.redeem(c.Code)

			// The shared logout ends what is left. Revoking a token after it
			// is a success that records nothing.
			before := len(w.revocations())
			must(t, w.logout(a.SSOToken))
			if !w.ended(x) || !w.revoked(second.SessionID) || !w.revoked(third.SessionID) {
				t.Fatal("the shared logout left a session open")
			}
			must(t, w.Svc.RevokeToken(ctx, w.target, third.RefreshToken, "", meta))
			if n := len(w.revocations()); n != before {
				t.Fatalf("%d token.revoked events after the shared logout, want %d", n, before)
			}
		})
	}
}

// The export carries every single sign-on event with short, valid metadata of
// known keys, and none of the secrets that the calls used or returned.
func TestSSOEventsInTheAuditExport(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	secrets := map[string]string{"password": password}
	keep := func(a *service.SSOAuthorization) *service.Tokens {
		tok := w.redeem(a.Code)
		secrets["code "+a.Code[:6]], secrets["refresh token "+tok.SessionID], secrets["access token "+tok.SessionID] =
			a.Code, tok.RefreshToken, tok.AccessToken
		if a.SSOToken != "" {
			secrets["sso_token "+tok.SessionID] = a.SSOToken
		}
		return tok
	}
	a := w.start(w.user)
	keep(a)
	b, err := w.use(a.SSOToken)
	must(t, err)
	used := keep(b)
	renewed, err := w.sso(w.req(), again(w.user, a.SSOToken))
	must(t, err)
	keep(renewed)
	must(t, w.Svc.RevokeToken(ctx, w.target, used.RefreshToken, "", meta))
	must(t, w.logout(renewed.SSOToken))
	// A security change by a session that came from a shared sign-in.
	c := w.start(w.user)
	p := w.principal(keep(c))
	must(t, w.Svc.ChangePassword(ctx, p, password, "a new password 123", meta))
	secrets["new password"] = "a new password 123"
	// Settings: the rule, the application's flag and the sign-in app.
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	must(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, false, meta))
	must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
	w.Clock.Advance(time.Minute)

	keys := map[string][]string{
		"sso.started":                    {"client_id", "session_id", "sso_session_id"},
		"sso.used":                       {"client_id", "session_id", "sso_session_id"},
		"sso.renewed":                    {"client_id", "session_id", "sso_session_id"},
		"sso.ended":                      {"incomplete", "reason", "sessions_revoked", "sso_session_id", "sso_sessions_ended"},
		"session.sso_detached":           {"session_id", "sso_session_id"},
		"token.revoked":                  {"session_id", "token_type"},
		"application.sso.updated":        {"sso_enabled"},
		"tenant.sso_application.changed": {"application_id", "previous_application_id", "sessions_revoked", "sso_sessions_ended"},
	}
	seen := map[string]bool{}
	x := w.export(store.AuditFilter{}, "", 1000)
	for i, line := range x.Lines() {
		raw, err := json.Marshal(line)
		must(t, err)
		if len(raw) > 2048 || !json.Valid(raw) {
			t.Errorf("%s: a line of %d bytes, want valid JSON of at most 2048", line.Type, len(raw))
		}
		for what, secret := range secrets {
			if strings.Contains(string(raw), secret) || strings.Contains(string(raw), security.HashToken(secret)) {
				t.Errorf("%s contains the %s or its hash", line.Type, what)
			}
		}
		known, sso := keys[line.Type]
		if !sso {
			continue
		}
		seen[line.Type] = true
		if e := x.Events[i]; e.TenantID != w.tenant.ID || line.TargetID == "" || len(line.Metadata) == 0 {
			t.Errorf("%s lacks its tenant, target or metadata", line.Type)
		}
		for k, v := range line.Metadata {
			if !slices.Contains(known, k) || len(v) > 64 {
				t.Errorf("%s: metadata %q with a value of %d bytes, want a known key and at most 64", line.Type, k, len(v))
			}
		}
	}
	for typ := range keys {
		if !seen[typ] {
			t.Errorf("the export has no %s event", typ)
		}
	}
}
