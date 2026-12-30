package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// revocations lists the token.revoked events of the given tenants.
func (w *world) revocations(tenantIDs ...string) []*domain.AuditEvent {
	w.t.Helper()
	if len(tenantIDs) == 0 {
		tenantIDs = []string{w.tenant.ID}
	}
	var out []*domain.AuditEvent
	for _, id := range tenantIDs {
		list, _, err := w.Store.ListAuditEvents(ctx, id, store.AuditFilter{Type: "token.revoked"}, store.Page{Limit: 100})
		must(w.t, err)
		out = append(out, list...)
	}
	return out
}

// sessionLive reports whether the session has not been revoked, read from
// the store so that it also works for an expired access token.
func (w *world) sessionLive(id string) bool {
	w.t.Helper()
	sess, err := w.Store.GetSession(ctx, id)
	must(w.t, err)
	return sess.RevokedAt == nil
}

// otherApp creates a second confidential application in the tenant.
func (w *world) otherApp(tenantID string) *domain.Application {
	w.t.Helper()
	app, _, err := w.Svc.CreateApplication(ctx, tenantID, service.ApplicationInput{Name: ptr("mobile")}, meta)
	must(w.t, err)
	return app.Application
}

// wantSessionEnded checks everything rules R3 and R4 promise about the
// session behind tokens a, and that the session behind b lives.
func wantSessionEnded(t *testing.T, w *world, a, b *service.Tokens) {
	t.Helper()
	if _, err := w.Svc.Refresh(ctx, w.app, a.RefreshToken, meta); err == nil {
		t.Fatal("the refresh token works after revocation")
	}
	_, err := w.Svc.Authenticate(ctx, a.AccessToken)
	wantErr(t, err, domain.ErrInvalidToken)
	in, err := w.Svc.Introspect(ctx, w.app, a.AccessToken)
	must(t, err)
	if in.Active {
		t.Fatal("introspection calls the access token active after revocation")
	}
	if _, err := w.Svc.Authenticate(ctx, b.AccessToken); err != nil {
		t.Fatalf("revoking one session ended another: %v", err)
	}
	if _, err := w.Svc.Refresh(ctx, w.app, b.RefreshToken, meta); err != nil {
		t.Fatalf("revoking one session ended another's refresh chain: %v", err)
	}
}

func TestRevokeRefreshTokenEndsTheSession(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	a, b := w.login("ada@example.com"), w.login("ada@example.com")

	must(t, w.Svc.RevokeToken(ctx, w.app, a.RefreshToken, "", meta))
	wantSessionEnded(t, w, a, b)

	must(t, w.Svc.RevokeToken(ctx, w.app, a.RefreshToken, "", meta)) // again: success, nothing new
	if n := w.events("token.revoked"); n != 1 {
		t.Fatalf("got %d token.revoked events, want 1", n)
	}

	t.Run("a rotated refresh token", func(t *testing.T) {
		old := w.login("ada@example.com")
		fresh, err := w.Svc.Refresh(ctx, w.app, old.RefreshToken, meta)
		must(t, err)
		must(t, w.Svc.RevokeToken(ctx, w.app, old.RefreshToken, "", meta))
		if w.sessionLive(old.SessionID) {
			t.Fatal("a used refresh token of the chain did not end the session")
		}
		if _, err := w.Svc.Refresh(ctx, w.app, fresh.RefreshToken, meta); err == nil {
			t.Fatal("the newest refresh token works after revocation")
		}
		_, err = w.Svc.Authenticate(ctx, fresh.AccessToken)
		wantErr(t, err, domain.ErrInvalidToken)
	})
}

func TestRevokeAccessTokenEndsTheSession(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	a, b := w.login("ada@example.com"), w.login("ada@example.com")

	must(t, w.Svc.RevokeToken(ctx, w.app, a.AccessToken, "", meta))
	wantSessionEnded(t, w, a, b)

	must(t, w.Svc.RevokeToken(ctx, w.app, a.AccessToken, "", meta)) // again: success, nothing new
	if n := w.events("token.revoked"); n != 1 {
		t.Fatalf("got %d token.revoked events, want 1", n)
	}
}

func TestRevokeIsBoundToTheApplication(t *testing.T) {
	kinds := map[string]func(*service.Tokens) string{
		"refresh_token": func(tok *service.Tokens) string { return tok.RefreshToken },
		"access_token":  func(tok *service.Tokens) string { return tok.AccessToken },
	}
	for kind, pick := range kinds {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, nil)
			w.register("ada@example.com")
			a := w.login("ada@example.com")
			foreign, foreignApp, _ := w.newTenant("globex")
			callers := map[string]*domain.Application{
				"other_application_same_tenant": w.otherApp(w.tenant.ID),
				"application_of_another_tenant": foreignApp,
			}
			for name, caller := range callers {
				t.Run(name, func(t *testing.T) {
					for _, hint := range []string{"", "refresh_token", "access_token"} {
						if err := w.Svc.RevokeToken(ctx, caller, pick(a), hint, meta); err != nil {
							t.Fatalf("hint %q: got %v, want success", hint, err)
						}
					}
					if _, err := w.Svc.Authenticate(ctx, a.AccessToken); err != nil {
						t.Fatalf("another application ended the session: %v", err)
					}
					if n := len(w.revocations(w.tenant.ID, foreign.ID)); n != 0 {
						t.Fatalf("got %d token.revoked events, want 0", n)
					}
				})
			}
		})
	}
}

func TestRevokeUnknownTokenChangesNothing(t *testing.T) {
	// Each case returns the token to revoke and the session that must live.
	type setup func(t *testing.T, w *world, a *service.Tokens) (token string)
	sign := func(w *world, a *service.Tokens, mod func(*jwt.Claims)) string {
		c := *w.claims(a.AccessToken)
		mod(&c)
		s, err := w.Svc.Keys().Signer(jwt.DefaultAlgorithm).Sign(c)
		must(w.t, err)
		return s
	}
	cases := map[string]setup{
		"never_issued": func(*testing.T, *world, *service.Tokens) string { return "chr_never-issued" },
		"one_letter":   func(*testing.T, *world, *service.Tokens) string { return "x" },
		"three_parts":  func(*testing.T, *world, *service.Tokens) string { return "a.b.c" },
		"another_key": func(t *testing.T, w *world, a *service.Tokens) string {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			must(t, err)
			s, err := jwt.Signer{Key: k, KeyID: w.Svc.Keys().ActiveKeyID(), Algorithm: jwt.RS256}.Sign(*w.claims(a.AccessToken))
			must(t, err)
			return s
		},
		"another_issuer": func(t *testing.T, w *world, a *service.Tokens) string {
			return sign(w, a, func(c *jwt.Claims) { c.Issuer = "https://evil.test" })
		},
		"expired": func(t *testing.T, w *world, a *service.Tokens) string {
			w.Clock.Advance(time.Duration(w.app.AccessTokenTTL)*time.Second + time.Minute)
			return a.AccessToken
		},
		"id_token": func(t *testing.T, w *world, a *service.Tokens) string {
			return sign(w, a, func(c *jwt.Claims) { c.TokenUse = jwt.UseID })
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.register("ada@example.com")
			a := w.login("ada@example.com")
			token := mk(t, w, a)
			for _, hint := range []string{"", "refresh_token", "access_token"} {
				if err := w.Svc.RevokeToken(ctx, w.app, token, hint, meta); err != nil {
					t.Fatalf("hint %q: got %v, want success", hint, err)
				}
			}
			if !w.sessionLive(a.SessionID) {
				t.Fatal("the session was revoked")
			}
			if n := w.events("token.revoked"); n != 0 {
				t.Fatalf("got %d token.revoked events, want 0", n)
			}
		})
	}

	// A token that verifies and names this application, but whose sid is a
	// session of someone or something else, revokes nothing.
	t.Run("sid_of_another_session", func(t *testing.T) {
		w := newWorld(t, nil)
		w.register("ada@example.com")
		w.register("bob@example.com")
		a := w.login("ada@example.com")
		bob := w.login("bob@example.com")
		mobile := w.otherApp(w.tenant.ID)
		viaMobile, _, err := w.Svc.Login(ctx, mobile, "ada@example.com", password, meta)
		must(t, err)
		sessions := map[string]string{
			"another_user":        bob.SessionID,
			"another_application": viaMobile.SessionID,
			"no_such_session":     "nope",
		}
		for name, sid := range sessions {
			token := sign(w, a, func(c *jwt.Claims) { c.SessionID = sid })
			if err := w.Svc.RevokeToken(ctx, w.app, token, "", meta); err != nil {
				t.Fatalf("%s: got %v, want success", name, err)
			}
		}
		for name, sid := range map[string]string{"ada": a.SessionID, "bob": bob.SessionID, "mobile": viaMobile.SessionID} {
			if !w.sessionLive(sid) {
				t.Fatalf("the session of %s was revoked", name)
			}
		}
		if n := w.events("token.revoked"); n != 0 {
			t.Fatalf("got %d token.revoked events, want 0", n)
		}
	})

	t.Run("no_token", func(t *testing.T) {
		w := newWorld(t, nil)
		err := w.Svc.RevokeToken(ctx, w.app, "", "", meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" || de.Kind != domain.KindInvalid {
			t.Fatalf("got %v, want invalid_request", err)
		}
	})
}

func TestRevokeHintOnlyOrdersTheLookup(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	cases := []struct {
		name, hint string
		pick       func(*service.Tokens) string
	}{
		{"refresh token called an access token", service.HintAccessToken, func(tok *service.Tokens) string { return tok.RefreshToken }},
		{"access token called a refresh token", "refresh_token", func(tok *service.Tokens) string { return tok.AccessToken }},
		{"refresh token with an unknown hint", "banana", func(tok *service.Tokens) string { return tok.RefreshToken }},
		{"access token with an unknown hint", "banana", func(tok *service.Tokens) string { return tok.AccessToken }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tok := w.login("ada@example.com")
			must(t, w.Svc.RevokeToken(ctx, w.app, c.pick(tok), c.hint, meta))
			if w.sessionLive(tok.SessionID) {
				t.Fatalf("hint %q kept the token from being revoked", c.hint)
			}
		})
	}

	t.Run("a correct hint does not make a foreign token revocable", func(t *testing.T) {
		tok := w.login("ada@example.com")
		before := w.events("token.revoked")
		other := w.otherApp(w.tenant.ID)
		must(t, w.Svc.RevokeToken(ctx, other, tok.RefreshToken, "refresh_token", meta))
		must(t, w.Svc.RevokeToken(ctx, other, tok.AccessToken, service.HintAccessToken, meta))
		if !w.sessionLive(tok.SessionID) {
			t.Fatal("another application revoked the session by naming the token type")
		}
		if n := w.events("token.revoked"); n != before {
			t.Fatalf("got %d token.revoked events, want %d", n, before)
		}
	})
}

func TestRevokeRefusesClientCredentialsTokens(t *testing.T) {
	w := newWorld(t, nil)
	tok, err := w.Svc.ClientCredentials(ctx, w.app, meta)
	must(t, err)
	stillActive := func(t *testing.T) {
		t.Helper()
		in, err := w.Svc.Introspect(ctx, w.app, tok.AccessToken)
		must(t, err)
		if !in.Active {
			t.Fatal("the client-credentials token is no longer active")
		}
	}

	for _, hint := range []string{"", "refresh_token", service.HintAccessToken} {
		err := w.Svc.RevokeToken(ctx, w.app, tok.AccessToken, hint, meta)
		wantErr(t, err, domain.ErrUnsupportedTokenType)
		var de *domain.Error
		if !errors.As(err, &de) || de.Kind != domain.KindInvalid {
			t.Fatalf("hint %q: got %v, want kind invalid", hint, err)
		}
	}
	stillActive(t)

	// A token that names this application but another tenant (possible only
	// when cross-wired) is not described either.
	t.Run("tenant_of_the_token_differs", func(t *testing.T) {
		c := *w.claims(tok.AccessToken)
		c.TenantID = "another-tenant"
		crossed, err := w.Svc.Keys().Signer(jwt.DefaultAlgorithm).Sign(c)
		must(t, err)
		must(t, w.Svc.RevokeToken(ctx, w.app, crossed, service.HintAccessToken, meta))
	})

	// Nobody but the token's own application learns that it is one.
	t.Run("another_application", func(t *testing.T) {
		foreign, foreignApp, _ := w.newTenant("globex")
		callers := map[string]*domain.Application{
			"same tenant":    w.otherApp(w.tenant.ID),
			"another tenant": foreignApp,
		}
		for name, caller := range callers {
			for _, hint := range []string{"", service.HintAccessToken} {
				if err := w.Svc.RevokeToken(ctx, caller, tok.AccessToken, hint, meta); err != nil {
					t.Fatalf("%s, hint %q: got %v, want success", name, hint, err)
				}
			}
			stillActive(t)
		}
		if n := len(w.revocations(w.tenant.ID, foreign.ID)); n != 0 {
			t.Fatalf("got %d token.revoked events, want 0", n)
		}
	})
}

func TestRevokeIsAudited(t *testing.T) {
	kinds := map[string]func(*service.Tokens) string{
		"refresh_token": func(tok *service.Tokens) string { return tok.RefreshToken },
		"access_token":  func(tok *service.Tokens) string { return tok.AccessToken },
	}
	for kind, pick := range kinds {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, nil)
			u := w.register("ada@example.com")
			tok := w.login("ada@example.com")
			// The caller's meta names someone else; the application is the actor.
			m := meta
			m.ActorType, m.ActorID = "user", "someone"
			must(t, w.Svc.RevokeToken(ctx, w.app, pick(tok), "", m))

			events := w.revocations()
			if len(events) != 1 {
				t.Fatalf("got %d token.revoked events, want 1", len(events))
			}
			e := events[0]
			if e.ActorType != "application" || e.ActorID != w.app.ClientID || e.TargetID != u.ID || e.TenantID != w.tenant.ID {
				t.Fatalf("unexpected event %+v", e)
			}
			want := map[string]string{"session_id": tok.SessionID, "token_type": kind}
			if !reflect.DeepEqual(e.Metadata, want) {
				t.Fatalf("got metadata %v, want %v", e.Metadata, want)
			}
			if e.IP != meta.IP || e.RequestID != meta.RequestID {
				t.Fatalf("the event lost the request's address or ID: %+v", e)
			}

			raw, err := json.Marshal(e)
			must(t, err)
			secrets := map[string]string{
				"refresh token":      tok.RefreshToken,
				"refresh token hash": security.HashToken(tok.RefreshToken),
				"access token":       tok.AccessToken,
				"access token hash":  security.HashToken(tok.AccessToken),
				"jti":                w.claims(tok.AccessToken).ID,
			}
			for name, secret := range secrets {
				if secret == "" {
					t.Fatalf("no %s to look for", name)
				}
				if strings.Contains(string(raw), secret) {
					t.Fatalf("the audit event contains the %s", name)
				}
			}
		})
	}
}

// revokeFailStore answers RevokeSession with err and leaves the session as
// it was, which is what a caller sees when the row is deleted, or the
// database fails, between reading the session and revoking it.
type revokeFailStore struct {
	store.Store
	err error
}

func (s *revokeFailStore) RevokeSession(context.Context, string, time.Time) error {
	return s.err
}

// newRevokeFailWorld is a world whose store fails RevokeSession with
// *failure, which the test sets once the sign-in is done.
func newRevokeFailWorld(t *testing.T) (*world, *revokeFailStore) {
	t.Helper()
	f := &revokeFailStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, f, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, f
}

var revokeTokenKinds = map[string]func(*service.Tokens) string{
	"refresh_token": func(tok *service.Tokens) string { return tok.RefreshToken },
	"access_token":  func(tok *service.Tokens) string { return tok.AccessToken },
}

// The session can be deleted between the read and the update. That is the
// same as a session that was already gone: success, nothing revoked and
// nothing audited.
func TestRevokeSessionGoneDuringRevocationIsSuccess(t *testing.T) {
	for kind, pick := range revokeTokenKinds {
		t.Run(kind, func(t *testing.T) {
			w, f := newRevokeFailWorld(t)
			w.register("ada@example.com")
			tok := w.login("ada@example.com")
			f.err = domain.ErrNotFound

			if err := w.Svc.RevokeToken(ctx, w.app, pick(tok), "", meta); err != nil {
				t.Fatalf("got %v, want success for a session that vanished", err)
			}
			if n := len(w.revocations()); n != 0 {
				t.Fatalf("got %d token.revoked events for a revocation that revoked nothing, want 0", n)
			}
		})
	}
}

// Any other store failure is not success: the caller must not believe a
// session ended when it did not. It is returned as it is, which every
// transport reports as internal_error, and nothing is audited.
func TestRevokeStoreFailureIsNotSuccess(t *testing.T) {
	for kind, pick := range revokeTokenKinds {
		t.Run(kind, func(t *testing.T) {
			w, f := newRevokeFailWorld(t)
			w.register("ada@example.com")
			tok := w.login("ada@example.com")
			boom := errors.New("database is down")
			f.err = boom

			err := w.Svc.RevokeToken(ctx, w.app, pick(tok), "", meta)
			wantErr(t, err, boom)
			var de *domain.Error
			if errors.As(err, &de) {
				t.Fatalf("the store failure became the client error %v", de)
			}
			if !w.sessionLive(tok.SessionID) {
				t.Fatal("the session was revoked although the store refused")
			}
			if n := len(w.revocations()); n != 0 {
				t.Fatalf("got %d token.revoked events for a failed revocation, want 0", n)
			}
		})
	}
}
