package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// proofMeta is meta with a new proof made with key.
func (w *world) proofMeta(key *ecdsa.PrivateKey) service.Meta {
	w.t.Helper()
	m := meta
	m.DPoP = w.proofFor(key, "POST", proofURL, "")
	return m
}

func thumbprint(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	jkt, err := jwt.Thumbprint(&key.PublicKey)
	must(t, err)
	return jkt
}

func (w *world) requireDPoP(app *domain.Application, on bool) {
	w.t.Helper()
	a, err := w.Svc.UpdateApplication(ctx, app.TenantID, app.ID, service.ApplicationInput{RequireDPoP: &on}, meta)
	must(w.t, err)
	*app = *a.Application
}

// publicDPoPApp is a public application with the callbacks of authRequest.
func (w *world) publicDPoPApp() *domain.Application {
	w.t.Helper()
	app := w.publicApp(w.tenant.ID, "spa")
	w.allowRedirects(app)
	return app
}

// authCode signs email in at app up to the authorization code.
func (w *world) authCode(app *domain.Application, email string) (code, verifier string) {
	w.t.Helper()
	req, verifier := authRequest(app)
	res, err := w.Svc.AuthorizeWithPassword(ctx, req, email, password, "", meta)
	must(w.t, err)
	return res.Code, verifier
}

// wantBound fails unless tok is bound to key.
func (w *world) wantBound(app *domain.Application, tok *service.Tokens, key *ecdsa.PrivateKey) {
	w.t.Helper()
	c, err := jwt.Verify(tok.AccessToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: app.ClientID, Now: w.Clock.Now})
	must(w.t, err)
	if tok.TokenType != "DPoP" || c.Confirmation == nil || c.Confirmation.JKT != thumbprint(w.t, key) {
		w.t.Fatalf("token_type %q, cnf %+v: not bound to the key", tok.TokenType, c.Confirmation)
	}
}

func (w *world) wantBearer(tok *service.Tokens) {
	w.t.Helper()
	if _, ok := wirePayload(w.t, tok.AccessToken)["cnf"]; ok || tok.TokenType != "Bearer" {
		w.t.Fatalf("token_type %q, cnf present %v: want a bearer token", tok.TokenType, ok)
	}
}

func (w *world) storedRefresh(token string) *domain.RefreshToken {
	w.t.Helper()
	r, err := w.Store.GetRefreshTokenByHash(ctx, security.HashToken(token))
	must(w.t, err)
	return r
}

func wantNoTokens(t *testing.T, tok *service.Tokens, err error, reason string) {
	t.Helper()
	if tok != nil {
		t.Fatalf("got tokens %+v", tok)
	}
	wantReason(t, nil, err, reason)
}

func TestRequireDPoPIsAnApplicationSetting(t *testing.T) {
	w := newWorld(t, nil)
	if w.app.RequireDPoP {
		t.Fatal("require_dpop must be off by default")
	}
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("bound"), RequireDPoP: ptr(true)}, meta)
	must(t, err)
	if !app.RequireDPoP {
		t.Fatal("not set at creation")
	}
	for _, on := range []bool{false, true} {
		w.requireDPoP(app.Application, on)
		got, err := w.Svc.GetApplication(ctx, w.tenant.ID, app.ID)
		must(t, err)
		if got.RequireDPoP != on {
			t.Fatalf("stored %v, want %v", got.RequireDPoP, on)
		}
	}
	// An update that does not name it leaves it.
	got, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, app.ID, service.ApplicationInput{Name: ptr("renamed")}, meta)
	must(t, err)
	if !got.RequireDPoP {
		t.Fatal("an unrelated update turned it off")
	}
}

func TestIssuedTokensAreBoundToTheProofKey(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	key := dpopKey(t)
	w.register("ada@example.com")

	t.Run("login", func(t *testing.T) {
		tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, w.proofMeta(key))
		must(t, err)
		w.wantBound(w.app, tok, key)
	})
	t.Run("code_exchange", func(t *testing.T) {
		code, verifier := w.authCode(w.app, "ada@example.com")
		tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, w.proofMeta(key))
		must(t, err)
		w.wantBound(w.app, tok, key)
	})
	t.Run("refresh", func(t *testing.T) {
		first := w.login("ada@example.com")
		tok, err := w.Svc.Refresh(ctx, w.app, first.RefreshToken, w.proofMeta(key))
		must(t, err)
		w.wantBound(w.app, tok, key)
	})
	t.Run("client_credentials", func(t *testing.T) {
		tok, err := w.Svc.ClientCredentials(ctx, w.app, w.proofMeta(key))
		must(t, err)
		w.wantBound(w.app, tok, key)
		if tok.RefreshToken != "" {
			t.Fatal("client credentials has no refresh token")
		}
	})
}

func TestBearerBehaviourIsUnchanged(t *testing.T) {
	empty := meta
	empty.DPoP = service.NewDPoP(nil, "POST", "x", false)
	for name, m := range map[string]service.Meta{"no object": meta, "no value": empty} {
		t.Run(name, func(t *testing.T) {
			w, st := proofWorld(t)
			w.tenant, w.app, w.secret = w.newTenant("acme")
			w.allowRedirects(w.app)
			w.register("ada@example.com")

			userClaims := []string{"amr", "aud", "auth_time", "client_id", "email", "exp", "iat", "iss", "jti", "nbf", "sid", "sub", "tid", "token_use"}
			check := func(tok *service.Tokens, claims []string, event string, keys ...string) {
				t.Helper()
				w.wantBearer(tok)
				if got := members(wirePayload(t, tok.AccessToken)); !slices.Equal(got, claims) {
					t.Fatalf("claims %v, want %v", got, claims)
				}
				if tok.RefreshToken != "" && w.storedRefresh(tok.RefreshToken).DPoPJKT != "" {
					t.Fatal("a bearer refresh token is bound")
				}
				ev := w.auditEvents(w.tenant.ID, event)
				if len(ev) == 0 {
					t.Fatalf("no %s event", event)
				}
				got := []string{}
				for k := range ev[0].Metadata {
					got = append(got, k)
				}
				slices.Sort(got)
				if !slices.Equal(got, keys) || (len(keys) == 0 && ev[0].Metadata != nil) {
					t.Fatalf("%s metadata %v, want %v", event, ev[0].Metadata, keys)
				}
			}

			tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, m)
			must(t, err)
			check(tok, userClaims, "user.login.succeeded", "client_id", "session_id")
			code, verifier := w.authCode(w.app, "ada@example.com")
			exchanged, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, m)
			must(t, err)
			check(exchanged, userClaims, "token.code_exchanged", "session_id")
			refreshed, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, m)
			must(t, err)
			check(refreshed, userClaims, "token.refreshed", "session_id")
			machine, err := w.Svc.ClientCredentials(ctx, w.app, m)
			must(t, err)
			check(machine, []string{"aud", "client_id", "exp", "iat", "iss", "jti", "nbf", "sub", "tid", "token_use"}, "token.client_credentials")
			if n := st.calls.Load(); n != 0 {
				t.Fatalf("%d proof records without a proof", n)
			}
		})
	}
	t.Run("stray_header", func(t *testing.T) {
		w, st, ada := accessWorld(t)
		T := w.login("ada@example.com").AccessToken
		for _, proof := range []string{"garbage", "", w.apiProof(dpopKey(t), "GET", apiURL, T)} {
			p, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(false, proof))
			must(t, err)
			if p.UserID != ada.ID {
				t.Fatalf("got %+v", p)
			}
		}
		if n := st.calls.Load(); n != 0 {
			t.Fatalf("%d proof records asked for", n)
		}
	})
}

// issuingPath is one way to get an access token. run makes what the last step
// needs and takes that step with the Meta of mk.
type issuingPath struct {
	name string
	// setup returns the world, the application, and the step.
	setup func(t *testing.T) (*world, *domain.Application, func(mk func() service.Meta) (*service.Tokens, error))
}

// firstStep is the password step of a two-step sign-in, with a proof, and
// returns the token for the second.
func (w *world) firstStep(app *domain.Application, email string, want error) string {
	w.t.Helper()
	tok, _, err := w.Svc.Login(ctx, app, email, password, w.proofMeta(dpopKey(w.t)))
	if want == domain.ErrMFAEnrollmentRequired {
		return enrollmentFrom(w.t, tok == nil, err)
	}
	return challengeFrom(w.t, tok == nil, err)
}

func issuingPaths() []issuingPath {
	type step = func(mk func() service.Meta) (*service.Tokens, error)
	drop := func(tok *service.Tokens, _ *service.UserView, err error) (*service.Tokens, error) { return tok, err }
	drop2 := func(tok *service.Tokens, _ string, err error) (*service.Tokens, error) { return tok, err }
	return []issuingPath{
		{"login", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, nil)
			w.register("ada@example.com")
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				return drop(w.Svc.Login(ctx, w.app, "ada@example.com", password, mk()))
			}
		}},
		{"mfa_code", func(t *testing.T) (*world, *domain.Application, step) {
			w := newMFAWorld(t)
			return w.world, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				w.Clock.Advance(time.Minute)
				token := w.firstStep(w.app, w.user.Email, domain.ErrMFARequired)
				return drop(w.Svc.LoginMFA(ctx, w.app, token, w.code(), mk()))
			}
		}},
		{"mfa_security_key", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWebAuthnWorld(t)
			w.addKey("key", "key-1")
			count := uint32(0)
			return w.world, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				count++
				token := w.firstStep(w.app, w.user.Email, domain.ErrMFARequired)
				st := w.startLogin(w.app, token)
				return drop(w.Svc.LoginSecondStep(ctx, w.app, keyInput(token, st, assertion(st, "key-1", count)), mk()))
			}
		}},
		{"mfa_enrolment", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, withMFA)
			u := w.register("ada@example.com")
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			var token string
			var secret []byte
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				if token == "" {
					token = w.firstStep(w.app, u.Email, domain.ErrMFAEnrollmentRequired)
					secret = w.enrolSetup(w.app, token)
				}
				return drop(w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), mk()))
			}
		}},
		{"passkey", func(t *testing.T) (*world, *domain.Application, step) {
			w := newPasskeyWorld(t, false)
			pk := w.addPasskey("pk-1")
			var st *service.PasskeyStart
			return w.world, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				// The same challenge each time, until it is spent.
				if st == nil {
					st = w.start()
				}
				return drop(w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, answer(st, pk), mk()))
			}
		}},
		{"social", func(t *testing.T) (*world, *domain.Application, step) {
			w := newSocialSignInWorld(t)
			w.configure(w.tenant.ID, "google", true)
			var code, state string
			return w.world, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				if state == "" {
					code, state = w.consent(w.start(w.app, "google"), googleAda)
				}
				return drop(w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, mk()))
			}
		}},
		{"opaque", func(t *testing.T) (*world, *domain.Application, step) {
			w := newOPAQUEWorld(t)
			_, rec := w.registered("ada@example.com")
			var st *service.OPAQUEStart
			return w.world, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				if st == nil {
					st = w.start("ada@example.com")
				}
				return drop(w.Svc.OPAQUELoginFinish(ctx, w.app, st.LoginID, proof(rec.Record, ke1), mk()))
			}
		}},
		{"code_exchange", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, nil)
			w.allowRedirects(w.app)
			w.register("ada@example.com")
			var code, verifier string
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				if code == "" {
					code, verifier = w.authCode(w.app, "ada@example.com")
				}
				return drop2(w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, mk()))
			}
		}},
		{"legacy_exchange", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, nil)
			w.allowRedirects(w.app)
			verifier := []byte("0123456789abcdef0123456789abcdef")
			_, err := w.Svc.LegacyRegister(ctx, w.app, "ada", "ada@example.com",
				base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
			must(t, err)
			var code string
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				if code == "" {
					id, challenge, _, err := w.Svc.LegacyChallenge(ctx, w.app, "ada")
					must(t, err)
					mac := hmac.New(sha256.New, verifier)
					mac.Write(challenge)
					login, err := w.Svc.LegacyVerify(ctx, w.app, "ada", id, mac.Sum(nil), meta)
					must(t, err)
					code, err = w.Svc.LegacyAuthorize(ctx, login, service.AuthorizeRequest{ClientID: w.app.ClientID,
						RedirectURI: oauthCallback, ResponseType: "code"}, meta)
					must(t, err)
				}
				return drop2(w.Svc.LegacyExchangeCode(ctx, w.app, code, oauthCallback, mk()))
			}
		}},
		{"refresh", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, nil)
			w.register("ada@example.com")
			first := w.login("ada@example.com")
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				return w.Svc.Refresh(ctx, w.app, first.RefreshToken, mk())
			}
		}},
		{"client_credentials", func(t *testing.T) (*world, *domain.Application, step) {
			w := newWorld(t, nil)
			return w, w.app, func(mk func() service.Meta) (*service.Tokens, error) {
				return w.Svc.ClientCredentials(ctx, w.app, mk())
			}
		}},
	}
}

// Without a proof no path mints a token, and the refusal spends nothing: the
// same code, token, challenge or state then works with a proof.
func TestRequireDPoPCoversEveryIssuingPath(t *testing.T) {
	for _, p := range issuingPaths() {
		t.Run(p.name, func(t *testing.T) {
			w, app, step := p.setup(t)
			w.requireDPoP(app, true)
			none := func() service.Meta { return meta }
			tok, err := step(none)
			wantNoTokens(t, tok, err, "missing")
			bad := func() service.Meta {
				m := meta
				m.DPoP = oneProof("nonsense")
				return m
			}
			tok, err = step(bad)
			wantNoTokens(t, tok, err, "malformed")
			key := dpopKey(t)
			tok, err = step(func() service.Meta { return w.proofMeta(key) })
			must(t, err)
			w.wantBound(app, tok, key)
		})
	}
}

// badProofs are requests that carry a proof that must not be accepted.
func (w *world) badProofs() map[string]struct {
	reason string
	meta   func() service.Meta
} {
	w.t.Helper()
	with := func(d *service.DPoP) service.Meta {
		m := meta
		m.DPoP = d
		return m
	}
	key := dpopKey(w.t)
	return map[string]struct {
		reason string
		meta   func() service.Meta
	}{
		"wrong url": {"url", func() service.Meta {
			return with(oneProof(w.rawProof(key, rand.Text(), "POST", "https://id.test/other", 0)))
		}},
		"stale": {"time", func() service.Meta {
			return with(oneProof(w.rawProof(key, rand.Text(), "POST", proofURL, -61*time.Second)))
		}},
		"replayed": {"replayed", func() service.Meta {
			raw := w.rawProof(key, rand.Text(), "POST", proofURL, 0)
			_, err := w.Svc.ProofForTest(ctx, oneProof(raw))
			must(w.t, err)
			return with(oneProof(raw))
		}},
		"empty value": {"malformed", func() service.Meta { return with(oneProof("")) }},
	}
}

// A proof is optional at this application, and a bad one is still an error:
// never a bearer token.
func TestBadProofIsNeverDowngradedToBearer(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	w.register("ada@example.com")
	code, verifier := w.authCode(w.app, "ada@example.com")
	refresh := w.login("ada@example.com").RefreshToken
	for name, bad := range w.badProofs() {
		t.Run(name, func(t *testing.T) {
			tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			tok, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			tok, err = w.Svc.Refresh(ctx, w.app, refresh, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			tok, err = w.Svc.ClientCredentials(ctx, w.app, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
		})
	}
}

func TestBadProofSpendsNothing(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	u := w.register("ada@example.com")
	for name, bad := range w.badProofs() {
		t.Run("login/"+name, func(t *testing.T) {
			tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			if n := w.sessionsOf(u.ID); n != 0 {
				t.Fatalf("%d sessions opened", n)
			}
			if w.events("user.login.succeeded") != 0 {
				t.Fatal("the sign-in was audited")
			}
		})
	}
	for name, bad := range w.badProofs() {
		t.Run("exchange/"+name, func(t *testing.T) {
			code, verifier := w.authCode(w.app, "ada@example.com")
			tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			key := dpopKey(t)
			tok, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, w.proofMeta(key))
			must(t, err)
			w.wantBound(w.app, tok, key)
		})
		t.Run("refresh/"+name, func(t *testing.T) {
			first := w.login("ada@example.com")
			tok, err := w.Svc.Refresh(ctx, w.app, first.RefreshToken, bad.meta())
			wantNoTokens(t, tok, err, bad.reason)
			if w.storedRefresh(first.RefreshToken).UsedAt != nil {
				t.Fatal("the refresh token was spent")
			}
			_, err = w.Svc.Refresh(ctx, w.app, first.RefreshToken, meta)
			must(t, err)
		})
	}
}

// A code or refresh token that is no good here must not make Chabi store
// anything, however good the proof: anyone can sign one.
func TestJunkGrantWritesNoProofRecord(t *testing.T) {
	w, st := proofWorld(t)
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	other := w.publicDPoPApp()
	w.register("ada@example.com")
	key := dpopKey(t)

	_, _, err := w.Svc.ExchangeCode(ctx, w.app, "chc_junk", oauthCallback, strings.Repeat("v", 43), w.proofMeta(key))
	wantErr(t, err, domain.ErrInvalidGrant)
	_, _, err = w.Svc.LegacyExchangeCode(ctx, w.app, "chc_junk", oauthCallback, w.proofMeta(key))
	wantErr(t, err, domain.ErrInvalidGrant)
	_, err = w.Svc.Refresh(ctx, w.app, "chr_junk", w.proofMeta(key))
	wantErr(t, err, domain.ErrInvalidRefreshToken)

	for name, spoil := range map[string]func(code, verifier string) (*domain.Application, string, string){
		"another application": func(_, v string) (*domain.Application, string, string) { return other, oauthCallback, v },
		"wrong redirect":      func(_, v string) (*domain.Application, string, string) { return w.app, socialCallback, v },
		"wrong verifier": func(_, _ string) (*domain.Application, string, string) {
			return w.app, oauthCallback, strings.Repeat("w", 43)
		},
	} {
		code, verifier := w.authCode(w.app, "ada@example.com")
		app, redirect, v := spoil(code, verifier)
		_, _, err = w.Svc.ExchangeCode(ctx, app, code, redirect, v, w.proofMeta(key))
		if !errors.Is(err, domain.ErrInvalidGrant) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	code, verifier := w.authCode(w.app, "ada@example.com")
	w.Clock.Advance(service.AuthorizationCodeTTL)
	_, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, w.proofMeta(key))
	wantErr(t, err, domain.ErrInvalidGrant)

	first := w.login("ada@example.com")
	_, err = w.Svc.Refresh(ctx, other, first.RefreshToken, w.proofMeta(key))
	wantErr(t, err, domain.ErrInvalidRefreshToken)

	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records written for grants that are no good", n)
	}
}

// unreadable fails the reads that come before a code or token is spent.
type unreadable struct {
	store.Store
	err      error
	consumed int
}

func (u *unreadable) GetRefreshTokenByHash(context.Context, string) (*domain.RefreshToken, error) {
	return nil, u.err
}

func (u *unreadable) GetAuthorizationCode(context.Context, string) (*domain.AuthorizationCode, error) {
	return nil, u.err
}

func (u *unreadable) ConsumeRefreshToken(ctx context.Context, hash string, at time.Time) (*domain.RefreshToken, bool, error) {
	u.consumed++
	return u.Store.ConsumeRefreshToken(ctx, hash, at)
}

func (u *unreadable) ConsumeAuthorizationCode(ctx context.Context, hash string, at time.Time) (*domain.AuthorizationCode, bool, error) {
	u.consumed++
	return u.Store.ConsumeAuthorizationCode(ctx, hash, at)
}

// What cannot be read might be bound, or about to be recorded against a
// replayed proof, so it is not spent.
func TestUnreadableGrantIsNotSpent(t *testing.T) {
	st := &unreadable{Store: memory.New(), err: errors.New("down")}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	_, err := w.Svc.Refresh(ctx, w.app, "chr_x", meta)
	wantErr(t, err, st.err)
	_, _, err = w.Svc.ExchangeCode(ctx, w.app, "chc_x", oauthCallback, "v", w.proofMeta(dpopKey(t)))
	wantErr(t, err, st.err)
	if st.consumed != 0 {
		t.Fatalf("%d grants spent", st.consumed)
	}
}

func TestPublicRefreshTokenIsBoundToItsKey(t *testing.T) {
	w := newWorld(t, nil)
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	keyA, keyB := dpopKey(t), dpopKey(t)
	first, _, err := w.Svc.Login(ctx, app, u.Email, password, w.proofMeta(keyA))
	must(t, err)
	if got := w.storedRefresh(first.RefreshToken).DPoPJKT; got != thumbprint(t, keyA) {
		t.Fatalf("stored binding %q", got)
	}

	unspent := func() {
		t.Helper()
		if w.storedRefresh(first.RefreshToken).UsedAt != nil {
			t.Fatal("the refused refresh spent the token")
		}
	}
	tok, err := w.Svc.Refresh(ctx, app, first.RefreshToken, meta)
	wantNoTokens(t, tok, err, "missing")
	unspent()
	tok, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(keyB))
	wantNoTokens(t, tok, err, "key_mismatch")
	unspent()

	token := first.RefreshToken
	for range 3 {
		w.Clock.Advance(time.Minute)
		tok, err := w.Svc.Refresh(ctx, app, token, w.proofMeta(keyA))
		must(t, err)
		w.wantBound(app, tok, keyA)
		if got := w.storedRefresh(tok.RefreshToken).DPoPJKT; got != thumbprint(t, keyA) {
			t.Fatalf("stored binding %q after rotation", got)
		}
		token = tok.RefreshToken
	}
}

func TestRefreshBindingIsNeverDropped(t *testing.T) {
	w := newWorld(t, nil)
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	key := dpopKey(t)
	first, _, err := w.Svc.Login(ctx, app, u.Email, password, meta)
	must(t, err)

	refresh := func(token string, m service.Meta, bound bool) string {
		t.Helper()
		tok, err := w.Svc.Refresh(ctx, app, token, m)
		must(t, err)
		want := ""
		if bound {
			want = thumbprint(t, key)
		}
		if got := w.storedRefresh(tok.RefreshToken).DPoPJKT; got != want {
			t.Fatalf("stored binding %q, want %q", got, want)
		}
		return tok.RefreshToken
	}
	token := refresh(first.RefreshToken, meta, false)
	token = refresh(token, w.proofMeta(key), true)
	tok, err := w.Svc.Refresh(ctx, app, token, meta)
	wantNoTokens(t, tok, err, "missing")
	refresh(token, w.proofMeta(key), true)
}

func TestConfidentialRefreshMayChangeKeys(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	keyA, keyB := dpopKey(t), dpopKey(t)
	first, _, err := w.Svc.Login(ctx, w.app, u.Email, password, w.proofMeta(keyA))
	must(t, err)
	if got := w.storedRefresh(first.RefreshToken).DPoPJKT; got != "" {
		t.Fatalf("a confidential application's refresh token is bound to %q", got)
	}
	second, err := w.Svc.Refresh(ctx, w.app, first.RefreshToken, w.proofMeta(keyB))
	must(t, err)
	w.wantBound(w.app, second, keyB)
	third, err := w.Svc.Refresh(ctx, w.app, second.RefreshToken, meta)
	must(t, err)
	w.wantBearer(third)
	w.requireDPoP(w.app, true)
	tok, err := w.Svc.Refresh(ctx, w.app, third.RefreshToken, meta)
	wantNoTokens(t, tok, err, "missing")
}

// refusedProofs are requests that an application with require_dpop refuses:
// no proof, a stale one and a malformed one, and another key's for a bound
// token.
func (w *world) refusedProofs(key *ecdsa.PrivateKey) map[string]struct {
	reason string
	meta   func() service.Meta
} {
	w.t.Helper()
	with := func(raw string) service.Meta {
		m := meta
		m.DPoP = oneProof(raw)
		return m
	}
	return map[string]struct {
		reason string
		meta   func() service.Meta
	}{
		"no proof": {"missing", func() service.Meta { return meta }},
		"stale": {"time", func() service.Meta {
			return with(w.rawProof(key, rand.Text(), "POST", proofURL, -61*time.Second))
		}},
		"malformed": {"malformed", func() service.Meta { return with("nonsense") }},
	}
}

// A used refresh token means it leaked: whatever the proof, the session ends.
// Otherwise a thief who redeemed it first, and bound the chain to their own
// key, would keep the session when the owner comes back without a good proof.
func TestRefreshReuseStillRevokesWithAnyProof(t *testing.T) {
	w := newWorld(t, nil)
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	key, other := dpopKey(t), dpopKey(t)
	metas := map[string]func() service.Meta{
		"valid":       func() service.Meta { return w.proofMeta(key) },
		"another key": func() service.Meta { return w.proofMeta(other) },
	}
	for name, bad := range w.refusedProofs(key) {
		metas[name] = bad.meta
	}
	reuses := 0
	for _, required := range []bool{false, true} {
		for name, m := range metas {
			t.Run(fmt.Sprintf("require_dpop %v/%s", required, name), func(t *testing.T) {
				w.requireDPoP(app, false)
				first, _, err := w.Svc.Login(ctx, app, u.Email, password, meta)
				must(t, err)
				// The thief redeems it first and binds the chain.
				_, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(other))
				must(t, err)
				w.requireDPoP(app, required)
				_, err = w.Svc.Refresh(ctx, app, first.RefreshToken, m())
				wantErr(t, err, domain.ErrRefreshTokenReused)
				sess, err := w.Store.GetSession(ctx, first.SessionID)
				must(t, err)
				if sess.Active(w.Clock.Now()) {
					t.Fatal("the session was not revoked")
				}
				reuses++
				if n := w.events("token.reuse_detected"); n != reuses {
					t.Fatalf("%d reuse events, want %d", n, reuses)
				}
			})
		}
	}
}

// A token that is still good is not spent by a request whose proof is refused.
func TestRefusedProofLeavesTheRefreshTokenUnspent(t *testing.T) {
	w := newWorld(t, nil)
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	key := dpopKey(t)
	first, _, err := w.Svc.Login(ctx, app, u.Email, password, w.proofMeta(key))
	must(t, err)
	w.requireDPoP(app, true)
	for name, bad := range w.refusedProofs(key) {
		tok, err := w.Svc.Refresh(ctx, app, first.RefreshToken, bad.meta())
		if tok != nil || !errors.Is(err, domain.ErrInvalidDPoPProof) {
			t.Fatalf("%s: %v", name, err)
		}
		wantReason(t, nil, err, bad.reason)
		if w.storedRefresh(first.RefreshToken).UsedAt != nil {
			t.Fatalf("%s: the token was spent", name)
		}
	}
	_, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(key))
	must(t, err)
}

// The key is compared before the proof is recorded: a proof by another key
// writes nothing, and spends neither itself nor the token.
func TestRefreshWithAnotherKeyWritesNoProofRecord(t *testing.T) {
	w, st := proofWorld(t)
	w.tenant, w.app, w.secret = w.newTenant("acme")
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	key, other := dpopKey(t), dpopKey(t)
	first, _, err := w.Svc.Login(ctx, app, u.Email, password, w.proofMeta(key))
	must(t, err)

	st.calls.Store(0)
	tok, err := w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(other))
	wantNoTokens(t, tok, err, "key_mismatch")
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records asked for by a proof of another key", n)
	}
	if w.storedRefresh(first.RefreshToken).UsedAt != nil {
		t.Fatal("the token was spent")
	}
	tok, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(key))
	must(t, err)
	w.wantBound(app, tok, key)
	if n := st.calls.Load(); n != 1 {
		t.Fatalf("%d proof records asked for by the right key, want 1", n)
	}
}

// A used authorization code revokes its session whatever the proof, and the
// answer does not say that the code exists.
func TestCodeReuseStillRevokesWithABadProof(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	w.register("ada@example.com")
	other := w.publicDPoPApp()
	key := dpopKey(t)
	reuses := 0
	for _, required := range []bool{false, true} {
		for name, bad := range w.refusedProofs(key) {
			if !required && bad.reason == "missing" {
				continue // no proof and none needed: plain reuse
			}
			t.Run(fmt.Sprintf("require_dpop %v/%s", required, name), func(t *testing.T) {
				w.requireDPoP(w.app, false)
				code, verifier := w.authCode(w.app, "ada@example.com")
				tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, meta)
				must(t, err)
				w.requireDPoP(w.app, required)

				// An unknown code gets the same answer.
				_, _, unknown := w.Svc.ExchangeCode(ctx, w.app, "chc_unknown", oauthCallback, verifier, bad.meta())
				wantReason(t, nil, unknown, bad.reason)
				// So does another application's, and it is left alone.
				w.requireDPoP(other, required)
				_, _, foreign := w.Svc.ExchangeCode(ctx, other, code, oauthCallback, verifier, bad.meta())
				wantReason(t, nil, foreign, bad.reason)
				sess, err := w.Store.GetSession(ctx, tok.SessionID)
				must(t, err)
				if !sess.Active(w.Clock.Now()) {
					t.Fatal("another application revoked the session")
				}

				_, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bad.meta())
				wantReason(t, nil, err, bad.reason)
				sess, err = w.Store.GetSession(ctx, tok.SessionID)
				must(t, err)
				if sess.Active(w.Clock.Now()) {
					t.Fatal("the session was not revoked")
				}
				reuses++
				if n := w.events("code.reuse_detected"); n != reuses {
					t.Fatalf("%d reuse events, want %d", n, reuses)
				}
			})
		}
	}

	// A code that is still good is not spent.
	w.requireDPoP(w.app, true)
	w.requireDPoP(w.app, false)
	code, verifier := w.authCode(w.app, "ada@example.com")
	w.requireDPoP(w.app, true)
	for _, bad := range w.refusedProofs(key) {
		_, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bad.meta())
		wantReason(t, nil, err, bad.reason)
	}
	_, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, w.proofMeta(key))
	must(t, err)
}

// With a junk proof the answer must not depend on the password, and the
// attempt must leave the account as it was.
func TestBadProofTellsNothingAboutThePassword(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong password here", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	before, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	for _, required := range []bool{false, true} {
		w.requireDPoP(w.app, required)
		for name, bad := range w.refusedProofs(dpopKey(t)) {
			if !required && bad.reason == "missing" {
				continue
			}
			var answers []string
			for _, pw := range []string{password, "wrong password here"} {
				tok, _, err := w.Svc.Login(ctx, w.app, u.Email, pw, bad.meta())
				wantNoTokens(t, tok, err, bad.reason)
				answers = append(answers, err.Error())
			}
			if answers[0] != answers[1] {
				t.Fatalf("%s: %v", name, answers)
			}
		}
	}
	after, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	if after.FailedLogins != before.FailedLogins || after.LastLoginAt != nil {
		t.Fatalf("failed logins %d (was %d), last sign-in %v", after.FailedLogins, before.FailedLogins, after.LastLoginAt)
	}
	if n := w.events("user.login.failed"); n != 1 {
		t.Fatalf("%d failed sign-ins audited, want the first one only", n)
	}
}

// The other first steps that mint tokens refuse a bad proof before they look
// at what they were given.
func TestBadProofIsRefusedBeforeAnyFirstStep(t *testing.T) {
	bad := func() service.Meta {
		m := meta
		m.DPoP = oneProof("nonsense")
		return m
	}
	t.Run("opaque", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		_, rec := w.registered("ada@example.com")
		st := w.start("ada@example.com")
		for _, ke3 := range [][]byte{proof(rec.Record, ke1), wrongKE3} {
			tok, _, err := w.Svc.OPAQUELoginFinish(ctx, w.app, st.LoginID, ke3, bad())
			wantNoTokens(t, tok, err, "malformed")
		}
		w.signInLater(st, proof(rec.Record, ke1))
	})
	t.Run("social", func(t *testing.T) {
		w := newSocialSignInWorld(t)
		w.configure(w.tenant.ID, "google", true)
		code, state := w.consent(w.start(w.app, "google"), googleAda)
		for _, c := range []string{code, "wrong"} {
			tok, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, c, bad())
			wantNoTokens(t, tok, err, "malformed")
		}
		_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
		must(t, err)
	})
	t.Run("passkey", func(t *testing.T) {
		w := newPasskeyWorld(t, false)
		pk := w.addPasskey("pk-1")
		st := w.start()
		for _, answer := range [][]byte{answer(st, pk), []byte("{}")} {
			tok, _, err := w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, answer, bad())
			wantNoTokens(t, tok, err, "malformed")
		}
		_, _, err := w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, answer(st, pk), meta)
		must(t, err)
	})
	// A feature that is off says so, whatever the proof.
	t.Run("off", func(t *testing.T) {
		w := newWorld(t, nil)
		_, _, err := w.Svc.OPAQUELoginFinish(ctx, w.app, "x", []byte("x"), bad())
		wantErr(t, err, domain.ErrNotFound)
		_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", "x", "x", bad())
		wantErr(t, err, domain.ErrNotFound)
		_, _, err = w.Svc.FinishPasskeyLogin(ctx, w.app, "x", []byte("x"), bad())
		wantErr(t, err, domain.ErrNotFound)
	})
}

func (w *opaqueWorld) signInLater(st *service.OPAQUEStart, ke3 []byte) {
	w.t.Helper()
	_, _, err := w.finish(st, ke3)
	must(w.t, err)
}

// Only signIn finds that a proof was used before, so a second step has been
// spent by then: the sign-in starts again. It is audited.
func TestReplayedProofSpendsTheSecondStep(t *testing.T) {
	w := newMFAWorld(t)
	raw := w.rawProof(dpopKey(t), "one", "POST", proofURL, 0)
	_, err := w.Svc.ProofForTest(ctx, oneProof(raw))
	must(t, err)
	token, code := w.challenge(), w.code()
	sessions := w.sessions()
	m := meta
	m.DPoP = oneProof(raw)
	tok, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, m)
	wantNoTokens(t, tok, err, "replayed")
	if w.sessions() != sessions {
		t.Fatal("a session was opened")
	}
	if got := w.failures0("user.login.failed"); got != "dpop_proof" {
		t.Fatalf("audited reason %q", got)
	}
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, code, meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
}

// failures0 is the reason of the newest event of typ.
func (w *world) failures0(typ string) string {
	w.t.Helper()
	ev := w.auditEvents(w.tenant.ID, typ)
	if len(ev) == 0 {
		w.t.Fatalf("no %s event", typ)
	}
	return ev[0].Metadata["reason"]
}

// A proof that cannot be recorded mints nothing.
func TestProofStoreFailureMintsNothing(t *testing.T) {
	w, st := proofWorld(t)
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	u := w.register("ada@example.com")
	code, verifier := w.authCode(w.app, "ada@example.com")
	refresh := w.login("ada@example.com").RefreshToken
	sessions := w.sessionsOf(u.ID)
	st.err = errors.New("down")
	key := dpopKey(t)
	for name, mint := range map[string]func() (*service.Tokens, error){
		"login": func() (*service.Tokens, error) {
			tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, w.proofMeta(key))
			return tok, err
		},
		"code": func() (*service.Tokens, error) {
			tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, w.proofMeta(key))
			return tok, err
		},
		"refresh": func() (*service.Tokens, error) { return w.Svc.Refresh(ctx, w.app, refresh, w.proofMeta(key)) },
		"client credentials": func() (*service.Tokens, error) {
			return w.Svc.ClientCredentials(ctx, w.app, w.proofMeta(key))
		},
	} {
		tok, err := mint()
		if tok != nil || !errors.Is(err, st.err) {
			t.Fatalf("%s: got %v, %v", name, tok, err)
		}
	}
	if w.sessionsOf(u.ID) != sessions {
		t.Fatal("a session was opened")
	}
	st.err = nil
	_, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, meta)
	must(t, err)
	_, err = w.Svc.Refresh(ctx, w.app, refresh, meta)
	must(t, err)
}

// unfound hides refresh tokens from the read that comes before spending one.
type unfound struct {
	store.Store
	on bool
}

func (u *unfound) GetRefreshTokenByHash(ctx context.Context, hash string) (*domain.RefreshToken, error) {
	if u.on {
		return nil, domain.ErrNotFound
	}
	return u.Store.GetRefreshTokenByHash(ctx, hash)
}

// The binding of the spent token is checked again when the tokens are minted,
// so it holds even if the check before spending did not see the token.
func TestBindingIsCheckedAgainAtMinting(t *testing.T) {
	st := &unfound{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	app := w.publicDPoPApp()
	u := w.register("ada@example.com")
	for reason, m := range map[string]func() service.Meta{
		"missing":      func() service.Meta { return meta },
		"key_mismatch": func() service.Meta { return w.proofMeta(dpopKey(t)) },
	} {
		first, _, err := w.Svc.Login(ctx, app, u.Email, password, w.proofMeta(dpopKey(t)))
		must(t, err)
		st.on = true
		tok, err := w.Svc.Refresh(ctx, app, first.RefreshToken, m())
		st.on = false
		wantNoTokens(t, tok, err, reason)
	}
}

// A create's fingerprint does not change with a field it did not send, so a
// key used before the upgrade still replays.
func TestRequireDPoPNotSentKeepsTheFingerprint(t *testing.T) {
	spy := &reserveSpy{Store: memory.New()}
	env := testutil.NewEnv(t, spy, nil)
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, meta)
	must(t, err)
	_, _, err = env.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("web")}, keyed("k"))
	must(t, err)
	// ApplicationInput as it was before require_dpop.
	before := struct {
		Name, Type                      *string
		RedirectURIs, AllowedOrigins    *[]string
		AccessTokenTTL, RefreshTokenTTL *int64
		Status, WebAuthnRPID            *string
		WebAuthnOrigins                 *[]string
		TrackDevices                    *bool
	}{Name: ptr("web")}
	b, err := json.Marshal(before)
	must(t, err)
	sum := sha256.Sum256(b)
	if len(spy.recs) != 1 || spy.recs[0].Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("the fingerprint changed: %+v", spy.recs)
	}
}

func TestGrantErrorKeepsTheProofError(t *testing.T) {
	w := newWorld(t, nil)
	_, err := w.Svc.ProofForTest(ctx, oneProof("nonsense"))
	got := service.GrantError(err)
	wantReason(t, nil, got, "malformed")
	wantErr(t, service.GrantError(domain.ErrInvalidRefreshToken), domain.ErrInvalidGrant)
}

func TestProofIsNeverAudited(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	w.register("ada@example.com")
	key := dpopKey(t)
	var secrets []string
	bound := func() service.Meta {
		jti := "jti-" + rand.Text()
		raw := w.rawProof(key, jti, "POST", proofURL, 0)
		secrets = append(secrets, raw, jti)
		secrets = append(secrets, strings.Split(raw, ".")...)
		m := meta
		m.DPoP = oneProof(raw)
		return m
	}
	tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, bound())
	must(t, err)
	code, verifier := w.authCode(w.app, "ada@example.com")
	_, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bound())
	must(t, err)
	_, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, bound())
	must(t, err)
	_, err = w.Svc.ClientCredentials(ctx, w.app, bound())
	must(t, err)

	for _, typ := range []string{"user.login.succeeded", "token.code_exchanged", "token.refreshed", "token.client_credentials"} {
		found := false
		for _, e := range w.auditEvents(w.tenant.ID, typ) {
			found = found || e.Metadata["dpop_jkt"] == thumbprint(t, key)
		}
		if !found {
			t.Fatalf("%s does not name the key", typ)
		}
	}
	all := w.auditEvents(w.tenant.ID, "")
	for _, e := range all {
		text := strings.Join([]string{e.ActorID, e.TargetID, e.IP, e.UserAgent, e.RequestID}, " ")
		for k, v := range e.Metadata {
			text += " " + k + " " + v
		}
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Fatalf("%s holds part of the proof", e.Type)
			}
		}
	}
	if len(all) < 4 {
		t.Fatalf("only %d events read", len(all))
	}
}
