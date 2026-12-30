package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/jwt"
)

// Sessions record how they were opened, with Chabi's own method names, and
// tokens minted for them carry amr and auth_time. The values in amr are the
// ones Chabi puts there for each method; nothing here claims more than that.

func TestAMRMapping(t *testing.T) {
	cases := []struct {
		methods []string
		want    []string
	}{
		{nil, nil},
		{[]string{}, nil},
		{[]string{domain.AuthPassword}, []string{"pwd"}},
		{[]string{domain.AuthOPAQUE}, []string{"pwd"}},
		{[]string{domain.AuthExternal}, nil},
		{[]string{domain.AuthRemembered}, nil},
		{[]string{domain.AuthPassword, domain.AuthRemembered}, []string{"pwd"}},
		{[]string{domain.AuthExternal, domain.AuthRemembered}, nil},
		{[]string{domain.AuthTOTP}, []string{"otp", "mfa"}},
		{[]string{domain.AuthPassword, domain.AuthTOTP}, []string{"pwd", "otp", "mfa"}},
		{[]string{domain.AuthExternal, domain.AuthTOTP}, []string{"otp", "mfa"}},
		{[]string{domain.AuthRecovery}, []string{"mfa"}},
		{[]string{domain.AuthPassword, domain.AuthRecovery}, []string{"pwd", "mfa"}},
		{[]string{domain.AuthWebAuthn}, []string{"user", "mfa"}},
		{[]string{domain.AuthOPAQUE, domain.AuthWebAuthn}, []string{"pwd", "user", "mfa"}},
		{[]string{domain.AuthPasskey}, []string{"user", "mfa"}},
		// Unknown names, and names in another case, map to nothing.
		{[]string{"something-new"}, nil},
		{[]string{"PASSWORD", "TOTP", "pwd", "mfa"}, nil},
		{[]string{"something-new", domain.AuthPassword}, []string{"pwd"}},
		// No duplicates, and always the same order.
		{[]string{domain.AuthPassword, domain.AuthOPAQUE, domain.AuthPassword}, []string{"pwd"}},
		{[]string{domain.AuthTOTP, domain.AuthRecovery, domain.AuthWebAuthn, domain.AuthPasskey}, []string{"otp", "user", "mfa"}},
		{[]string{domain.AuthWebAuthn, domain.AuthTOTP, domain.AuthPassword}, []string{"pwd", "otp", "user", "mfa"}},
	}
	for _, c := range cases {
		got := service.AMROf(c.methods)
		if !slices.Equal(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("amrOf(%#v) = %#v, want %#v", c.methods, got, c.want)
		}
	}
}

// amrFlow signs in at the world's application through the authorization
// endpoint, asking for openid, so that one sign-in gives an access token and
// an ID token.
type amrFlow struct {
	w        *world
	req      service.AuthorizeRequest
	verifier string
}

func newAMRFlow(w *world) *amrFlow {
	w.allowRedirects(w.app)
	req, verifier := authRequest(w.app)
	return &amrFlow{w: w, req: req, verifier: verifier}
}

func (f *amrFlow) step(in service.SignInInput, m service.Meta) (*service.Authorization, error) {
	return f.w.Svc.AuthorizeUser(ctx, f.req, in, appOrigin, m)
}

// mfaToken sends the password and returns the mfa_token of the answer.
func (f *amrFlow) mfaToken(email string) string {
	f.w.t.Helper()
	res, err := f.step(service.SignInInput{Email: email, Password: password}, meta)
	return challengeFrom(f.w.t, res == nil, err)
}

// finish sends the last step of the sign-in and redeems the code a little
// later. It returns the tokens and when the sign-in happened.
func (f *amrFlow) finish(in service.SignInInput, m service.Meta) (*service.Tokens, time.Time) {
	f.w.t.Helper()
	signedAt := f.w.Clock.Now()
	res, err := f.step(in, m)
	must(f.w.t, err)
	f.w.Clock.Advance(10 * time.Second)
	tok, _, err := f.w.Svc.ExchangeCode(ctx, f.w.app, res.Code, f.req.RedirectURI, f.verifier, meta)
	must(f.w.t, err)
	return tok, signedAt
}

// payload returns the claims of a signed token as JSON fields.
func payload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a signed token: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	must(t, err)
	var out map[string]any
	must(t, json.Unmarshal(raw, &out))
	return out
}

// wantAMR checks the session behind tok and what is said about it: the
// methods the session stores, and the amr and auth_time of the access token,
// of the ID token (if idToken) and of introspection. A list that maps to
// nothing must leave the amr claim out altogether.
func wantAMR(t *testing.T, w *world, app *domain.Application, tok *service.Tokens, stored, amr []string, authTime time.Time, idToken bool) {
	t.Helper()
	if got := w.session(tok.SessionID).AuthMethods; !slices.Equal(got, stored) {
		t.Errorf("the session stores %q, want %q", got, stored)
	}
	tokens := map[string]string{"access token": tok.AccessToken}
	if idToken {
		if tok.IDToken == "" {
			t.Fatal("no ID token")
		}
		tokens["ID token"] = tok.IDToken
	}
	for what, raw := range tokens {
		c, err := jwt.Verify(raw, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: app.ClientID, Now: w.Clock.Now})
		must(t, err)
		if !slices.Equal(c.AMR, amr) || c.AuthTime != authTime.Unix() {
			t.Errorf("%s: amr %q, auth_time %d; want %q, %d", what, c.AMR, c.AuthTime, amr, authTime.Unix())
		}
		if _, ok := payload(t, raw)["amr"]; ok != (len(amr) > 0) {
			t.Errorf("%s: amr claim present = %v, want %v", what, ok, len(amr) > 0)
		}
	}
	in, err := w.Svc.Introspect(ctx, app, tok.AccessToken)
	must(t, err)
	if !in.Active || !slices.Equal(in.AMR, amr) || in.AuthTime != authTime.Unix() {
		t.Errorf("introspection: %+v; want amr %q, auth_time %d", in, amr, authTime.Unix())
	}
	raw, err := json.Marshal(in)
	must(t, err)
	if strings.Contains(string(raw), `"amr"`) != (len(amr) > 0) {
		t.Errorf("introspection JSON %s: amr present, want %v", raw, len(amr) > 0)
	}
}

// mfaOffStore, once armed, removes the device and turns the user's MFA off as
// a sign-in records the device's use, as a removal and an MFA reset running
// at that moment would.
type mfaOffStore struct {
	store.Store
	armed atomic.Bool
}

func (s *mfaOffStore) TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, ua string) error {
	if s.armed.CompareAndSwap(true, false) {
		if _, err := s.Store.DeleteDevice(ctx, tenantID, userID, id, seen); err != nil {
			return err
		}
		rec, err := s.Store.GetMFA(ctx, tenantID, userID)
		if err != nil {
			return err
		}
		if err := s.Store.DeleteMFA(ctx, rec); err != nil {
			return err
		}
	}
	return s.Store.TouchDevice(ctx, tenantID, userID, id, seen, ip, ua)
}

// R12: amr never says more than Chabi checked in that sign-in. One subtest
// per row of the spec's table (5.2), then the cases around it.
func TestAMRSaysOnlyWhatWasChecked(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		w := newWorld(t, nil)
		u := w.register("ada@example.com")
		f := newAMRFlow(w)
		tok, at := f.finish(service.SignInInput{Email: u.Email, Password: password}, meta)
		wantAMR(t, w, w.app, tok, []string{domain.AuthPassword}, []string{"pwd"}, at, true)
		// A direct sign-in records the same.
		at = w.Clock.Now()
		wantAMR(t, w, w.app, w.login(u.Email), []string{domain.AuthPassword}, []string{"pwd"}, at, false)
	})
	t.Run("opaque", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		u, rec := w.registered("ada@example.com")
		f := newAMRFlow(w.world)
		st, err := w.Svc.OPAQUELoginStart(ctx, w.app, u.Email, ke1, meta)
		must(t, err)
		tok, at := f.finish(service.SignInInput{OPAQUELoginID: st.LoginID, KE3: proof(rec.Record, ke1)}, meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthOPAQUE}, []string{"pwd"}, at, true)
	})
	t.Run("external", func(t *testing.T) {
		w := newSocialSignInWorld(t)
		w.configure(w.tenant.ID, "google", true)
		f := newAMRFlow(w.world)
		st, err := w.Svc.StartExternalAuthorize(ctx, f.req, "google", socialCallback, appOrigin, meta)
		must(t, err)
		code, state := w.consent(st, googleAda)
		tok, at := f.finish(externalInput(state, code), meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthExternal}, nil, at, true)
	})
	t.Run("totp", func(t *testing.T) {
		w := newMFAWorld(t)
		f := newAMRFlow(w.world)
		token := f.mfaToken(w.user.Email)
		tok, at := f.finish(service.SignInInput{MFAToken: token, MFACode: w.code()}, meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPassword, domain.AuthTOTP}, []string{"pwd", "otp", "mfa"}, at, true)
	})
	t.Run("recovery", func(t *testing.T) {
		w := newMFAWorld(t)
		f := newAMRFlow(w.world)
		token := f.mfaToken(w.user.Email)
		tok, at := f.finish(service.SignInInput{MFAToken: token, MFACode: w.recovery[0]}, meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPassword, domain.AuthRecovery}, []string{"pwd", "mfa"}, at, true)
	})
	t.Run("webauthn", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		f := newAMRFlow(w.world)
		token := f.mfaToken(w.user.Email)
		st := w.startLogin(w.app, token)
		tok, at := f.finish(keyInput(token, st, assertion(st, "key-1", 0)), meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPassword, domain.AuthWebAuthn}, []string{"pwd", "user", "mfa"}, at, true)
	})
	t.Run("passkey", func(t *testing.T) {
		w := newPasskeyWorld(t, false)
		pk := w.addPasskey("pk-1")
		f := newAMRFlow(w.world)
		st := w.start()
		tok, at := f.finish(passkeyInput(st, answer(st, pk)), meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPasskey}, []string{"user", "mfa"}, at, true)
	})
	t.Run("remembered", func(t *testing.T) {
		w := newRememberWorld(t)
		f := newAMRFlow(w.world)
		device := w.remember("").Device.Token
		skipped := w.events("user.mfa.skipped")
		tok, at := f.finish(service.SignInInput{Email: w.user.Email, Password: password}, withDevice(device))
		if w.events("user.mfa.skipped") != skipped+1 {
			t.Fatal("the sign-in did not skip the MFA step")
		}
		// It satisfies the tenant's rule, but no second factor was checked.
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPassword, domain.AuthRemembered}, []string{"pwd"}, at, true)
	})

	// Not rows of the table, but the same rule.
	t.Run("remembered_device_gone_and_mfa_off", func(t *testing.T) {
		// The device that let the sign-in skip is removed, and MFA turned
		// off, after the trust check: nothing was skipped in the end.
		st := &mfaOffStore{Store: memory.New()}
		w := newMFAWorldOn(t, st)
		_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
		must(t, err)
		remembered := w.remember("")
		w.Clock.Advance(time.Minute)
		st.armed.Store(true)
		at := w.Clock.Now()
		tok, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(remembered.Device.Token))
		must(t, err)
		if st.armed.Load() || tok.Device == nil || tok.Device.ID == remembered.Device.ID {
			t.Fatalf("the device was not removed in the window (device %+v)", tok.Device)
		}
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthPassword}, []string{"pwd"}, at, false)
	})
	t.Run("external_then_totp", func(t *testing.T) {
		w := newSocialSignInWorld(t, withMFA)
		w.configure(w.tenant.ID, "google", true)
		mw := w.mfaUser()
		f := newAMRFlow(w.world)
		st, err := w.Svc.StartExternalAuthorize(ctx, f.req, "google", socialCallback, appOrigin, meta)
		must(t, err)
		code, state := w.consent(st, googleAda)
		res, err := f.step(externalInput(state, code), meta)
		token := challengeFrom(t, res == nil, err)
		tok, at := f.finish(service.SignInInput{MFAToken: token, MFACode: mw.code()}, meta)
		wantAMR(t, w.world, w.app, tok, []string{domain.AuthExternal, domain.AuthTOTP}, []string{"otp", "mfa"}, at, true)
	})
	t.Run("legacy", func(t *testing.T) {
		w := newWorld(t, nil)
		app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
			RedirectURIs: &[]string{oauthCallback}}, meta)
		must(t, err)
		verifier := []byte("0123456789abcdef0123456789abcdef")
		_, err = w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
			base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
		must(t, err)
		id, challenge, _, err := w.Svc.LegacyChallenge(ctx, app.Application, "ada")
		must(t, err)
		mac := hmac.New(sha256.New, verifier)
		mac.Write(challenge)
		login, err := w.Svc.LegacyVerify(ctx, app.Application, "ada", id, mac.Sum(nil), meta)
		must(t, err)
		at := w.Clock.Now()
		code, err := w.Svc.LegacyAuthorize(ctx, login, service.AuthorizeRequest{ClientID: app.ClientID,
			RedirectURI: oauthCallback, ResponseType: "code"}, meta)
		must(t, err)
		w.Clock.Advance(10 * time.Second)
		tok, _, err := w.Svc.LegacyExchangeCode(ctx, app.Application, code, oauthCallback, meta)
		must(t, err)
		wantAMR(t, w, app.Application, tok, []string{domain.AuthPassword}, []string{"pwd"}, at, false)
	})
	t.Run("session_without_methods", func(t *testing.T) {
		// As every session opened before sessions recorded their methods.
		w := newWorld(t, nil)
		u := w.register("ada@example.com")
		now := w.Clock.Now()
		sess := &domain.Session{ID: security.NewID(), TenantID: w.tenant.ID, UserID: u.ID, ApplicationID: w.app.ID,
			CreatedAt: now.Add(-time.Hour), LastUsedAt: now, ExpiresAt: now.Add(time.Hour)}
		must(t, w.Store.CreateSession(ctx, sess))
		verifier, challenge := pkce()
		code := security.NewToken("chc_")
		must(t, w.Store.CreateAuthorizationCode(ctx, &domain.AuthorizationCode{ID: security.NewID(),
			CodeHash: security.HashToken(code), TenantID: w.tenant.ID, ApplicationID: w.app.ID, UserID: u.ID,
			SessionID: sess.ID, RedirectURI: oauthCallback, CodeChallenge: challenge, Scope: "openid",
			CreatedAt: now, ExpiresAt: now.Add(time.Minute)}))
		tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, meta)
		must(t, err)
		// With no auth time stored, auth_time is when the session was opened.
		wantAMR(t, w, w.app, tok, nil, nil, sess.CreatedAt, true)
	})
	t.Run("client_credentials", func(t *testing.T) {
		w := newWorld(t, nil)
		tok, err := w.Svc.ClientCredentials(ctx, w.app, meta)
		must(t, err)
		claims := payload(t, tok.AccessToken)
		for _, name := range []string{"amr", "auth_time"} {
			if _, ok := claims[name]; ok {
				t.Errorf("a client-credentials token has %s: %v", name, claims)
			}
		}
		in, err := w.Svc.Introspect(ctx, w.app, tok.AccessToken)
		must(t, err)
		raw, err := json.Marshal(in)
		must(t, err)
		if !in.Active || strings.Contains(string(raw), `"amr"`) || strings.Contains(string(raw), `"auth_time"`) {
			t.Errorf("introspection of a client-credentials token: %s", raw)
		}
	})
	t.Run("shared_sign_in", func(t *testing.T) {
		w := newSSOWorld(t)
		at := w.Clock.Now()
		a := w.start(w.user)
		if x := w.shared(a.SSOToken); !slices.Equal(x.AuthMethods, []string{domain.AuthPassword}) {
			t.Fatalf("the shared sign-in stores %q", x.AuthMethods)
		}
		w.Clock.Advance(10 * time.Second)
		wantAMR(t, w.world, w.target, w.redeem(a.Code), []string{domain.AuthPassword}, []string{"pwd"}, at, true)
		// A session opened from it later, with no password, carries the
		// shared sign-in's methods and time.
		w.Clock.Advance(10 * time.Minute)
		b, err := w.use(a.SSOToken)
		must(t, err)
		wantAMR(t, w.world, w.target, w.redeem(b.Code), []string{domain.AuthPassword}, []string{"pwd"}, at, true)
	})
	t.Run("shared_sign_in_with_totp", func(t *testing.T) {
		w := newSSOWorldWith(t, withMFA)
		secret := w.enrolMFA(w.user)
		a, err := w.sso(w.req(), creds(w.user))
		token := challengeFrom(t, a == nil, err)
		at := w.Clock.Now()
		a, err = w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: token, MFACode: totp(secret, w)}})
		must(t, err)
		methods := []string{domain.AuthPassword, domain.AuthTOTP}
		if x := w.shared(a.SSOToken); !slices.Equal(x.AuthMethods, methods) {
			t.Fatalf("the shared sign-in stores %q", x.AuthMethods)
		}
		w.Clock.Advance(10 * time.Second)
		wantAMR(t, w.world, w.target, w.redeem(a.Code), methods, []string{"pwd", "otp", "mfa"}, at, true)
		w.Clock.Advance(10 * time.Minute)
		b, err := w.use(a.SSOToken)
		must(t, err)
		wantAMR(t, w.world, w.target, w.redeem(b.Code), methods, []string{"pwd", "otp", "mfa"}, at, true)
	})
}

// R12: refresh mints tokens from the stored session, so amr and auth_time
// stay those of the sign-in however often and however late it runs.
func TestAMRAndAuthTimeSurviveRefresh(t *testing.T) {
	w := newMFAWorld(t)
	signedAt := w.Clock.Now().Add(time.Minute) // login2FA moves to the next code first
	tok := w.login2FA(t)
	first := w.claims(tok.AccessToken)
	if !slices.Equal(first.AMR, []string{"pwd", "otp", "mfa"}) || first.AuthTime != signedAt.Unix() {
		t.Fatalf("first token: amr %q, auth_time %d; want [pwd otp mfa], %d", first.AMR, first.AuthTime, signedAt.Unix())
	}
	for i := range 2 {
		w.Clock.Advance(10 * time.Minute)
		var err error
		tok, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
		must(t, err)
		c := w.claims(tok.AccessToken)
		if c.IssuedAt != w.Clock.Now().Unix() {
			t.Fatalf("refresh %d: iat %d, want now %d", i+1, c.IssuedAt, w.Clock.Now().Unix())
		}
		if !slices.Equal(c.AMR, first.AMR) || c.AuthTime != first.AuthTime {
			t.Errorf("refresh %d: amr %q, auth_time %d; want %q, %d", i+1, c.AMR, c.AuthTime, first.AMR, first.AuthTime)
		}
	}
	in, err := w.Svc.Introspect(ctx, w.app, tok.AccessToken)
	must(t, err)
	if !slices.Equal(in.AMR, first.AMR) || in.AuthTime != first.AuthTime {
		t.Errorf("introspection after refresh: amr %q, auth_time %d; want %q, %d", in.AMR, in.AuthTime, first.AMR, first.AuthTime)
	}
}
