package service_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// addPasskey registers a passkey for the world's user and returns what the
// authenticator keeps of it.
func (w *passkeyWorld) addPasskey(credID string) fidotest.Passkey {
	w.t.Helper()
	r := w.begin()
	pk := passkey(w.t, r, credID)
	_, err := w.confirm(r, "key "+credID, pk)
	must(w.t, err)
	return pk
}

func (w *passkeyWorld) start() *service.PasskeyStart {
	w.t.Helper()
	st, err := w.Svc.BeginPasskeyLogin(ctx, w.app, meta)
	must(w.t, err)
	return st
}

// answer is what the browser sends for start when the user picks pk.
func answer(st *service.PasskeyStart, pk fidotest.Passkey, mods ...func(*fidotest.Passkey)) []byte {
	pk.Challenge = st.PublicKey.Challenge
	for _, mod := range mods {
		mod(&pk)
	}
	return pk.Assertion()
}

func (w *passkeyWorld) finish(st *service.PasskeyStart, pk fidotest.Passkey, mods ...func(*fidotest.Passkey)) (*service.Tokens, *service.UserView, error) {
	return w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, answer(st, pk, mods...), meta)
}

// signIn runs the whole ceremony.
func (w *passkeyWorld) signIn(pk fidotest.Passkey, mods ...func(*fidotest.Passkey)) (*service.Tokens, *service.UserView, error) {
	return w.finish(w.start(), pk, mods...)
}

func noUV(p *fidotest.Passkey) { p.NoUV = true }

func (w *passkeyWorld) loginFailures() []string {
	var out []string
	for _, e := range w.audits("user.passkey.login_failed") {
		out = append(out, e.Metadata["reason"])
	}
	return out
}

func (w *passkeyWorld) wantFailure(err error, reason string) {
	w.t.Helper()
	wantErr(w.t, err, domain.ErrInvalidPasskey)
	got := w.audits("user.passkey.login_failed")
	if len(got) == 0 || got[0].Metadata["reason"] != reason {
		w.t.Fatalf("audited reasons %v, want %q", w.loginFailures(), reason)
	}
}

func (w *passkeyWorld) freshUser() *domain.User {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	return u
}

func TestPasskeySignIn(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	w.Clock.Advance(time.Hour)
	pk.SignCount = 7
	tok, u, err := w.signIn(pk)
	must(t, err)
	if tok == nil || tok.AccessToken == "" || u.ID != w.user.ID {
		t.Fatalf("got %+v, %+v", tok, u)
	}
	evs := w.audits("user.login.succeeded")
	if len(evs) == 0 || evs[0].Metadata["method"] != "passkey" {
		t.Fatalf("audit %+v, want method passkey", evs)
	}
	k, err := w.Store.GetPasskeyByCredential(ctx, w.tenant.ID, rpID, pk.CredID)
	must(t, err)
	if k.SignCount != 7 || k.LastUsedAt == nil || !k.LastUsedAt.Equal(w.Clock.Now()) {
		t.Fatalf("stored passkey %+v", k)
	}
	if got := w.freshUser(); got.LastLoginAt == nil || !got.LastLoginAt.Equal(w.Clock.Now()) {
		t.Fatalf("LastLoginAt %v", got.LastLoginAt)
	}
}

func TestPasskeySignInOptions(t *testing.T) {
	w := newPasskeyWorld(t, false)
	w.addPasskey("pk-1")
	before := w.freshUser()
	st := w.start()
	b, err := json.Marshal(st.PublicKey)
	must(t, err)
	for _, want := range []string{`"allowCredentials":[]`, `"userVerification":"required"`, `"rpId":"example.com"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("options %s lack %s", b, want)
		}
	}
	if st.ExpiresIn != 300 || st.ChallengeID == "" || st.PublicKey.Challenge == "" {
		t.Fatalf("got %+v", st)
	}
	after := w.freshUser()
	if after.FailedLogins != before.FailedLogins || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("the start changed the user")
	}
}

func TestPasskeySignInRequiresUV(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	_, _, err := w.signIn(pk, noUV)
	w.wantFailure(err, "not_verified")
	w.Clock.Advance(time.Minute)
	_, _, err = w.signIn(pk)
	must(t, err)
}

func TestPasskeySignInSkipsTOTP(t *testing.T) {
	w := newPasskeyWorld(t, true)
	pk := w.addPasskey("pk-1")
	w.Clock.Advance(time.Minute)
	tok, _, err := w.signIn(pk)
	must(t, err)
	if tok == nil {
		t.Fatal("no tokens")
	}
	_, _, err = w.signIn(pk, noUV)
	wantErr(t, err, domain.ErrInvalidPasskey)
	if errors.Is(err, domain.ErrMFARequired) {
		t.Fatal("mfa_required")
	}
}

func TestPasskeyWrongUserHandle(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	for _, h := range [][]byte{security.RandomBytes(32), []byte(w.user.ID)} {
		_, _, err := w.signIn(pk, func(p *fidotest.Passkey) { p.UserHandle = h })
		w.wantFailure(err, "bad_response")
	}
}

func TestPasskeyWithoutUserHandle(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	_, _, err := w.signIn(pk, func(p *fidotest.Passkey) { p.UserHandle = nil })
	must(t, err)
}

func TestPasskeyOtherTenantRefused(t *testing.T) {
	a := newPasskeyWorld(t, false)
	// A second tenant, on the same service, with the same RP ID.
	b := &passkeyWorld{webauthnWorld: &webauthnWorld{&mfaWorld{world: &world{Env: a.Env, t: t}}}, counting: a.counting}
	b.tenant, b.app, b.world.secret = b.newTenant("globex")
	b.setRP(b.app, rpID, rpOrigin)
	b.user = b.register("bob@example.com")
	b.p = b.principal(b.login("bob@example.com"))
	pkB := b.addPasskey("pk-b")

	// B's passkey answers A's challenge, at A's application.
	st := a.start()
	_, _, err := a.Svc.FinishPasskeyLogin(ctx, a.app, st.ChallengeID, answer(st, pkB), meta)
	a.wantFailure(err, "unknown_credential")
	// And a challenge of A is refused at B's application.
	st = a.start()
	_, _, err = a.Svc.FinishPasskeyLogin(ctx, b.app, st.ChallengeID, answer(st, pkB), meta)
	wantErr(t, err, domain.ErrInvalidPasskey)
	if got := b.audits("user.passkey.login_failed"); len(got) != 1 || got[0].Metadata["reason"] != "challenge_invalid" {
		t.Fatalf("audits %+v", got)
	}
}

func TestPasskeyChallengeRules(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	w.setRP(other.Application, rpID, rpOrigin)

	cases := map[string]func() (string, []byte){
		"used": func() (string, []byte) {
			st := w.start()
			_, _, err := w.finish(st, pk)
			must(t, err)
			w.Clock.Advance(time.Minute)
			return st.ChallengeID, answer(st, pk)
		},
		"expired": func() (string, []byte) {
			st := w.start()
			w.Clock.Advance(6 * time.Minute)
			return st.ChallengeID, answer(st, pk)
		},
		"other application": func() (string, []byte) {
			st, err := w.Svc.BeginPasskeyLogin(ctx, other.Application, meta)
			must(t, err)
			return st.ChallengeID, answer(st, pk)
		},
		"mfa login challenge": func() (string, []byte) {
			st := w.start()
			id := security.NewToken("wal_")
			must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
				ID: security.HashToken(id), TenantID: w.tenant.ID, UserID: w.user.ID, ApplicationID: w.app.ID,
				MFAID: "x", Kind: domain.WebAuthnLogin, Challenge: []byte("c"), ExpiresAt: w.Clock.Now().Add(time.Minute)}))
			return id, answer(st, pk)
		},
		"registration id": func() (string, []byte) {
			st := w.start()
			r := w.begin()
			return r.RegistrationID, answer(st, pk)
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			id, resp := mk()
			before := len(w.audits("user.passkey.login_failed"))
			_, _, err := w.Svc.FinishPasskeyLogin(ctx, w.app, id, resp, meta)
			wantErr(t, err, domain.ErrInvalidPasskey)
			got := w.audits("user.passkey.login_failed")
			if len(got) != before+1 || got[0].Metadata["reason"] != "challenge_invalid" {
				t.Fatalf("audited %v", w.loginFailures())
			}
			w.Clock.Advance(time.Minute)
		})
	}
}

func TestPasskeySignCount(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	five := func(p *fidotest.Passkey) { p.SignCount = 5 }
	_, _, err := w.signIn(pk, five)
	must(t, err)
	_, _, err = w.signIn(pk, five)
	w.wantFailure(err, "clone_suspected")
	if len(w.audits("user.passkey.clone_suspected")) != 1 {
		t.Fatal("no clone_suspected audit")
	}
	// A counter that goes up again is fine.
	_, _, err = w.signIn(pk, func(p *fidotest.Passkey) { p.SignCount = 6 })
	must(t, err)

	// A counter that is always zero is not a clone.
	z := newPasskeyWorld(t, false)
	zk := z.addPasskey("pk-0")
	for range 2 {
		_, _, err = z.signIn(zk)
		must(t, err)
	}
}

func TestPasskeyBackupFlags(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1") // BE and BS are both set
	_, _, err := w.signIn(pk, func(p *fidotest.Passkey) { p.BackupEligible = false; p.BackupState = false })
	w.wantFailure(err, "bad_response")

	// BS may change while BE stays: here true to false and back.
	_, _, err = w.signIn(pk, func(p *fidotest.Passkey) { p.BackupState = false })
	must(t, err)
	if w.list()[0].BackedUp {
		t.Fatal("BackedUp should follow the authenticator")
	}
	_, _, err = w.signIn(pk)
	must(t, err)
	if !w.list()[0].BackedUp {
		t.Fatal("BackedUp should be true again")
	}
}

func TestPasskeyHonoursPasswordLock(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	for range 5 {
		_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, "wrong wrong wrong", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	_, _, err := w.signIn(pk)
	wantErr(t, err, domain.ErrAccountLocked)
	w.Clock.Advance(11 * time.Minute)
	_, _, err = w.signIn(pk)
	must(t, err)
}

func TestPasskeyIgnoresMFACodeLock(t *testing.T) {
	w := newPasskeyWorld(t, true)
	pk := w.addPasskey("pk-1")
	rec := w.record()
	until := w.Clock.Now().Add(time.Hour)
	rec.LockedUntil = &until
	rec.Failures = 20
	must(t, w.Store.UpdateMFA(ctx, rec))
	_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	wantErr(t, err, domain.ErrMFARequired) // the second factor is locked
	_, _, err = w.signIn(pk)
	must(t, err)
}

func TestPasskeyFailuresDoNotLock(t *testing.T) {
	w := newPasskeyWorld(t, true)
	pk := w.addPasskey("pk-1")
	before := w.record()
	for range 7 {
		_, _, err := w.signIn(pk, noUV)
		wantErr(t, err, domain.ErrInvalidPasskey)
		_, _, err = w.signIn(pk, func(p *fidotest.Passkey) { p.UserHandle = []byte("x") })
		wantErr(t, err, domain.ErrInvalidPasskey)
		_, _, err = w.signIn(pk, func(p *fidotest.Passkey) { p.Challenge = "x" })
		wantErr(t, err, domain.ErrInvalidPasskey)
	}
	u := w.freshUser()
	if u.FailedLogins != 0 || u.LockedUntil != nil {
		t.Fatalf("victim has %d failures, locked until %v", u.FailedLogins, u.LockedUntil)
	}
	rec := w.record()
	if rec.Failures != before.Failures || rec.LockedUntil != nil {
		t.Fatalf("MFA record counted %d failures", rec.Failures)
	}
	w.Clock.Advance(time.Minute)
	tok, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	if tok != nil {
		t.Fatal("tokens before MFA")
	}
	wantErr(t, err, domain.ErrMFARequired)
}

func TestPasskeySignInKeepsPasswordCount(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	for range 2 {
		_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, "wrong wrong wrong", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	_, _, err := w.signIn(pk)
	must(t, err)
	if n := w.freshUser().FailedLogins; n != 2 {
		t.Fatalf("FailedLogins %d, want 2", n)
	}
}

func TestFirstFactorClearsPasswordCount(t *testing.T) {
	for name, want := range map[string]bool{"password": true, "opaque": true, "external": false, "passkey": false} {
		if got := service.FirstFactorClearsPasswordCount(name); got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

func TestPasskeyFailuresLookAlike(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	handle := b64(pk.UserHandle)
	five := func(p *fidotest.Passkey) { p.SignCount = 5 }
	_, _, err := w.signIn(pk, five)
	must(t, err)

	st0 := w.start()
	_, _, err = w.finish(st0, pk, func(p *fidotest.Passkey) { p.SignCount = 9 })
	must(t, err)
	usedID, usedResp := st0.ChallengeID, answer(st0, pk)

	var ids []string
	errs := []error{}
	run := func(f func() error) { errs = append(errs, f()) }
	run(func() error {
		_, _, e := w.signIn(fidotest.Passkey{Origin: rpOrigin, CredID: []byte("unk-cred"), UserHandle: pk.UserHandle})
		return e
	})
	run(func() error {
		_, _, e := w.signIn(pk, func(p *fidotest.Passkey) { p.Origin = "https://evil.test" })
		return e
	})
	run(func() error { _, _, e := w.signIn(pk, noUV); return e })
	run(func() error {
		_, _, e := w.signIn(pk, func(p *fidotest.Passkey) { p.UserHandle = []byte("zz") })
		return e
	})
	run(func() error { _, _, e := w.signIn(pk, five); return e })
	run(func() error { _, _, e := w.Svc.FinishPasskeyLogin(ctx, w.app, usedID, usedResp, meta); return e })
	ids = append(ids, usedID)

	msg := ""
	for i, e := range errs {
		if !errors.Is(e, domain.ErrInvalidPasskey) {
			t.Fatalf("case %d: %v", i, e)
		}
		if i == 0 {
			msg = e.Error()
		} else if e.Error() != msg {
			t.Fatalf("case %d: message %q differs from %q", i, e.Error(), msg)
		}
	}
	allowed := map[string]bool{"unknown_credential": true, "bad_response": true, "not_verified": true,
		"clone_suspected": true, "challenge_invalid": true}
	evs := append(w.audits("user.passkey.login_failed"), w.audits("user.passkey.clone_suspected")...)
	if len(w.audits("user.passkey.login_failed")) != len(errs) {
		t.Fatalf("%d audits for %d failures", len(w.audits("user.passkey.login_failed")), len(errs))
	}
	for _, e := range w.audits("user.passkey.login_failed") {
		if !allowed[e.Metadata["reason"]] {
			t.Fatalf("reason %q", e.Metadata["reason"])
		}
	}
	for _, e := range evs {
		b, _ := json.Marshal(e)
		for _, secret := range append(ids, "pk-1", "unk-cred", handle, b64([]byte("pk-1"))) {
			if strings.Contains(string(b), secret) {
				t.Fatalf("audit %s contains %q", b, secret)
			}
		}
	}
}

func TestPasskeyDisabledOrUnverifiedUser(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	u := w.freshUser()
	u.Status = domain.StatusDisabled
	must(t, w.Store.UpdateUser(ctx, u, time.Time{}))
	_, _, err := w.signIn(pk)
	wantErr(t, err, domain.ErrAccountDisabled)

	// Verification is required, so the user is verified while setting up.
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) { withMFA(o); withPasskeys(o); o.RequireEmailVerification = true })
	m := &mfaWorld{world: &world{Env: env, t: t}}
	m.tenant, m.app, m.world.secret = m.newTenant("acme")
	m.setRP(m.app, rpID, rpOrigin)
	m.user = m.register("ada@example.com")
	u = m.user
	u.EmailVerified = true
	must(t, m.Store.UpdateUser(ctx, u, time.Time{}))
	m.p = m.principal(m.login("ada@example.com"))
	v := &passkeyWorld{webauthnWorld: &webauthnWorld{m}}
	vk := v.addPasskey("pk-1")
	u = v.freshUser()
	u.EmailVerified = false
	must(t, v.Store.UpdateUser(ctx, u, time.Time{}))
	_, _, err = v.signIn(vk)
	wantErr(t, err, domain.ErrEmailNotVerified)
}

func TestPasskeyDoesNotRememberDevice(t *testing.T) {
	w := newPasskeyWorld(t, true)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	pk := w.addPasskey("pk-1")
	m := meta
	m.RememberDevice = true
	st := w.start()
	tok, _, err := w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, answer(st, pk), m)
	must(t, err)
	if tok.Device == nil || tok.Device.Token == "" {
		t.Fatal("want a device")
	}
	w.Clock.Advance(time.Minute)
	_, _, err = w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(tok.Device.Token))
	wantErr(t, err, domain.ErrMFARequired)
}

func TestPasskeyAfterRPChange(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	w.setRP(w.app, "other.example", "https://other.example")
	_, _, err := w.signIn(pk)
	wantErr(t, err, domain.ErrInvalidPasskey)
	if len(w.list()) != 1 {
		t.Fatal("the passkey should still be listed")
	}
	must(t, w.Svc.RemoveMyPasskey(ctx, w.p, w.list()[0].ID, password, meta))
	if len(w.list()) != 0 {
		t.Fatal("not removed")
	}
}

func TestPasskeyReplayRace(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	st := w.start()
	resp := answer(st, pk)
	ok := w.race(8, func() error {
		_, _, err := w.Svc.FinishPasskeyLogin(ctx, w.app, st.ChallengeID, resp, meta)
		return err
	})
	if ok != 1 {
		t.Fatalf("%d successes, want 1", ok)
	}
}

func TestPasskeyRecentPasskeySignInCountsAsRecent(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	// A user without a password, as after a social sign-up.
	u := w.freshUser()
	u.PasswordHash = ""
	must(t, w.Store.UpdateUser(ctx, u, time.Time{}))

	w.Clock.Advance(time.Hour)
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, "", "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	tok, _, err := w.signIn(pk)
	must(t, err)
	p := w.principal(tok)
	w.Clock.Advance(4 * time.Minute)
	_, err = w.Svc.BeginPasskeyRegistration(ctx, p, "", "", meta)
	must(t, err)
	w.Clock.Advance(2 * time.Minute)
	_, err = w.Svc.BeginPasskeyRegistration(ctx, p, "", "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)
}

// authorizeOn allows redirects for the world's application and returns a
// request for it with the verifier that redeems its code.
func (w *passkeyWorld) authorizeOn() (service.AuthorizeRequest, string) {
	w.allowRedirects(w.app)
	return authRequest(w.app)
}

func passkeyInput(st *service.PasskeyStart, cred []byte) service.SignInInput {
	return service.SignInInput{PasskeyChallengeID: st.ChallengeID, PasskeyCredential: cred}
}

func TestAuthorizeWithPasskey(t *testing.T) {
	w := newPasskeyWorld(t, true) // a TOTP user: the passkey stands in for the code
	pk := w.addPasskey("pk-1")
	req, verifier := w.authorizeOn()
	w.Clock.Advance(time.Hour)
	signedAt := w.Clock.Now()
	st := w.start()
	res, err := w.Svc.AuthorizeUser(ctx, req, passkeyInput(st, answer(st, pk)), "", meta)
	must(t, err)
	if res.Code == "" || res.State != "s" {
		t.Fatalf("got %+v", res)
	}
	w.Clock.Advance(10 * time.Second)
	tok, _, err := w.Svc.ExchangeCode(ctx, w.app, res.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	c, err := jwt.Verify(tok.IDToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: w.app.ClientID, Now: w.Clock.Now})
	must(t, err)
	if c.AuthTime != signedAt.Unix() {
		t.Fatalf("auth_time %d, want the sign-in time %d", c.AuthTime, signedAt.Unix())
	}
	evs := w.audits("user.login.succeeded")
	var found bool
	for _, e := range evs {
		if e.Metadata["method"] == "passkey" && e.Metadata["flow"] != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit %+v, want flow and method passkey", evs)
	}
}

func TestAuthorizePasskeyFieldsMixed(t *testing.T) {
	w := newPasskeyWorld(t, false)
	req, _ := w.authorizeOn()
	both := service.SignInInput{PasskeyChallengeID: "pch_x", PasskeyCredential: []byte("{}")}
	others := map[string]func(*service.SignInInput){
		"email":                 func(in *service.SignInInput) { in.Email = "ada@example.com" },
		"password":              func(in *service.SignInInput) { in.Password = password },
		"mfa_token":             func(in *service.SignInInput) { in.MFAToken = "token" },
		"mfa_code":              func(in *service.SignInInput) { in.MFACode = "123456" },
		"opaque_login_id":       func(in *service.SignInInput) { in.OPAQUELoginID = "chl_x" },
		"ke3":                   func(in *service.SignInInput) { in.KE3 = []byte("ke3") },
		"webauthn_challenge_id": func(in *service.SignInInput) { in.WebAuthnChallengeID = "wch_x" },
		"webauthn_credential":   func(in *service.SignInInput) { in.WebAuthnCredential = []byte("{}") },
		"external_state":        func(in *service.SignInInput) { in.ExternalState = "chx_x" },
		"external_code":         func(in *service.SignInInput) { in.ExternalCode = "c" },
	}
	cases := map[string]service.SignInInput{
		"only a challenge":  {PasskeyChallengeID: "pch_x"},
		"only a credential": {PasskeyCredential: []byte("{}")},
	}
	for name, set := range others {
		in := both
		set(&in)
		cases["passkey with "+name] = in
		// The WebAuthn and external branches see the passkey field as a mixture too.
		half := service.SignInInput{PasskeyChallengeID: "pch_x"}
		set(&half)
		cases["challenge alone with "+name] = half
	}
	for name, in := range cases {
		_, err := w.Svc.AuthorizeUser(ctx, req, in, "", meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
}

func TestAuthorizePasskeyFieldsWhenOff(t *testing.T) {
	w := newPasskeyWorldWith(t, false, func(*service.Options) {})
	req, _ := w.authorizeOn()
	for name, in := range map[string]service.SignInInput{
		"both":     {PasskeyChallengeID: "pch_x", PasskeyCredential: []byte("{}")},
		"one":      {PasskeyChallengeID: "pch_x"},
		"password": {PasskeyChallengeID: "pch_x", Password: password},
	} {
		_, err := w.Svc.AuthorizeUser(ctx, req, in, "", meta)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: got %v, want not_found", name, err)
		}
	}
}

func TestLoginSecondStepRefusesPasskeyFields(t *testing.T) {
	w := newPasskeyWorld(t, true)
	token := w.challenge()
	for name, in := range map[string]service.SignInInput{
		"both":         {MFAToken: token, PasskeyChallengeID: "pch_x", PasskeyCredential: []byte("{}")},
		"with a code":  {MFAToken: token, MFACode: w.code(), PasskeyChallengeID: "pch_x", PasskeyCredential: []byte("{}")},
		"only an ID":   {MFAToken: token, PasskeyChallengeID: "pch_x"},
		"no mfa_token": {PasskeyChallengeID: "pch_x", PasskeyCredential: []byte("{}")},
	} {
		_, _, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
	// Nothing was used up: the token still works with its code.
	w.Clock.Advance(time.Minute)
	_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	must(t, err)
}

// A passkey challenge is never an MFA key's: the second step refuses it.
func TestMFAKeyRefusesPasskeyChallenge(t *testing.T) {
	w := newPasskeyWorld(t, true)
	pk := w.addPasskey("pk-1")
	token := w.challenge()
	st := w.start()
	_, _, err := w.Svc.LoginSecondStep(ctx, w.app, service.SignInInput{MFAToken: token,
		WebAuthnChallengeID: st.ChallengeID, WebAuthnCredential: answer(st, pk)}, meta)
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
}
