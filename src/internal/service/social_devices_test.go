package service_test

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// newSocialRememberWorld is an mfaWorld (locks at 5 wrong passwords) whose
// tenant remembers devices for a week and whose user has linked googleAda.
func newSocialRememberWorld(t *testing.T, st store.Store) *socialWorld {
	t.Helper()
	fake := socialtest.New(t)
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		withMFA(o)
		o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
	})
	fake.Now = env.Clock.Now
	w := &socialWorld{world: &world{Env: env, t: t}, fake: fake}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	w.configure(w.tenant.ID, "google", false)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	return w
}

// mfaUser registers a user with MFA, linked to googleAda.
func (w *socialWorld) mfaUser() *mfaWorld {
	w.t.Helper()
	mw := &mfaWorld{world: w.world}
	mw.user = mw.register("ada@example.com")
	mw.p = mw.principal(mw.login(mw.user.Email))
	mw.enrol()
	w.link(mw.user.ID, "google", googleAda.Sub)
	return mw
}

// socialFinish runs a direct sign-in with googleAda and m.
func (w *socialWorld) socialFinish(m service.Meta) (*service.Tokens, error) {
	w.t.Helper()
	code, state := w.consent(w.start(w.app, "google"), googleAda)
	tok, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, m)
	return tok, err
}

// A social first step followed by MFA honours a remembered device exactly as
// the password does, and the skip, like every social sign-in, leaves the count
// of wrong passwords alone: openOnDevice records the deferred sign-in with the
// first factor it was given.
func TestExternalSignInSkipsMFAOnARememberedDevice(t *testing.T) {
	w := newSocialRememberWorld(t, memory.New())
	mw := w.mfaUser()

	finish := w.socialFinish
	failed := func() int {
		t.Helper()
		u, err := w.Store.GetUser(ctx, w.tenant.ID, mw.user.ID)
		must(t, err)
		return u.FailedLogins
	}
	wrong := func() {
		t.Helper()
		_, _, err := w.Svc.Login(ctx, w.app, mw.user.Email, "wrong password guess", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}

	// The social sign-in asks for the code; the code remembers the device.
	_, err := finish(meta)
	mfaToken := challengeFrom(t, true, err)
	mw.Clock.Advance(time.Minute)
	m := meta
	m.RememberDevice = true
	first, _, err := w.Svc.LoginMFA(ctx, w.app, mfaToken, mw.code(), m)
	must(t, err)
	if first.Device == nil || first.Device.Token == "" {
		t.Fatal("the sign-in must return its new device")
	}
	token := first.Device.Token

	for range 4 {
		wrong()
	}
	w.Clock.Advance(time.Minute)

	// Without the token, MFA is asked for; with it, the step is skipped.
	_, err = finish(meta)
	challengeFrom(t, true, err)
	tok, err := finish(withDevice(token))
	must(t, err)
	if tok.Device == nil || tok.Device.ID != first.Device.ID || tok.Device.Token != "" ||
		w.session(tok.SessionID).DeviceID != first.Device.ID || w.events("user.mfa.skipped") != 1 {
		t.Fatalf("got device %+v, want the remembered one and an audited skip", tok.Device)
	}
	stored, err := w.Store.GetUser(ctx, w.tenant.ID, mw.user.ID)
	must(t, err)
	if stored.LastLoginAt == nil || !stored.LastLoginAt.Equal(w.Clock.Now()) {
		t.Fatal("the skipped sign-in must be recorded")
	}
	if n := failed(); n != 4 {
		t.Fatalf("failed_logins=%d after a social sign-in that skipped MFA, want 4", n)
	}

	// In the code flow too.
	req, _ := authRequest(w.app)
	start, err := w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
	must(t, err)
	code, state := w.consent(start, googleAda)
	res, err := w.Svc.AuthorizeUser(ctx, req, externalInput(state, code), appOrigin, withDevice(token))
	must(t, err)
	if res.Device == nil || res.Device.ID != first.Device.ID || w.events("user.mfa.skipped") != 2 {
		t.Fatalf("got device %+v, want the remembered one", res.Device)
	}
	if n := failed(); n != 4 {
		t.Fatalf("failed_logins=%d after an authorize that skipped MFA, want 4", n)
	}

	// The count still reaches the lock.
	wrong()
	_, _, err = w.Svc.Login(ctx, w.app, mw.user.Email, password, meta)
	wantErr(t, err, domain.ErrAccountLocked)
}

// When the remembered device vanishes during a social sign-in that would
// have skipped MFA, the MFA challenge it gets instead is still a social one:
// neither it nor the step that finishes it resets the count of wrong
// passwords.
func TestExternalVanishedDeviceChallengeKeepsWrongPasswords(t *testing.T) {
	strikes := map[string]int{atLookup: 1, atTouch: 0, atSession: 0}
	for _, at := range []string{atLookup, atTouch, atSession} {
		t.Run(at, func(t *testing.T) {
			st := &racingStore{Store: memory.New()}
			w := newSocialRememberWorld(t, st)
			mw := w.mfaUser()
			remembered := mw.remember("")
			_, _, err := w.Svc.Login(ctx, w.app, mw.user.Email, "wrong password!", meta)
			wantErr(t, err, domain.ErrInvalidCredentials)

			st.arm(at, strikes[at])
			w.Clock.Advance(time.Minute)
			_, err = w.socialFinish(withDevice(remembered.Device.Token))
			mfaToken := challengeFrom(t, true, err)
			if st.hit != 1 {
				t.Fatal("the device was not removed in the window")
			}
			if n := mw.storedUser().FailedLogins; n != 1 {
				t.Fatalf("%d wrong passwords counted after the challenge, want 1", n)
			}
			_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, mw.code(), withDevice(remembered.Device.Token))
			must(t, err)
			if n := mw.storedUser().FailedLogins; n != 1 {
				t.Fatalf("%d wrong passwords counted after the MFA step, want 1", n)
			}
		})
	}
}
