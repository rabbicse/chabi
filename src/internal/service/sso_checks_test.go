package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Checks of single sign-on that another layer would otherwise hide, and what
// happens when a check after saving the session fails.

// With email verification required, a user whose email is no longer verified
// cannot use their shared sign-in. Nothing else in it changes.
func TestSSOEmailNoLongerVerified(t *testing.T) {
	w := newSSOWorldWith(t, func(o *service.Options) { o.RequireEmailVerification = true })
	w.storeUser(func(u *domain.User) { u.EmailVerified = true })
	a := w.start(w.user)
	if _, err := w.use(a.SSOToken); err != nil {
		t.Fatal(err)
	}
	w.storeUser(func(u *domain.User) { u.EmailVerified = false })
	before := w.sessionsOf(w.user.ID)
	_, err := w.use(a.SSOToken)
	wantSSOCode(t, err, "login_required")
	if w.sessionsOf(w.user.ID) != before {
		t.Fatal("a user whose email is no longer verified opened a session")
	}
}

// An ended shared sign-in is refused before it is used, even by a store whose
// touch would not notice that it has ended: no session is opened at all.
func TestSSOEndedRefusedBeforeTouch(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	w.endByID(w.shared(a.SSOToken))
	w.st.touchAnything = true
	before := w.sessionsOf(w.user.ID)
	_, err := w.use(a.SSOToken)
	wantSSOCode(t, err, "login_required")
	if w.sessionsOf(w.user.ID) != before {
		t.Fatal("an ended shared sign-in opened a session")
	}
}

// liveTargetSessions counts the user's sessions in the target app that are
// not revoked.
func (w *ssoWorld) liveTargetSessions() int {
	w.t.Helper()
	list, _, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: w.user.ID}, store.Page{})
	must(w.t, err)
	n := 0
	for _, s := range list {
		if s.ApplicationID == w.target.ID && s.RevokedAt == nil {
			n++
		}
	}
	return n
}

// A read that fails during the checks after saving the session is not an
// answer that the shared sign-in must end: only the new session is revoked,
// no code is issued and the error is returned. The shared sign-in and the
// sessions opened from it keep working.
func TestSSOCheckErrorKeepsTheSharedSignIn(t *testing.T) {
	for _, read := range []string{"CheckSSOSession", "GetTenant", "GetApplication", "GetUser", "GetMFA"} {
		t.Run(read, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			x := w.shared(a.SSOToken)
			first := w.redeem(a.Code)
			w.st.at(afterCreateSession, func() { w.st.failOnce(read) })
			b, err := w.use(a.SSOToken)
			if !errors.Is(err, context.DeadlineExceeded) || b != nil {
				t.Fatalf("got %v, %v; want the read's error and no code", b, err)
			}
			if w.ended(x) || !w.stillOpen(first) {
				t.Fatal("a failed read ended the shared sign-in")
			}
			if w.liveTargetSessions() != 1 {
				t.Fatal("the new session was not revoked")
			}
			if _, err := w.use(a.SSOToken); err != nil {
				t.Fatalf("the shared sign-in no longer works: %v", err)
			}
		})
	}
}

// The target application is checked again after the session is saved: a
// change made meanwhile gets no code and leaves no session. After a use the
// user's shared sign-in is kept. After signing in again it is ended with its
// sessions, because nobody was given its new token.
func TestSSOTargetChangedDuringUse(t *testing.T) {
	cases := map[string]func(w *ssoWorld){
		"single sign-on turned off": func(w *ssoWorld) {
			must(w.t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, false, meta))
		},
		"disabled": func(w *ssoWorld) {
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.target.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(w.t, err)
		},
		"a redirect not https": func(w *ssoWorld) { w.storeRedirects(ssoRedirect, "http://b.example.com/cb") },
		"redirect removed":     func(w *ssoWorld) { w.storeRedirects("https://b.example.com/other") },
		"deleted": func(w *ssoWorld) {
			must(w.t, w.Svc.DeleteApplication(ctx, w.tenant.ID, w.target.ID, meta))
		},
	}
	for name, change := range cases {
		for _, signIn := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/use", true: "/sign-in"}[signIn], func(t *testing.T) {
				w := newSSOWorld(t)
				a := w.start(w.user)
				x := w.shared(a.SSOToken)
				first := w.redeem(a.Code)
				w.st.at(afterCreateSession, func() { change(w) })
				in := tokenOnly(a.SSOToken)
				if signIn {
					in = again(w.user, a.SSOToken)
				}
				b, err := w.sso(w.req(), in)
				wantSSOCode(t, err, "sso_not_allowed")
				if b != nil {
					t.Fatal("a code was returned")
				}
				if signIn {
					if !w.ended(x) || w.liveTargetSessions() != 0 {
						t.Fatal("the shared sign-in whose new token was not delivered, or a session from it, was left working")
					}
					if name != "deleted" && w.stillOpen(first) {
						t.Fatal("the first session can still refresh")
					}
					return
				}
				if w.ended(x) {
					t.Fatal("a change to the target ended the shared sign-in")
				}
				if name != "deleted" && (!w.stillOpen(first) || w.liveTargetSessions() != 1) {
					t.Fatal("the new session was not revoked, or the first was")
				}
			})
		}
	}
}

// Single sign-on accepts an mfa_token only from an email and password first
// step: one from a social or OPAQUE sign-in at the sign-in app is refused,
// before the code is used.
func TestSSOOnlyAPasswordFirstStep(t *testing.T) {
	cases := map[string]struct {
		opts  func(*service.Options, *socialtest.Fake)
		token func(w *ssoWorld, fake *socialtest.Fake) string
	}{
		"social": {
			func(o *service.Options, fake *socialtest.Fake) {
				withMFA(o)
				o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
			},
			func(w *ssoWorld, fake *socialtest.Fake) string {
				app, err := w.Store.GetApplication(ctx, w.tenant.ID, w.signIn.ID)
				must(w.t, err)
				app.RedirectURIs = append(app.RedirectURIs, socialCallback)
				must(w.t, w.Store.UpdateApplication(ctx, app, app.UpdatedAt))
				w.configure(w.tenant.ID, "google", false)
				w.link(w.user.ID, "google", googleAda.Sub)
				st, err := w.Svc.StartExternalLogin(ctx, app, "google", socialCallback, meta)
				must(w.t, err)
				code, state := fake.ConsentGoogle(st.AuthorizationURL, googleAda)
				tok, u, err := w.Svc.FinishExternalLogin(ctx, app, "google", state, code, meta)
				return challengeFrom(w.t, tok == nil && u == nil, err)
			},
		},
		"OPAQUE": {
			func(o *service.Options, _ *socialtest.Fake) { withMFAAndOPAQUE(o) },
			func(w *ssoWorld, _ *socialtest.Fake) string {
				now := w.Clock.Now()
				rec := &domain.OPAQUERecord{ID: security.NewID(), TenantID: w.tenant.ID, UserID: w.user.ID, Suite: pake.Suite,
					Record: security.RandomBytes(32), CreatedAt: now}
				must(w.t, w.Store.SetOPAQUERecord(ctx, rec, now, time.Time{}))
				st, err := w.Svc.OPAQUELoginStart(ctx, w.signIn, w.user.Email, ke1, meta)
				must(w.t, err)
				tok, u, err := w.Svc.OPAQUELoginFinish(ctx, w.signIn, st.LoginID, proof(rec.Record, ke1), meta)
				return challengeFrom(w.t, tok == nil && u == nil, err)
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := socialtest.New(t)
			w := newSSOWorldWith(t, func(o *service.Options) { c.opts(o, fake) })
			fake.Now = w.Clock.Now
			secret := w.enrolMFA(w.user)
			token := c.token(w, fake)
			code := totp(secret, w)
			before := w.sessionsOf(w.user.ID)
			_, err := w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: token, MFACode: code}})
			wantSSOCode(t, err, "invalid_request")
			if n, _ := w.st.counts(); n != 0 || w.sessionsOf(w.user.ID) != before {
				t.Fatal("a refused first step started a shared sign-in or opened a session")
			}
			// The code was not used up: the sign-in app's own flow takes it.
			if _, _, err := w.Svc.LoginMFA(ctx, w.signIn, token, code, meta); err != nil {
				t.Fatalf("the refused step used the code: %v", err)
			}
		})
	}
}

// keepSession keeps only a session of the user making the change: a principal
// naming another user's session neither detaches nor spares it.
func TestSSOKeepOnlyTheUsersOwnSession(t *testing.T) {
	w := newSSOWorld(t)
	bob := w.register("bob@example.com")
	a := w.start(bob)
	bobs := w.redeem(a.Code)
	x := w.shared(a.SSOToken)
	p := w.principal(w.login(w.user.Email))
	p.SessionID = bobs.SessionID
	must(t, w.Svc.ChangePassword(ctx, p, password, "a new password 123", meta))
	if got := w.session(bobs.SessionID); got.SSOSessionID != x.ID || got.RevokedAt != nil {
		t.Fatal("another user's session was detached or revoked")
	}
	if w.events("session.sso_detached") != 0 {
		t.Fatal("another user's session was detached")
	}
}
