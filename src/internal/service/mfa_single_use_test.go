package service_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

// An mfa_token works once. Each exchange below uses a fresh, unused code (or
// a fresh security key challenge), so only the token can make the second one
// fail.

// secondStep is one way to finish the second step with a code: token makes
// an mfa_token for it and exchange exchanges one with a code.
type secondStep struct {
	token    func() string
	exchange func(token, code string) error
}

// secondSteps returns every way to finish the second step with a code.
func (w *mfaWorld) secondSteps(t *testing.T) map[string]secondStep {
	t.Helper()
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, AllowedOrigins: &[]string{"https://app.example.com"}}, meta)
	must(t, err)
	sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb", State: "s",
		Scope: "openid", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
	authToken := func() string {
		res, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", meta)
		return challengeFrom(t, res == nil, err)
	}
	return map[string]secondStep{
		"LoginMFA": {w.challenge, func(token, code string) error {
			_, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, meta)
			return err
		}},
		"LoginSecondStep": {w.challenge, func(token, code string) error {
			_, _, err := w.Svc.LoginSecondStep(ctx, w.app, service.SignInInput{MFAToken: token, MFACode: code}, meta)
			return err
		}},
		"AuthorizeWithMFA": {authToken, func(token, code string) error {
			_, err := w.Svc.AuthorizeWithMFA(ctx, req, token, code, "", meta)
			return err
		}},
		"AuthorizeUser": {authToken, func(token, code string) error {
			_, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{MFAToken: token, MFACode: code}, "", meta)
			return err
		}},
	}
}

func TestMFATokenWorksOnce(t *testing.T) {
	for _, kind := range []string{"authenticator", "recovery"} {
		for _, name := range []string{"LoginMFA", "LoginSecondStep", "AuthorizeWithMFA", "AuthorizeUser"} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				w := newMFAWorld(t)
				step := w.secondSteps(t)[name]
				code := func(i int) string {
					if kind == "recovery" {
						return w.recovery[i]
					}
					w.Clock.Advance(31 * time.Second)
					return w.code()
				}
				token := step.token()
				must(t, step.exchange(token, code(0)))
				sessions, failures := w.sessions(), w.record().Failures
				// A fresh, unused code: only the spent token can refuse it.
				fresh := code(1)
				wantErr(t, step.exchange(token, fresh), domain.ErrInvalidMFAToken)
				if w.sessions() != sessions || w.record().Failures != failures {
					t.Fatal("a spent token opened a session or counted a guess")
				}
				// The code is still unused: a new token takes it.
				must(t, step.exchange(step.token(), fresh))
			})
		}
	}
}

// A spent token also refuses to start a sign-in with a security key, and an
// mfa_token used up with a key cannot then be used with a code.
func TestMFATokenWorksOnceWithAKey(t *testing.T) {
	t.Run("code then key", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		token := w.challenge()
		st := w.startLogin(w.app, token)
		_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.recovery[0], meta)
		must(t, err)
		_, err = w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
		wantErr(t, err, domain.ErrInvalidMFAToken)
		// A challenge begun before the token was spent does not help.
		_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 1))
		wantErr(t, err, domain.ErrInvalidMFAToken)
	})
	t.Run("key then code", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		token := w.challenge()
		st := w.startLogin(w.app, token)
		_, _, err := w.finishLogin(token, st, assertion(st, "key-1", 1))
		must(t, err)
		_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.recovery[0], meta)
		wantErr(t, err, domain.ErrInvalidMFAToken)
	})
	t.Run("key then key", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
			RedirectURIs: &[]string{"https://app.example.com/cb"}, AllowedOrigins: &[]string{"https://app.example.com"},
			WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
		must(t, err)
		sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
		req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb", State: "s",
			Scope: "openid", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
		res, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", meta)
		token := challengeFrom(t, res == nil, err)
		// Two challenges from the same token, before either is used.
		first, second := w.startLogin(app.Application, token), w.startLogin(app.Application, token)
		_, err = w.Svc.AuthorizeWithWebAuthn(ctx, req, token, first.ChallengeID, assertion(first, "key-1", 1), "", meta)
		must(t, err)
		sessions := w.sessions()
		_, err = w.Svc.AuthorizeWithWebAuthn(ctx, req, token, second.ChallengeID, assertion(second, "key-1", 2), "", meta)
		wantErr(t, err, domain.ErrInvalidMFAToken)
		if w.sessions() != sessions {
			t.Fatal("a spent token opened a session")
		}
	})
}

// A wrong code, or a key's wrong answer, does not spend the token: the user
// can try again within its lifetime.
func TestMFATokenSurvivesAWrongCode(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	token := w.challenge()
	_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.wrongCode(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	st := w.startLogin(w.app, token)
	_, _, err = w.finishLogin(token, st, assertion(st, "no-such-key", 1))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	if w.record().Failures != 2 {
		t.Fatalf("failures %d, want 2", w.record().Failures)
	}
	w.Clock.Advance(31 * time.Second) // addKey used the current code
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	must(t, err)
}

// Many exchanges of one token at once, each with its own valid code (as if
// on different servers): exactly one succeeds.
func TestMFATokenRace(t *testing.T) {
	t.Run("codes", func(t *testing.T) {
		w := newMFAWorld(t)
		token, before := w.challenge(), w.sessions()
		codes := append([]string{w.code()}, w.recovery...)
		ok := raceEach(len(codes), func(i int) error {
			_, _, err := w.Svc.LoginMFA(ctx, w.app, token, codes[i], meta)
			return err
		})
		if ok != 1 || w.sessions() != before+1 {
			t.Fatalf("one token opened %d sessions (%d calls succeeded)", w.sessions()-before, ok)
		}
	})
	t.Run("two codes", func(t *testing.T) {
		for range 20 {
			w := newMFAWorld(t)
			token, before := w.challenge(), w.sessions()
			codes := []string{w.code(), w.recovery[0]}
			ok := raceEach(2, func(i int) error {
				_, _, err := w.Svc.LoginMFA(ctx, w.app, token, codes[i], meta)
				return err
			})
			if ok != 1 || w.sessions() != before+1 {
				t.Fatalf("one token opened %d sessions (%d calls succeeded)", w.sessions()-before, ok)
			}
		}
	})
	t.Run("code and key", func(t *testing.T) {
		for range 20 {
			w := newWebAuthnWorld(t)
			w.addKey("YubiKey", "key-1")
			token, before := w.challenge(), w.sessions()
			st := w.startLogin(w.app, token)
			ok := raceEach(2, func(i int) error {
				if i == 0 {
					_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.recovery[0], meta)
					return err
				}
				_, _, err := w.finishLogin(token, st, assertion(st, "key-1", 0))
				return err
			})
			if ok != 1 || w.sessions() != before+1 {
				t.Fatalf("one token opened %d sessions (%d calls succeeded)", w.sessions()-before, ok)
			}
		}
	})
	t.Run("keys", func(t *testing.T) {
		// A synced passkey reports a sign count of 0 every time, so the sign
		// count rule lets each answer through: only the token stops them.
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		token, before := w.challenge(), w.sessions()
		const n = 8
		starts := make([]*service.WebAuthnStart, n)
		for i := range starts {
			starts[i] = w.startLogin(w.app, token)
		}
		ok := raceEach(n, func(i int) error {
			_, _, err := w.finishLogin(token, starts[i], assertion(starts[i], "key-1", 0))
			return err
		})
		if ok != 1 || w.sessions() != before+1 {
			t.Fatalf("one token opened %d sessions (%d calls succeeded)", w.sessions()-before, ok)
		}
	})
}

// raceEach runs fn(0) to fn(n-1) at once and returns how many succeeded.
func raceEach(n int, fn func(i int) error) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, start := 0, make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if fn(i) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	return ok
}

// Finishing a sign-in spends every mfa_token of the user issued up to then,
// not only its own; a token issued afterwards works, even at the same
// instant (the test clock does not move).
func TestMFATokenSpendsOlderTokens(t *testing.T) {
	w := newMFAWorld(t)
	older, mine := w.challenge(), w.challenge()
	_, _, err := w.Svc.LoginMFA(ctx, w.app, mine, w.recovery[0], meta)
	must(t, err)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, older, w.recovery[1], meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	newer := w.challenge()
	_, _, err = w.Svc.LoginMFA(ctx, w.app, newer, w.recovery[1], meta)
	must(t, err)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[2], meta)
	must(t, err)
}

// Setting MFA up again starts a new record: tokens from before are refused
// because the record changed, and new ones work from the start.
func TestMFATokenAfterReset(t *testing.T) {
	w := newMFAWorld(t)
	_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[0], meta)
	must(t, err)
	old := w.challenge()
	must(t, w.Svc.DisableMFA(ctx, w.p, password, w.recovery[1], meta))
	w.enrol()
	_, _, err = w.Svc.LoginMFA(ctx, w.app, old, w.recovery[0], meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[0], meta)
	must(t, err)
}

// Single sign-on's second step spends the token too.
func TestSSOMFATokenWorksOnce(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	secret := w.enrolMFA(w.user)
	_, err := w.sso(w.req(), creds(w.user))
	token := challengeFrom(t, true, err)
	_, err = w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: token, MFACode: totp(secret, w)}})
	must(t, err)
	w.Clock.Advance(31 * time.Second)
	_, err = w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: token, MFACode: totp(secret, w)}})
	wantErr(t, err, domain.ErrInvalidMFAToken)
}

// mfa_tokens from a social or an OPAQUE first step are single use as well.
func TestMFATokenFromOtherFirstStepsWorksOnce(t *testing.T) {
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
				if len(app.RedirectURIs) == 1 {
					app.RedirectURIs = append(app.RedirectURIs, socialCallback)
					must(w.t, w.Store.UpdateApplication(ctx, app, app.UpdatedAt))
					w.configure(w.tenant.ID, "google", false)
					w.link(w.user.ID, "google", googleAda.Sub)
				}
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
				rec, err := w.Store.GetOPAQUERecord(ctx, w.tenant.ID, w.user.ID)
				if err != nil {
					rec = &domain.OPAQUERecord{ID: security.NewID(), TenantID: w.tenant.ID, UserID: w.user.ID, Suite: pake.Suite,
						Record: security.RandomBytes(32), CreatedAt: now}
					must(w.t, w.Store.SetOPAQUERecord(ctx, rec, now, time.Time{}))
				}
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
			_, _, err := w.Svc.LoginMFA(ctx, w.signIn, token, totp(secret, w), meta)
			must(t, err)
			w.Clock.Advance(31 * time.Second)
			_, _, err = w.Svc.LoginMFA(ctx, w.signIn, token, totp(secret, w), meta)
			wantErr(t, err, domain.ErrInvalidMFAToken)
			// A new first step still works.
			// The code refused with the spent token is unused.
			_, _, err = w.Svc.LoginMFA(ctx, w.signIn, c.token(w, fake), totp(secret, w), meta)
			must(t, err)
		})
	}
}

// A token from a version without single-use tokens has no number. It is
// refused, so that it cannot be exchanged more than once: the user signs in
// again.
func TestMFATokenWithoutNumberIsRefused(t *testing.T) {
	w := newMFAWorld(t)
	vault, err := security.NewVault(mfaKey)
	must(t, err)
	raw, err := vault.Open("mfa token", w.app.ID, w.challenge())
	must(t, err)
	var fields map[string]any
	must(t, json.Unmarshal(raw, &fields))
	if _, ok := fields["n"]; !ok {
		t.Fatal("the token has no number to remove; update this test")
	}
	delete(fields, "n")
	raw, err = json.Marshal(fields)
	must(t, err)
	old := vault.Seal("mfa token", w.app.ID, raw)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, old, w.recovery[0], meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	if w.record().Failures != 0 {
		t.Fatal("an old token counted a guess")
	}
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[0], meta)
	must(t, err)
}
