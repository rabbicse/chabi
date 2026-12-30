package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

var mfaKey = strings.Repeat("m", 32)

// mfaWorld has one user, with MFA turned on.
type mfaWorld struct {
	*world
	user     *domain.User
	p        *service.Principal
	secret   []byte
	recovery []string
}

func withMFA(o *service.Options) { o.MFAKey, o.MaxFailedLogins = mfaKey, 5 }

func decodeBase32(s string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

func newMFAWorldOn(t *testing.T, st store.Store) *mfaWorld {
	t.Helper()
	w := &mfaWorld{world: &world{Env: testutil.NewEnv(t, st, withMFA), t: t}}
	w.tenant, w.app, w.world.secret = w.newTenant("acme")
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	w.enrol()
	return w
}

func newMFAWorld(t *testing.T) *mfaWorld { return newMFAWorldOn(t, memory.New()) }

func (w *world) principal(tok *service.Tokens) *service.Principal {
	w.t.Helper()
	p, err := w.Svc.Authenticate(ctx, tok.AccessToken)
	must(w.t, err)
	return p
}

// enrol turns MFA on and moves to the next code.
func (w *mfaWorld) enrol() {
	w.t.Helper()
	setup, err := w.Svc.BeginTOTP(ctx, w.p, password, meta)
	must(w.t, err)
	w.secret = setupSecret(w.t, setup)
	w.recovery, err = w.Svc.ConfirmTOTP(ctx, w.p, w.code(), meta)
	must(w.t, err)
	w.Clock.Advance(time.Minute)
}

func setupSecret(t *testing.T, setup *service.TOTPSetup) []byte {
	t.Helper()
	raw, err := decodeBase32(setup.Secret)
	must(t, err)
	return raw
}

func (w *mfaWorld) code() string {
	return testutil.TOTP(w.Clock, w.secret)
}

// wrongCode returns a code that is not accepted at the moment.
func (w *mfaWorld) wrongCode() string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := security.MatchTOTP(w.secret, c, w.Clock.Now()); !ok {
			return c
		}
	}
	panic("unreachable: at most three codes are accepted at once")
}

// challenge signs in with the password and returns the mfa_token.
func (w *mfaWorld) challenge() string {
	w.t.Helper()
	tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	return challengeFrom(w.t, tok == nil && u == nil, err)
}

func challengeFrom(t *testing.T, nothingReturned bool, err error) string {
	t.Helper()
	wantErr(t, err, domain.ErrMFARequired)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["mfa_token"] == "" || de.Details["expires_in"] != "300" || !nothingReturned {
		t.Fatal("want only an mfa_token that lasts 300 seconds")
	}
	return de.Details["mfa_token"]
}

func (w *mfaWorld) sessions() int {
	w.t.Helper()
	_, n, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: w.user.ID}, store.Page{})
	must(w.t, err)
	return n
}

func (w *mfaWorld) record() *domain.MFA {
	w.t.Helper()
	m, err := w.Store.GetMFA(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	return m
}

func TestMFASetup(t *testing.T) {
	w := &mfaWorld{world: newWorld(t, withMFA)}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	other := w.principal(w.login("ada@example.com"))

	st, err := w.Svc.MFAStatus(ctx, w.p)
	must(t, err)
	if st.Enabled || st.RecoveryCodesLeft != 0 || st.EnabledAt != nil {
		t.Fatalf("unexpected status %+v", st)
	}

	// A stolen access token alone must not be enough to lock its owner out.
	_, err = w.Svc.BeginTOTP(ctx, w.p, "wrong password", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = w.Svc.ConfirmTOTP(ctx, w.p, "000000", meta)
	wantErr(t, err, domain.ErrMFANotStarted)

	first, err := w.Svc.BeginTOTP(ctx, w.p, password, meta)
	must(t, err)
	u, err := url.Parse(first.URI)
	must(t, err)
	if u.Query().Get("secret") != first.Secret || u.Query().Get("issuer") != w.tenant.Name || !strings.HasSuffix(u.Path, ":ada@example.com") {
		t.Fatal("the URI does not match the secret, tenant and user")
	}
	w.secret = setupSecret(t, first)
	if rec := w.record(); strings.Contains(rec.TOTPSecret, first.Secret) || strings.Contains(rec.TOTPSecret, string(w.secret)) || rec.ConfirmedAt != nil {
		t.Fatal("the secret must be encrypted, and setup must not be complete")
	}

	// Until it is confirmed, the password is still enough.
	w.login("ada@example.com")

	// Starting again replaces the first secret.
	second, err := w.Svc.BeginTOTP(ctx, w.p, password, meta)
	must(t, err)
	_, err = w.Svc.ConfirmTOTP(ctx, w.p, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	w.secret = setupSecret(t, second)
	codes, err := w.Svc.ConfirmTOTP(ctx, w.p, w.code(), meta)
	must(t, err)
	if len(codes) != 10 {
		t.Fatalf("got %d recovery codes, want 10", len(codes))
	}
	for _, c := range codes {
		norm, _ := security.NormalizeRecoveryCode(c)
		for _, h := range w.record().RecoveryHashes {
			if strings.Contains(h, c) || strings.Contains(h, norm) || h == security.HashToken(norm) {
				t.Fatal("recovery codes must be stored only as keyed hashes")
			}
		}
	}

	// Sessions opened with only a password end. The one that set it up stays.
	if _, err := w.Svc.Authenticate(ctx, w.login2FA(t).AccessToken); err != nil {
		t.Fatal(err)
	}
	sess, err := w.Store.GetSession(ctx, other.SessionID)
	must(t, err)
	mine, err := w.Store.GetSession(ctx, w.p.SessionID)
	must(t, err)
	if sess.RevokedAt == nil || mine.RevokedAt != nil {
		t.Fatal("turning MFA on must end every other session, and only those")
	}

	st, err = w.Svc.MFAStatus(ctx, w.p)
	must(t, err)
	if !st.Enabled || st.RecoveryCodesLeft != 10 || st.EnabledAt == nil {
		t.Fatalf("unexpected status %+v", st)
	}
	// It cannot be replaced without turning it off first, which needs a code.
	_, err = w.Svc.BeginTOTP(ctx, w.p, password, meta)
	wantErr(t, err, domain.ErrMFAAlreadyEnabled)
	_, err = w.Svc.ConfirmTOTP(ctx, w.p, w.code(), meta)
	wantErr(t, err, domain.ErrMFAAlreadyEnabled)
	if w.events("user.mfa.enabled") != 1 {
		t.Fatal("turning MFA on was not audited")
	}
}

// login2FA signs in with both steps, at the next code.
func (w *mfaWorld) login2FA(t *testing.T) *service.Tokens {
	t.Helper()
	w.Clock.Advance(time.Minute)
	tok, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.code(), meta)
	must(t, err)
	return tok
}

func TestMFASetupExpires(t *testing.T) {
	w := &mfaWorld{world: newWorld(t, withMFA)}
	w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	setup, err := w.Svc.BeginTOTP(ctx, w.p, password, meta)
	must(t, err)
	w.secret = setupSecret(t, setup)
	w.Clock.Advance(10 * time.Minute)
	_, err = w.Svc.ConfirmTOTP(ctx, w.p, w.code(), meta)
	wantErr(t, err, domain.ErrMFANotStarted)
}

func TestMFALogin(t *testing.T) {
	w := newMFAWorld(t)
	before, logins := w.sessions(), w.events("user.login.succeeded")
	token := w.challenge()
	if w.sessions() != before || w.events("user.login.succeeded") != logins {
		t.Fatal("the password alone must not open a session or count as a sign-in")
	}
	if strings.Contains(token, w.user.ID) {
		t.Fatal("the token must be encrypted")
	}
	_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.wrongCode(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	if w.sessions() != before {
		t.Fatal("a wrong code opened a session")
	}

	tok, u, err := w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	must(t, err)
	if u.ID != w.user.ID || tok.RefreshToken == "" || w.sessions() != before+1 || w.events("user.login.succeeded") != logins+1 {
		t.Fatal("the right code must open one session")
	}
	w.principal(tok)
	// Refreshing does not need another code.
	_, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)
}

func TestMFACodesWorkOnce(t *testing.T) {
	w := newMFAWorld(t)
	token, code := w.challenge(), w.code()
	_, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, meta)
	must(t, err)
	// The token is spent; a new one does not make the code work again.
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, code, meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	token = w.challenge()
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, code, meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	// The code before it is still within the allowed clock difference, but a
	// newer one has been used.
	earlier := security.TOTPCode(w.secret, security.TOTPStep(w.Clock.Now())-1)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, earlier, meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	// The code that confirmed setup is used up too.
	w2 := &mfaWorld{world: newWorld(t, withMFA)}
	w2.user = w2.register("ada@example.com")
	w2.p = w2.principal(w2.login("ada@example.com"))
	setup, err := w2.Svc.BeginTOTP(ctx, w2.p, password, meta)
	must(t, err)
	w2.secret = setupSecret(t, setup)
	_, err = w2.Svc.ConfirmTOTP(ctx, w2.p, w2.code(), meta)
	must(t, err)
	_, _, err = w2.Svc.LoginMFA(ctx, w2.app, w2.challenge(), w2.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
}

// Many requests present the same code at once, as if on different servers.
func TestMFACodeRace(t *testing.T) {
	for _, kind := range []string{"authenticator", "recovery"} {
		t.Run(kind, func(t *testing.T) {
			w := newMFAWorld(t)
			code, token, before := w.code(), w.challenge(), w.sessions()
			if kind == "recovery" {
				code = w.recovery[0]
			}
			ok := w.race(20, func() error {
				_, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, meta)
				return err
			})
			if ok > 1 || w.sessions() != before+ok {
				t.Fatalf("one code opened %d sessions", ok)
			}
		})
	}
}

// race runs fn n times at once and returns how many calls succeeded.
func (w *mfaWorld) race(n int, fn func() error) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, start := 0, make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if fn() == nil {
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

func TestMFARecoveryCodes(t *testing.T) {
	w := newMFAWorld(t)
	typed := strings.ToLower(strings.ReplaceAll(w.recovery[3], "-", " "))
	_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), typed, meta)
	must(t, err)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[3], meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	st, err := w.Svc.MFAStatus(ctx, w.p)
	must(t, err)
	if st.RecoveryCodesLeft != 9 || w.events("user.mfa.recovery_code_used") != 1 {
		t.Fatalf("got %d codes left and %d audit events, want 9 and 1", st.RecoveryCodesLeft, w.events("user.mfa.recovery_code_used"))
	}

	// New codes replace all of the old ones. They need the password and a code.
	_, err = w.Svc.RegenerateRecoveryCodes(ctx, w.p, "wrong password", w.code(), meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, err = w.Svc.RegenerateRecoveryCodes(ctx, w.p, password, w.wrongCode(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	fresh, err := w.Svc.RegenerateRecoveryCodes(ctx, w.p, password, w.code(), meta)
	must(t, err)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[0], meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), fresh[0], meta)
	must(t, err)

	// A recovery code belongs to one user.
	bob := &mfaWorld{world: w.world}
	bob.user = bob.register("bob@example.com")
	bob.p = bob.principal(bob.login("bob@example.com"))
	bob.enrol()
	_, _, err = w.Svc.LoginMFA(ctx, w.app, bob.challenge(), fresh[1], meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
}

func TestMFALimitsGuesses(t *testing.T) {
	w := newMFAWorld(t)
	token := w.challenge()
	guess := func(code string) error {
		_, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, meta)
		return err
	}
	for range 3 {
		wantErr(t, guess(w.wrongCode()), domain.ErrInvalidMFACode)
	}
	// Nothing an attacker who knows the password can do resets the count.
	token = w.challenge()
	must(t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
	token = w.challenge()
	if got := w.record().Failures; got != 3 {
		t.Fatalf("got %d failures after a password reset, want 3", got)
	}
	for guesses := 3; w.record().LockedUntil == nil; guesses++ {
		if guesses > 10 {
			t.Fatal("MFA never locked")
		}
		wantErr(t, guess(w.wrongCode()), domain.ErrInvalidMFACode)
	}
	if got := w.record().Failures; got != 5 {
		t.Fatalf("locked after %d guesses, want 5", got)
	}
	// Now even the right code and the recovery codes are refused.
	err := guess(w.code())
	wantErr(t, err, domain.ErrAccountLocked)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["retry_after_seconds"] == "" {
		t.Fatal("want to know when to try again")
	}
	wantErr(t, guess(w.recovery[0]), domain.ErrAccountLocked)
	wantErr(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta), domain.ErrAccountLocked)
	if w.events("user.mfa.locked") != 1 {
		t.Fatal("the lock was not audited")
	}

	// Each lock in a row is twice as long as the last, up to 24 hours. The
	// first lasts 10 minutes in tests.
	for _, want := range []time.Duration{20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute,
		320 * time.Minute, 640 * time.Minute, 1280 * time.Minute, 24 * time.Hour, 24 * time.Hour} {
		w.Clock.Advance(w.record().LockedUntil.Sub(w.Clock.Now()))
		token = w.challenge()
		for range 5 {
			wantErr(t, guess(w.wrongCode()), domain.ErrInvalidMFACode)
		}
		if got := w.record().LockedUntil.Sub(w.Clock.Now()); got != want {
			t.Fatalf("locked for %v, want %v", got, want)
		}
	}

	// A correct code clears the count.
	w.Clock.Advance(24 * time.Hour)
	token = w.challenge()
	must(t, guess(w.code()))
	if rec := w.record(); rec.Failures != 0 || rec.LockedUntil != nil {
		t.Fatal("a correct code did not clear the count")
	}

	// So does an administrator.
	w.Clock.Advance(time.Minute)
	token = w.challenge()
	for range 5 {
		wantErr(t, guess(w.wrongCode()), domain.ErrInvalidMFACode)
	}
	wantErr(t, guess(w.code()), domain.ErrAccountLocked)
	_, err = w.Svc.UnlockUser(ctx, w.tenant.ID, w.user.ID, meta)
	must(t, err)
	must(t, guess(w.code()))
}

// lastToken returns the newest emailed token with this prefix.
func (w *world) lastToken(prefix string) string {
	w.t.Helper()
	msgs := w.Mail.Messages
	for i := len(msgs) - 1; i >= 0; i-- {
		for _, f := range strings.Fields(msgs[i].Body) {
			if strings.HasPrefix(f, prefix) {
				return f
			}
		}
	}
	w.t.Fatalf("no emailed token starts with %s", prefix)
	return ""
}

// Guesses sent at the same moment must not get more attempts than guesses sent
// one by one, whether the count starts at zero or a lock has just run out.
func TestMFALimitsParallelGuesses(t *testing.T) {
	for _, start := range []string{"from zero", "after a lock"} {
		t.Run(start, func(t *testing.T) {
			w := newMFAWorld(t)
			token := w.challenge()
			if start == "after a lock" {
				for range 5 {
					_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.wrongCode(), meta)
					wantErr(t, err, domain.ErrInvalidMFACode)
				}
				w.Clock.Advance(w.record().LockedUntil.Sub(w.Clock.Now()))
				token = w.challenge()
			}
			before, wrong := w.record().Failures, w.wrongCode()
			audited := w.events("user.mfa.failed")
			w.race(100, func() error {
				_, _, err := w.Svc.LoginMFA(ctx, w.app, token, wrong, meta)
				return err
			})
			checked := w.events("user.mfa.failed") - audited
			if got := w.record().Failures - before; got > 5 || checked > 5 || got != checked {
				t.Fatalf("%d guesses counted and %d checked, want the same number and at most 5", got, checked)
			}
		})
	}
}

func TestMFATokenIsBound(t *testing.T) {
	w := newMFAWorld(t)
	otherApp, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	_, foreignApp, _ := w.newTenant("globex")
	try := func(app *domain.Application, token string) error {
		_, _, err := w.Svc.LoginMFA(ctx, app, token, w.code(), meta)
		return err
	}
	token := w.challenge()
	for name, bad := range map[string]error{
		"another application": try(otherApp.Application, token),
		"another tenant":      try(foreignApp, token),
		"damaged":             try(w.app, token[:len(token)-4]+"AAAA"),
		"empty":               try(w.app, ""),
		"a stored secret":     try(w.app, w.record().TOTPSecret),
	} {
		if !errors.Is(bad, domain.ErrInvalidMFAToken) {
			t.Errorf("%s: got %v, want ErrInvalidMFAToken", name, bad)
		}
	}
	if w.record().Failures != 0 {
		t.Error("a bad token must not use up the user's attempts")
	}

	w.Clock.Advance(5 * time.Minute)
	wantErr(t, try(w.app, token), domain.ErrInvalidMFAToken)

	for name, change := range map[string]func(){
		"password change": func() {
			must(t, w.Svc.ChangePassword(ctx, w.p, password, "another good passphrase", meta))
		},
		"new MFA setup": func() {
			must(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta))
			w.enrol()
		},
		"disabled user": func() {
			_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, w.user.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(t, err)
		},
		"deleted user": func() { must(t, w.Svc.DeleteUser(ctx, w.tenant.ID, w.user.ID, meta)) },
	} {
		t.Run(name, func(t *testing.T) {
			w = newMFAWorld(t)
			token := w.challenge()
			w.Clock.Advance(time.Minute)
			change()
			before := w.sessions()
			if err := try(w.app, token); !errors.Is(err, domain.ErrInvalidMFAToken) {
				t.Fatalf("got %v, want ErrInvalidMFAToken", err)
			}
			if w.sessions() != before {
				t.Fatal("an old token opened a session")
			}
		})
	}
}

func TestMFADisableAndReset(t *testing.T) {
	w := newMFAWorld(t)
	wantErr(t, w.Svc.DisableMFA(ctx, w.p, "wrong password", w.code(), meta), domain.ErrInvalidCredentials)
	wantErr(t, w.Svc.DisableMFA(ctx, w.p, password, w.wrongCode(), meta), domain.ErrInvalidMFACode)
	w.challenge()
	must(t, w.Svc.DisableMFA(ctx, w.p, password, w.recovery[0], meta))
	w.login(w.user.Email)
	wantErr(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta), domain.ErrMFANotEnabled)
	_, err := w.Svc.RegenerateRecoveryCodes(ctx, w.p, password, w.code(), meta)
	wantErr(t, err, domain.ErrMFANotEnabled)

	w.enrol()
	token := w.challenge()
	other, _, _ := w.newTenant("globex")
	wantErr(t, w.Svc.ResetUserMFA(ctx, other.ID, w.user.ID, meta), domain.ErrNotFound)
	must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
	wantErr(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta), domain.ErrMFANotEnabled)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	w.login(w.user.Email)
	if w.events("user.mfa.disabled") != 1 || w.events("user.mfa.reset") != 1 {
		t.Fatal("turning MFA off was not audited")
	}
	// The owner is told each time, in case it was someone else.
	var on, off int
	for _, m := range w.Mail.Messages {
		on += strings.Count(m.Subject, "turned on")
		off += strings.Count(m.Subject, "turned off")
	}
	if on != 2 || off != 2 {
		t.Fatalf("sent %d on and %d off emails, want 2 of each", on, off)
	}
}

func TestMFAAuthorize(t *testing.T) {
	w := newMFAWorld(t)
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, AllowedOrigins: &[]string{"https://app.example.com"}}, meta)
	must(t, err)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb", State: "s",
		Scope: "openid", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}

	before := w.sessions()
	res, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", meta)
	token := challengeFrom(t, res == nil, err)
	if w.sessions() != before {
		t.Fatal("the password alone opened a session")
	}
	_, err = w.Svc.AuthorizeWithMFA(ctx, req, token, w.wrongCode(), "", meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	// The second step checks the request and origin again.
	_, err = w.Svc.AuthorizeWithMFA(ctx, req, token, w.code(), "https://evil.example", meta)
	wantErr(t, err, domain.ErrOriginNotAllowed)
	evil, noPKCE := req, req
	evil.RedirectURI, noPKCE.CodeChallenge = "https://evil.example/cb", ""
	_, err = w.Svc.AuthorizeWithMFA(ctx, evil, token, w.code(), "", meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	if _, err = w.Svc.AuthorizeWithMFA(ctx, noPKCE, token, w.code(), "", meta); err == nil {
		t.Fatal("PKCE was not required")
	}
	if w.record().Failures != 1 || w.sessions() != before {
		t.Fatal("a rejected request must not use an attempt or open a session")
	}

	res, err = w.Svc.AuthorizeWithMFA(ctx, req, token, w.code(), "https://app.example.com", meta)
	must(t, err)
	tok, scope, err := w.Svc.ExchangeCode(ctx, app.Application, res.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	if tok.IDToken == "" || scope != "openid" || res.State != "s" || w.sessions() != before+1 {
		t.Fatal("the right code must complete the sign-in")
	}
}

// Each API passes on whatever fields it received, so a request that mixes the
// two steps must be refused rather than guessed at.
func TestAuthorizeUserNeverMixesTheSteps(t *testing.T) {
	w := newMFAWorld(t)
	token, code, email := w.challenge(), w.code(), w.user.Email
	for name, in := range map[string]service.SignInInput{
		"token and password": {MFAToken: token, MFACode: code, Password: password},
		"token and email":    {MFAToken: token, MFACode: code, Email: email},
		"code and password":  {MFACode: code, Email: email, Password: password},
		"only a code":        {MFACode: code},
		"token, no code":     {MFAToken: token, Email: email, Password: password},
	} {
		_, err := w.Svc.AuthorizeUser(ctx, service.AuthorizeRequest{}, in, "", meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" || !strings.Contains(de.Message, "mfa_token") {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
	if w.record().Failures != 0 {
		t.Error("a malformed request must not use an attempt")
	}
}

// The tutorial-compatible protocol has no second step, so it must refuse users
// who have MFA, including ones who turn it on partway through a sign-in.
func TestMFABlocksLegacySignIn(t *testing.T) {
	w := &mfaWorld{world: newWorld(t, withMFA)}
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
		RedirectURIs: &[]string{"https://app.example.com/cb"}}, meta)
	must(t, err)
	verifier := []byte("0123456789abcdef0123456789abcdef")
	u, err := w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
		base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
	must(t, err)
	w.user = u.User
	verify := func() (string, error) {
		id, challenge, _, err := w.Svc.LegacyChallenge(ctx, app.Application, "ada")
		must(t, err)
		mac := hmac.New(sha256.New, verifier)
		mac.Write(challenge)
		return w.Svc.LegacyVerify(ctx, app.Application, "ada", id, mac.Sum(nil), meta)
	}
	authorize := func(login string) error {
		_, err := w.Svc.LegacyAuthorize(ctx, login, service.AuthorizeRequest{ClientID: app.ClientID,
			RedirectURI: "https://app.example.com/cb", ResponseType: "code"}, meta)
		return err
	}

	// It works without MFA, so the refusals below are because of MFA.
	login, err := verify()
	must(t, err)
	must(t, authorize(login))

	halfway, err := verify()
	must(t, err)
	must(t, w.Svc.ForgotPassword(ctx, app.Application, "ada@example.com", meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
	w.p = w.principal(w.login("ada@example.com"))
	w.enrol()
	before := w.sessions()

	if err := authorize(halfway); err == nil {
		t.Fatal("a legacy sign-in that began before MFA was turned on got a code")
	}
	_, err = verify()
	wantErr(t, err, domain.ErrInvalidCredentials)
	if w.sessions() != before {
		t.Fatal("legacy sign-in opened a session")
	}
}

// failingMFA stands in for a database that cannot read MFA records.
type failingMFA struct {
	store.Store
	err error
}

func (f *failingMFA) GetMFA(c context.Context, tenantID, userID string) (*domain.MFA, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.Store.GetMFA(c, tenantID, userID)
}

// If Chabi cannot tell whether a user has MFA, or cannot check their code, they
// must not get in with just a password.
func TestMFAFailsClosed(t *testing.T) {
	st := &failingMFA{Store: memory.New()}
	w := newMFAWorldOn(t, st)
	token, before := w.challenge(), w.sessions()
	check := func(name string, svc *service.Service) {
		t.Helper()
		tok, u, err := svc.Login(ctx, w.app, w.user.Email, password, meta)
		if err == nil || tok != nil || u != nil || errors.Is(err, domain.ErrMFARequired) {
			t.Errorf("%s: login got %v", name, err)
		}
		if tok, _, err := svc.LoginMFA(ctx, w.app, token, w.code(), meta); err == nil || tok != nil {
			t.Errorf("%s: second step got %v", name, err)
		}
		if w.sessions() != before {
			t.Errorf("%s: a session was opened", name)
		}
	}

	st.err = errors.New("database unavailable")
	check("database error", w.Svc)
	st.err = nil

	keyless := testutil.NewEnv(t, st, func(o *service.Options) { o.Clock = w.Clock.Now })
	check("no key", keyless.Svc)
	_, err := keyless.Svc.BeginTOTP(ctx, w.p, password, meta)
	wantErr(t, err, domain.ErrMFAUnavailable)

	// With the wrong key, sign-in gets as far as asking for a code. No code can
	// be accepted, and none of the user's attempts are used.
	wrongKey := testutil.NewEnv(t, st, func(o *service.Options) {
		o.Clock, o.MFAKey = w.Clock.Now, strings.Repeat("x", 32)
	})
	_, _, err = wrongKey.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	other := challengeFrom(t, true, err)
	for _, code := range []string{w.code(), w.recovery[0]} {
		if tok, _, err := wrongKey.Svc.LoginMFA(ctx, w.app, other, code, meta); err == nil || tok != nil {
			t.Errorf("wrong key: second step got %v", err)
		}
	}
	if w.sessions() != before || w.record().Failures != 0 {
		t.Error("the wrong key opened a session or used up the user's attempts")
	}
}

func TestMFAKeyIsChecked(t *testing.T) {
	_, err := service.New(memory.New(), testutil.KeyRing(t), nil, service.Options{Issuer: "https://id.test", MFAKey: "short"}, nil)
	if err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("want an error that does not include the key, got %v", err)
	}
}

// Doubling the lock time must not overflow: a negative time would not lock.
func TestMFALockStaysAtItsLimit(t *testing.T) {
	for _, failures := range []int{499, 1_000_004} {
		w := newMFAWorld(t)
		rec := w.record()
		rec.Failures = failures
		must(t, w.Store.UpdateMFA(ctx, rec))
		_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.wrongCode(), meta)
		wantErr(t, err, domain.ErrInvalidMFACode)
		if until := w.record().LockedUntil; until == nil || until.Sub(w.Clock.Now()) != 24*time.Hour {
			t.Fatalf("after %d failures: locked until %v, want 24 hours from now", failures+1, until)
		}
	}
}

// Someone who can write to the database, but does not have the key, must not
// be able to give another user a second factor that they control.
func TestMFADataCannotBeCopiedToAnotherUser(t *testing.T) {
	attacker := newMFAWorld(t)
	victim := &mfaWorld{world: attacker.world}
	victim.user = victim.register("victim@example.com")
	victim.p = victim.principal(victim.login("victim@example.com"))
	victim.enrol()

	rec := victim.record()
	rec.RecoveryHashes = attacker.record().RecoveryHashes
	must(t, victim.Store.UpdateMFA(ctx, rec))
	_, _, err := victim.Svc.LoginMFA(ctx, victim.app, victim.challenge(), attacker.recovery[0], meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	// The secret cannot be updated, so replace the whole record and keep its ID.
	rec = victim.record()
	must(t, victim.Store.DeleteMFA(ctx, rec))
	rec.TOTPSecret = attacker.record().TOTPSecret
	must(t, victim.Store.CreateMFA(ctx, rec))
	victim.Clock.Advance(time.Minute)
	if tok, _, err := victim.Svc.LoginMFA(ctx, victim.app, victim.challenge(), attacker.code(), meta); err == nil || tok != nil {
		t.Fatal("a copied secret was accepted")
	}
}
