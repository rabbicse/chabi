package service_test

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// passwordless adds a user with no password, as a social sign-up does.
func (w *world) passwordless(email string) *domain.User {
	w.t.Helper()
	now := w.Clock.Now()
	u := &domain.User{ID: security.NewID(), TenantID: w.tenant.ID, Email: email, Status: domain.StatusActive,
		EmailVerified: true, CreatedAt: now, UpdatedAt: now}
	must(w.t, w.Store.CreateUser(ctx, u))
	return u
}

func TestPasswordlessUserCannotUsePassword(t *testing.T) {
	w := newWorld(t, nil)
	u := w.passwordless("nopw@example.com")
	for _, pw := range []string{"", password} {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, pw, meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	// Failures are counted: MaxFailedLogins is 3, two are used.
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, "x", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	got, _ := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
	if got.LockedUntil == nil {
		t.Fatalf("the user should be locked after %d failures: %+v", 3, got)
	}
}

func TestPasswordlessUserCostsAPasswordCheck(t *testing.T) {
	w := newWorld(t, func(o *service.Options) { o.PBKDF2Iterations = 200_000; o.MaxFailedLogins = 1000 })
	ada := w.register("ada@example.com")
	nopw := w.passwordless("nopw@example.com")
	best := func(email string) time.Duration {
		min := time.Hour
		for range 5 {
			start := time.Now()
			_, _, err := w.Svc.Login(ctx, w.app, email, "wrong password!", meta)
			wantErr(t, err, domain.ErrInvalidCredentials)
			if d := time.Since(start); d < min {
				min = d
			}
		}
		return min
	}
	wrong, none := best(ada.Email), best(nopw.Email)
	if none*2 < wrong {
		t.Fatalf("password-less attempt took %v, a wrong password %v: it skips the hash", none, wrong)
	}
}

func TestPasswordlessUser(t *testing.T) {
	st := memory.New()
	p := &stubPake{}
	w := &opaqueWorld{pake: p}
	env := testutil.NewEnv(t, st, func(o *service.Options) { withMFA(o); o.OPAQUE, o.OPAQUEKey = p, opaqueKey })
	w.world = &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	u := w.passwordless("nopw@example.com")
	// A signed-in session of a user who then has no password (a social
	// sign-up opens its session the same way).
	ada := w.register("ada@example.com")
	sess := w.login(ada.Email)
	ada.PasswordHash = ""
	must(t, w.Store.UpdateUser(ctx, ada, time.Time{}))

	// OPAQUE start gives a fake answer, never an error that reveals the user.
	if _, err := w.Svc.OPAQUELoginStart(ctx, w.app, u.Email, ke1, meta); err != nil {
		t.Fatal(err)
	}
	if len(p.fakeIDs) != 1 || len(p.credIDs) != 0 {
		t.Fatalf("expected a fake OPAQUE login: fake %v real %v", p.fakeIDs, p.credIDs)
	}

	pr := w.principal(sess)
	setup, err := w.Svc.BeginTOTP(ctx, pr, "", meta)
	must(t, err)
	if setup == nil {
		t.Fatal("no setup")
	}
	w.Clock.Advance(service.RecentSignIn + time.Second)
	_, err = w.Svc.BeginTOTP(ctx, pr, "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	// A recent sign-in is enough to set a first password (Ruling 17).
	w.Clock.Advance(-service.RecentSignIn - time.Second)
	must(t, w.Svc.ChangePassword(ctx, pr, "", "first password 123", meta))
	w.Clock.Advance(service.RecentSignIn + time.Second)

	// Reset sets a password, and password sign-in then works.
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
	w.login(u.Email)
}
