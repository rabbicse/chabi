package service_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// policyServer gives the service the server's default limits (8 characters,
// 5 wrong passwords, 15 minutes) and an MFA key.
func policyServer(o *service.Options) {
	o.MFAKey, o.PasswordMinLength, o.MaxFailedLogins, o.LockoutDuration = mfaKey, 8, 5, 15*time.Minute
}

func wantPolicyValues(t *testing.T, what string, got, want service.PolicyValues) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %+v, want %+v", what, got, want)
	}
}

func (w *world) storedTenant(id string) *domain.Tenant {
	w.t.Helper()
	tn, err := w.Store.GetTenant(ctx, id)
	must(w.t, err)
	return tn
}

func TestTenantPolicyReadAndUpdate(t *testing.T) {
	w := newWorld(t, policyServer)
	p, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	wantPolicyValues(t, "stored", p.PolicyValues, service.PolicyValues{MFARequired: "off", SignUp: "open"})
	wantPolicyValues(t, "effective", p.Effective, service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 900})
	wantLimits := service.PolicyLimits{
		PasswordMinLength: service.PolicyRange{Min: 8, Max: 128},
		MaxFailedLogins:   service.PolicyRange{Min: 3, Max: 5},
		LockoutSeconds:    service.PolicyRange{Min: 900, Max: 86400},
	}
	if p.Limits != wantLimits {
		t.Fatalf("limits = %+v, want %+v", p.Limits, wantLimits)
	}
	if want := service.ETag(w.storedTenant(w.tenant.ID)); p.ETag != want {
		t.Fatalf("policy ETag %s, want the tenant's %s", p.ETag, want)
	}

	// The representation, as the transports serve it.
	b, err := json.Marshal(p)
	must(t, err)
	var got map[string]any
	must(t, json.Unmarshal(b, &got))
	want := map[string]any{
		"mfa_required": "off", "password_min_length": 0.0, "max_failed_logins": 0.0, "lockout_seconds": 0.0, "sign_up": "open",
		"effective": map[string]any{"mfa_required": "off", "password_min_length": 8.0, "max_failed_logins": 5.0, "lockout_seconds": 900.0, "sign_up": "open"},
		"limits": map[string]any{
			"password_min_length": map[string]any{"min": 8.0, "max": 128.0},
			"max_failed_logins":   map[string]any{"min": 3.0, "max": 5.0},
			"lockout_seconds":     map[string]any{"min": 900.0, "max": 86400.0},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("representation %s", b)
	}

	// A partial update changes only the field it names.
	p, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{PasswordMinLength: ptr(12)}, meta)
	must(t, err)
	wantPolicyValues(t, "stored after update", p.PolicyValues, service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 12})
	wantPolicyValues(t, "effective after update", p.Effective, service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 5, LockoutSeconds: 900})
	stored := w.storedTenant(w.tenant.ID)
	if stored.MFARequired != "off" || stored.PasswordMinLength != 12 || stored.MaxFailedLogins != 0 || stored.LockoutSeconds != 0 ||
		stored.Name != w.tenant.Name || stored.Status != w.tenant.Status {
		t.Fatalf("stored tenant after a partial update: %+v", stored)
	}
	if p.ETag != service.ETag(stored) {
		t.Fatalf("policy ETag %s, want the tenant's %s", p.ETag, service.ETag(stored))
	}

	// One audit event, with the new and the old values.
	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "tenant.policy.updated"}, store.Page{Limit: 10})
	must(t, err)
	if n != 1 || len(evs) != 1 {
		t.Fatalf("%d tenant.policy.updated events, want 1", n)
	}
	wantMD := map[string]string{
		"mfa_required": "off", "password_min_length": "12", "max_failed_logins": "0", "lockout_seconds": "0", "sign_up": "open",
		"mfa_required_was": "off", "password_min_length_was": "0", "max_failed_logins_was": "0", "lockout_seconds_was": "0", "sign_up_was": "open",
	}
	if evs[0].TargetID != w.tenant.ID || !reflect.DeepEqual(evs[0].Metadata, wantMD) {
		t.Fatalf("audit event target %q metadata %v, want %q %v", evs[0].TargetID, evs[0].Metadata, w.tenant.ID, wantMD)
	}

	// An If-Match that does not match changes nothing.
	_, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MFARequired: ptr("all")}, ifMatch(`"not-the-tag"`))
	wantPrecondition(t, err)
	if after := w.storedTenant(w.tenant.ID); !reflect.DeepEqual(after, stored) {
		t.Fatalf("a failed precondition changed the tenant: %+v", after)
	}
	if w.events("tenant.policy.updated") != 1 {
		t.Fatal("a failed precondition was audited")
	}

	// The tenant's ETag is the policy's, so it works as If-Match.
	p, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MFARequired: ptr("all"), MaxFailedLogins: ptr(3), LockoutSeconds: ptr(3600)},
		ifMatch(service.ETag(stored)))
	must(t, err)
	wantPolicyValues(t, "stored", p.PolicyValues, service.PolicyValues{MFARequired: "all", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
	wantPolicyValues(t, "effective", p.Effective, service.PolicyValues{MFARequired: "all", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
	if stored = w.storedTenant(w.tenant.ID); p.ETag != service.ETag(stored) {
		t.Fatalf("policy ETag %s, want the tenant's %s", p.ETag, service.ETag(stored))
	}
	got2, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	if !reflect.DeepEqual(got2, p) {
		t.Fatalf("read %+v after update %+v", got2, p)
	}
	if w.events("tenant.policy.updated") != 2 {
		t.Fatal("the second update was not audited")
	}

	if _, err := w.Svc.GetTenantPolicy(ctx, "no-such-tenant"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}
	if _, err := w.Svc.UpdateTenantPolicy(ctx, "no-such-tenant", service.TenantPolicyInput{PasswordMinLength: ptr(10)}, meta); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}
}

// TestTenantPolicyBounds pins R8: a tenant can only tighten the server's
// limits, within fixed ceilings, and 0 always means "follow the server".
func TestTenantPolicyBounds(t *testing.T) {
	w := newWorld(t, policyServer)
	refused := []struct {
		field string
		in    service.TenantPolicyInput
	}{
		{"password_min_length", service.TenantPolicyInput{PasswordMinLength: ptr(7)}},
		{"password_min_length", service.TenantPolicyInput{PasswordMinLength: ptr(129)}},
		{"password_min_length", service.TenantPolicyInput{PasswordMinLength: ptr(-1)}},
		{"max_failed_logins", service.TenantPolicyInput{MaxFailedLogins: ptr(2)}},
		{"max_failed_logins", service.TenantPolicyInput{MaxFailedLogins: ptr(6)}},
		{"max_failed_logins", service.TenantPolicyInput{MaxFailedLogins: ptr(-1)}},
		{"lockout_seconds", service.TenantPolicyInput{LockoutSeconds: ptr(899)}},
		{"lockout_seconds", service.TenantPolicyInput{LockoutSeconds: ptr(86401)}},
		{"lockout_seconds", service.TenantPolicyInput{LockoutSeconds: ptr(-1)}},
		{"mfa_required", service.TenantPolicyInput{MFARequired: ptr("sometimes")}},
		{"mfa_required", service.TenantPolicyInput{MFARequired: ptr("")}},
	}
	before := w.storedTenant(w.tenant.ID)
	for _, c := range refused {
		_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, c.in, meta)
		wantField(t, err, c.field)
	}
	if after := w.storedTenant(w.tenant.ID); !reflect.DeepEqual(after, before) {
		t.Fatalf("a refused update changed the tenant: %+v", after)
	}
	if w.events("tenant.policy.updated") != 0 {
		t.Fatal("a refused update was audited")
	}

	accepted := []service.TenantPolicyInput{
		{PasswordMinLength: ptr(8)}, {PasswordMinLength: ptr(128)}, {PasswordMinLength: ptr(0)},
		{MaxFailedLogins: ptr(3)}, {MaxFailedLogins: ptr(5)}, {MaxFailedLogins: ptr(0)},
		{LockoutSeconds: ptr(900)}, {LockoutSeconds: ptr(86400)}, {LockoutSeconds: ptr(0)},
		{MFARequired: ptr("off")}, {MFARequired: ptr("admins")}, {MFARequired: ptr("all")},
	}
	for _, in := range accepted {
		if _, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, in, meta); err != nil {
			t.Fatalf("%+v refused: %v", in, err)
		}
	}

	// With a server threshold of 2, the tenant can only follow it.
	w2 := newWorld(t, func(o *service.Options) { policyServer(o); o.MaxFailedLogins = 2 })
	for n := -1; n <= 6; n++ {
		_, err := w2.Svc.UpdateTenantPolicy(ctx, w2.tenant.ID, service.TenantPolicyInput{MaxFailedLogins: ptr(n)}, meta)
		if n == 0 || n == 2 {
			must(t, err)
		} else {
			wantField(t, err, "max_failed_logins")
		}
	}
	p, err := w2.Svc.GetTenantPolicy(ctx, w2.tenant.ID)
	must(t, err)
	if p.Limits.MaxFailedLogins != (service.PolicyRange{Min: 2, Max: 2}) {
		t.Fatalf("threshold limits %+v, want 2-2", p.Limits.MaxFailedLogins)
	}
}

// TestEffectivePolicyNeverWeakerThanServer pins R8 and Review Focus 4: a
// server limit raised after a tenant stored a value wins, without the record
// being rewritten, and an unknown stored mfa_required counts as all.
func TestEffectivePolicyNeverWeakerThanServer(t *testing.T) {
	st := memory.New()
	at := time.Now().UTC().Truncate(time.Second)
	records := []*domain.Tenant{
		{ID: "t-older", Slug: "older", Name: "older", MFARequired: "off", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 900},
		{ID: "t-strict", Slug: "strict", Name: "strict", MFARequired: "admins", PasswordMinLength: 16, MaxFailedLogins: 2, LockoutSeconds: 7200},
		{ID: "t-newer", Slug: "newer", Name: "newer", MFARequired: "something-new"},
	}
	for _, r := range records {
		r.Status, r.CreatedAt, r.UpdatedAt = domain.StatusActive, at, at
		must(t, st.CreateTenant(ctx, r))
	}
	written := map[string]*domain.Tenant{}
	for _, r := range records {
		tn, err := st.GetTenant(ctx, r.ID)
		must(t, err)
		written[r.ID] = tn
	}

	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.PasswordMinLength, o.MaxFailedLogins, o.LockoutDuration = 12, 3, 30*time.Minute
	})
	cases := []struct {
		id                string
		stored, effective service.PolicyValues
	}{
		{"t-older",
			service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 900},
			service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800}},
		{"t-strict",
			service.PolicyValues{MFARequired: "admins", SignUp: "open", PasswordMinLength: 16, MaxFailedLogins: 2, LockoutSeconds: 7200},
			service.PolicyValues{MFARequired: "admins", SignUp: "open", PasswordMinLength: 16, MaxFailedLogins: 2, LockoutSeconds: 7200}},
		{"t-newer",
			service.PolicyValues{MFARequired: "something-new", SignUp: "open"},
			service.PolicyValues{MFARequired: "all", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800}},
	}
	for _, c := range cases {
		p, err := env.Svc.GetTenantPolicy(ctx, c.id)
		must(t, err)
		wantPolicyValues(t, c.id+" stored", p.PolicyValues, c.stored)
		wantPolicyValues(t, c.id+" effective", p.Effective, c.effective)
		tn, err := st.GetTenant(ctx, c.id)
		must(t, err)
		if !reflect.DeepEqual(tn, written[c.id]) {
			t.Fatalf("%s: reading the policy rewrote the record: %+v", c.id, tn)
		}
	}

	// A partial update that does not name a value now below the server's
	// keeps it as stored.
	p, err := env.Svc.UpdateTenantPolicy(ctx, "t-older", service.TenantPolicyInput{LockoutSeconds: ptr(3600)}, meta)
	must(t, err)
	wantPolicyValues(t, "stored after update", p.PolicyValues, service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 3600})
	wantPolicyValues(t, "effective after update", p.Effective, service.PolicyValues{MFARequired: "off", SignUp: "open", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
}

// TestTenantMFARuleNeedsTheKey pins R14 (first half): without CHABI_MFA_KEY
// nobody can set up MFA, so a tenant cannot require it.
func TestTenantMFARuleNeedsTheKey(t *testing.T) {
	w := newWorld(t, func(o *service.Options) { policyServer(o); o.MFAKey = "" })
	for _, v := range []string{"all", "admins"} {
		_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MFARequired: ptr(v)}, meta)
		wantErr(t, err, domain.ErrMFAUnavailable)
	}
	if got := w.storedTenant(w.tenant.ID).MFARequired; got != "off" {
		t.Fatalf("mfa_required is %q after refusals", got)
	}
	p, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MFARequired: ptr("off"), PasswordMinLength: ptr(10)}, meta)
	must(t, err)
	if p.MFARequired != "off" || p.PasswordMinLength != 10 {
		t.Fatalf("policy %+v", p.PolicyValues)
	}

	// With the key, both are accepted.
	wk := newWorld(t, policyServer)
	for _, v := range []string{"all", "admins"} {
		if _, err := wk.Svc.UpdateTenantPolicy(ctx, wk.tenant.ID, service.TenantPolicyInput{MFARequired: ptr(v)}, meta); err != nil {
			t.Fatalf("%s with the key: %v", v, err)
		}
	}

	// R14, second half: the rule is stored, then the server runs without
	// the key. A covered user cannot sign in, and nothing is opened.
	st := &openedStore{Store: memory.New()}
	ws := newWorldOn(t, st, policyServer)
	u := ws.register("ada@example.com")
	ws.setPolicy(ws.tenant.ID, mfaRule("all"))
	ws.Env = testutil.NewEnv(t, st, func(o *service.Options) { policyServer(o); o.MFAKey = "" })
	q := ws.quietFrom(st, u.Email)
	tok, got, err := ws.Svc.Login(ctx, ws.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrMFAUnavailable)
	if tok != nil || got != nil {
		t.Fatal("a sign-in without the key returned tokens or the user")
	}
	q.check(t)
}

// TestTenantPolicyLockoutRoundsUp pins the ceil rule for a server lockout
// that is not a whole number of seconds: the lowest lockout a tenant can
// store is the server's rounded up, the effective value is shown rounded up,
// and the lock that is enforced is the server's own 900.5 seconds.
func TestTenantPolicyLockoutRoundsUp(t *testing.T) {
	w := newWorld(t, func(o *service.Options) { policyServer(o); o.LockoutDuration = 900500 * time.Millisecond })
	p, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	if p.Limits.LockoutSeconds != (service.PolicyRange{Min: 901, Max: 86400}) {
		t.Fatalf("lockout limits %+v, want 901-86400", p.Limits.LockoutSeconds)
	}
	if p.Effective.LockoutSeconds != 901 {
		t.Fatalf("effective lockout %d seconds, want 901", p.Effective.LockoutSeconds)
	}
	_, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{LockoutSeconds: ptr(900)}, meta)
	wantField(t, err, "lockout_seconds")

	// The lock itself lasts exactly the server's duration.
	u := w.register("ada@example.com")
	for range 5 {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong password!", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	wantLockedFor(t, storedLock(w, u)(), w.Clock.Now(), 900500*time.Millisecond)

	p, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{LockoutSeconds: ptr(901)}, meta)
	must(t, err)
	if p.Effective.LockoutSeconds != 901 {
		t.Fatalf("effective lockout %d seconds after storing 901, want 901", p.Effective.LockoutSeconds)
	}
}

// passwordOf returns a password of n characters that passes every fixed check.
func passwordOf(n int) string { return "tulip-river-meadow-stone"[:n] }

// wantMinimum fails unless err refuses the password as shorter than n.
func wantMinimum(t *testing.T, err error, n int) {
	t.Helper()
	var de *domain.Error
	want := "must be at least " + strconv.Itoa(n) + " characters"
	if !errors.As(err, &de) || de.Code != "validation_failed" || de.Details["password"] != want {
		t.Fatalf("got %v, want validation_failed on password: %q", err, want)
	}
}

// plainTenant is a second tenant on w's server, with no policy.
func plainTenant(w *world) *world {
	p := &world{Env: w.Env, t: w.t}
	p.tenant, p.app, p.secret = p.newTenant("plain")
	return p
}

// TestTenantPasswordMinimumOnEveryPath pins R9: a tenant's minimum applies
// wherever a password is set, and a tenant with no policy keeps the
// server's.
func TestTenantPasswordMinimumOnEveryPath(t *testing.T) {
	w := newWorld(t, policyServer)
	_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{PasswordMinLength: ptr(12)}, meta)
	must(t, err)
	for _, c := range []struct {
		w   *world
		min int
	}{{w, 12}, {plainTenant(w), 8}} {
		n := 0
		email := func() string { n++; return "user" + strconv.Itoa(n) + "@example.com" }
		changer := c.w.register(email())
		p := c.w.principal(c.w.login(changer.Email))
		current := password
		resetter := c.w.register(email())
		paths := []struct {
			name string
			set  func(string) error
		}{
			{"Register", func(pw string) error {
				_, err := c.w.Svc.Register(ctx, c.w.app, service.RegisterInput{Email: email(), Password: pw}, meta)
				return err
			}},
			{"AdminCreateUser", func(pw string) error {
				_, err := c.w.Svc.AdminCreateUser(ctx, c.w.tenant.ID, service.UserInput{Email: ptr(email()), Password: ptr(pw)}, meta)
				return err
			}},
			{"ChangePassword", func(pw string) error {
				err := c.w.Svc.ChangePassword(ctx, p, current, pw, meta)
				if err == nil {
					current = pw
				}
				return err
			}},
			{"ResetPassword", func(pw string) error {
				must(t, c.w.Svc.ForgotPassword(ctx, c.w.app, resetter.Email, meta))
				return c.w.Svc.ResetPassword(ctx, c.w.lastToken("chp_"), pw, meta)
			}},
		}
		for _, path := range paths {
			if err := path.set(passwordOf(c.min - 1)); err == nil {
				t.Fatalf("%s %s: a password of %d characters was accepted", c.w.tenant.Slug, path.name, c.min-1)
			} else {
				wantMinimum(t, err, c.min)
			}
			if err := path.set(passwordOf(c.min)); err != nil {
				t.Fatalf("%s %s: a password of %d characters: %v", c.w.tenant.Slug, path.name, c.min, err)
			}
		}
	}
}

// TestResetWithShortPasswordKeepsToken pins R9: a reset refused for the
// tenant's minimum does not use up the token.
func TestResetWithShortPasswordKeepsToken(t *testing.T) {
	w := newWorld(t, policyServer)
	_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{PasswordMinLength: ptr(12)}, meta)
	must(t, err)
	u := w.register("ada@example.com")
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	token := w.lastToken("chp_")
	wantMinimum(t, w.Svc.ResetPassword(ctx, token, passwordOf(11), meta), 12)
	must(t, w.Svc.ResetPassword(ctx, token, passwordOf(12), meta))
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, passwordOf(12), meta)
	must(t, err)
	// The token is spent now, and an unknown one was never valid.
	wantErr(t, w.Svc.ResetPassword(ctx, token, passwordOf(12), meta), domain.ErrInvalidVerification)
	wantErr(t, w.Svc.ResetPassword(ctx, "chp_unknown", passwordOf(12), meta), domain.ErrInvalidVerification)
}

// lockCase is one tenant on a server with a threshold of 5 and a lockout of
// 15 minutes, and what the tenant enforces.
type lockCase struct {
	w         *world
	threshold int
	lockout   time.Duration
}

// lockCases gives w's tenant a threshold of 3 and 1800 seconds, and adds a
// second tenant with no policy, which follows the server.
func lockCases(t *testing.T, w *world) []lockCase {
	t.Helper()
	_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MaxFailedLogins: ptr(3), LockoutSeconds: ptr(1800)}, meta)
	must(t, err)
	return []lockCase{{w, 3, 30 * time.Minute}, {plainTenant(w), 5, 15 * time.Minute}}
}

func storedLock(w *world, u *domain.User) func() *time.Time {
	return func() *time.Time {
		w.t.Helper()
		stored, err := w.Store.GetUser(ctx, u.TenantID, u.ID)
		must(w.t, err)
		return stored.LockedUntil
	}
}

// lockAfter makes n wrong attempts and fails if any but the last one locks.
func lockAfter(t *testing.T, w *world, n int, attempt func(), lockedUntil func() *time.Time) {
	t.Helper()
	for i := 1; i <= n; i++ {
		if until := lockedUntil(); until != nil && w.Clock.Now().Before(*until) {
			t.Fatalf("%s: locked after %d wrong attempts, want %d", w.tenant.Slug, i-1, n)
		}
		attempt()
	}
}

func wantLockedFor(t *testing.T, until *time.Time, now time.Time, d time.Duration) {
	t.Helper()
	if until == nil || until.Sub(now) != d {
		t.Fatalf("locked until %v, want %v from %v", until, d, now)
	}
}

// wantRetryAfter fails unless err is account_locked with a retry time
// within a second of d.
func wantRetryAfter(t *testing.T, err error, d time.Duration) {
	t.Helper()
	wantErr(t, err, domain.ErrAccountLocked)
	var de *domain.Error
	errors.As(err, &de)
	s := int(d.Seconds())
	if got := de.Details["retry_after_seconds"]; got != strconv.Itoa(s) && got != strconv.Itoa(s+1) {
		t.Fatalf("retry_after_seconds %q, want about %d", got, s)
	}
}

// TestTenantLockoutOnEveryPath pins R10: the tenant's threshold and lockout
// apply to every way of proving a password or a second factor, and a tenant
// with no policy keeps the server's.
func TestTenantLockoutOnEveryPath(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		for _, c := range lockCases(t, newWorld(t, policyServer)) {
			u := c.w.register("ada@example.com")
			lockAfter(t, c.w, c.threshold, func() {
				_, _, err := c.w.Svc.Login(ctx, c.w.app, u.Email, "wrong password!", meta)
				wantErr(t, err, domain.ErrInvalidCredentials)
			}, storedLock(c.w, u))
			wantLockedFor(t, storedLock(c.w, u)(), c.w.Clock.Now(), c.lockout)
			_, _, err := c.w.Svc.Login(ctx, c.w.app, u.Email, password, meta)
			wantRetryAfter(t, err, c.lockout)
		}
	})
	t.Run("opaque", func(t *testing.T) {
		ow := newOPAQUEWorld(t, policyServer)
		for _, c := range lockCases(t, ow.world) {
			u := c.w.register("ada@example.com")
			ow.registerOPAQUE(u)
			// Each start gives out a ke2 and counts as an attempt.
			lockAfter(t, c.w, c.threshold, func() {
				_, err := c.w.Svc.OPAQUELoginStart(ctx, c.w.app, u.Email, ke1, meta)
				must(t, err)
			}, storedLock(c.w, u))
			wantLockedFor(t, storedLock(c.w, u)(), c.w.Clock.Now(), c.lockout)
			_, err := c.w.Svc.OPAQUELoginStart(ctx, c.w.app, u.Email, ke1, meta)
			wantRetryAfter(t, err, c.lockout)
		}
	})
	t.Run("mfa_code", func(t *testing.T) {
		for _, c := range lockCases(t, newWorld(t, policyServer)) {
			mw := &mfaWorld{world: c.w}
			mw.user = mw.register("ada@example.com")
			mw.p = mw.principal(mw.login(mw.user.Email))
			mw.enrol()
			rec := func() *time.Time { return mw.record().LockedUntil }
			// Each lock in a row is twice as long as the one before.
			for round := 1; round <= 2; round++ {
				token := mw.challenge()
				guess := func(code string) error {
					_, _, err := mw.Svc.LoginMFA(ctx, mw.app, token, code, meta)
					return err
				}
				lockAfter(t, c.w, c.threshold, func() { wantErr(t, guess(mw.wrongCode()), domain.ErrInvalidMFACode) }, rec)
				d := time.Duration(round) * c.lockout
				wantLockedFor(t, rec(), mw.Clock.Now(), d)
				wantRetryAfter(t, guess(mw.code()), d)
				mw.Clock.Advance(d)
			}
		}
	})
	t.Run("legacy", func(t *testing.T) {
		for _, c := range lockCases(t, newWorld(t, policyServer)) {
			app, _, err := c.w.Svc.CreateApplication(ctx, c.w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
				RedirectURIs: &[]string{"https://app.example.com/cb"}}, meta)
			must(t, err)
			u, err := c.w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
				base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")), meta)
			must(t, err)
			lockAfter(t, c.w, c.threshold, func() {
				id, _, _, err := c.w.Svc.LegacyChallenge(ctx, app.Application, "ada")
				must(t, err)
				_, err = c.w.Svc.LegacyVerify(ctx, app.Application, "ada", id, make([]byte, 32), meta)
				wantErr(t, err, domain.ErrInvalidCredentials)
			}, storedLock(c.w, u.User))
			wantLockedFor(t, storedLock(c.w, u.User)(), c.w.Clock.Now(), c.lockout)
			_, _, err = c.w.Svc.Login(ctx, c.w.app, u.Email, password, meta)
			wantRetryAfter(t, err, c.lockout)
		}
	})
	// A wrong password is counted before the tenant's policy is read, so a
	// policy that cannot be read does not let the attempt go uncounted.
	t.Run("read_fails", func(t *testing.T) {
		w, st := newPolicyWorld(t)
		u := w.register("ada@example.com")
		st.failTenant.Store(true)
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong password!", meta)
		if err == nil {
			t.Fatal("a wrong password was accepted")
		}
		st.failTenant.Store(false)
		if n := w.failedLogins(u); n != 1 {
			t.Fatalf("%d wrong passwords counted, want 1", n)
		}
	})
}

// TestTighterLockoutKeepsRunningLock pins R10: a stricter policy does not
// rewrite a running lock, and failures already counted count towards the
// new threshold.
func TestTighterLockoutKeepsRunningLock(t *testing.T) {
	w := newWorld(t, policyServer)
	wrong := func(u *domain.User) {
		t.Helper()
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong password!", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	ada := w.register("ada@example.com")
	for range 5 {
		wrong(ada)
	}
	before := storedLock(w, ada)()
	wantLockedFor(t, before, w.Clock.Now(), 15*time.Minute)
	bob := w.register("bob@example.com")
	for range 4 {
		wrong(bob)
	}
	if got, _ := w.Store.GetUser(ctx, w.tenant.ID, bob.ID); got.FailedLogins != 4 || got.LockedUntil != nil {
		t.Fatalf("bob after 4 wrong passwords: %d failures, locked until %v", got.FailedLogins, got.LockedUntil)
	}

	_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{MaxFailedLogins: ptr(3), LockoutSeconds: ptr(1800)}, meta)
	must(t, err)
	if after := storedLock(w, ada)(); after == nil || !after.Equal(*before) {
		t.Fatalf("the running lock changed from %v to %v", before, after)
	}
	_, _, err = w.Svc.Login(ctx, w.app, ada.Email, password, meta)
	wantRetryAfter(t, err, 15*time.Minute)

	wrong(bob)
	wantLockedFor(t, storedLock(w, bob)(), w.Clock.Now(), 30*time.Minute)

	w.Clock.Advance(15 * time.Minute)
	w.login(ada.Email)
}

// TestOnlyPolicyReadsServerLimits pins R10: the server's limits are read only
// through the tenant's effective policy, so no path can enforce them alone.
func TestOnlyPolicyReadsServerLimits(t *testing.T) {
	files, err := filepath.Glob("*.go")
	must(t, err)
	names := []string{"opt.PasswordMinLength", "opt.MaxFailedLogins", "opt.LockoutDuration"}
	sawPolicy := false
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		must(t, err)
		for _, name := range names {
			found := strings.Contains(string(b), name)
			switch {
			case f == "policy.go":
				sawPolicy = sawPolicy || found
			case f == "service.go":
			case found:
				t.Errorf("%s reads %s; only policy.go may", f, name)
			}
		}
	}
	if !sawPolicy {
		t.Fatal("policy.go does not read the server's limits; is the test in the right directory?")
	}
}

// policyStore can choose the methods that every new session records, as a
// session opened another way or before sessions recorded them would. It can
// fail every read of a tenant, or the next read of a user's roles.
type policyStore struct {
	store.Store
	methods    []string
	override   bool
	failTenant atomic.Bool
	// failRoles fails only the next ListEffectiveUserRoles, then clears
	// itself, so that only the MFA rule's read of the roles fails, not a
	// later one.
	failRoles atomic.Bool
}

func (s *policyStore) CreateSession(c context.Context, x *domain.Session) error {
	if s.override {
		x.AuthMethods = slices.Clone(s.methods)
	}
	return s.Store.CreateSession(c, x)
}

func (s *policyStore) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	if s.failTenant.Load() {
		return nil, errors.New("store unavailable")
	}
	return s.Store.GetTenant(c, id)
}

func (s *policyStore) ListEffectiveUserRoles(c context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error) {
	if s.failRoles.CompareAndSwap(true, false) {
		return nil, errors.New("store unavailable")
	}
	return s.Store.ListEffectiveUserRoles(c, tenantID, userID)
}

// newPolicyWorld is a world on a policyStore with the server's default
// limits. Applications are looked up in the store underneath, so that only
// the service's own reads fail.
func newPolicyWorld(t *testing.T) (*world, *policyStore) {
	t.Helper()
	st := &policyStore{Store: memory.New()}
	w := newWorldOn(t, st, func(o *service.Options) { policyServer(o); o.Lookup = st.Store })
	w.allowRedirects(w.app)
	return w, st
}

// makeAdmin gives u the tenant's administrator role.
func (w *world) makeAdmin(u *domain.User) {
	w.t.Helper()
	roles, _, err := w.Svc.ListRoles(ctx, u.TenantID, service.PageRequest{Limit: 10})
	must(w.t, err)
	for _, r := range roles {
		if r.Name == domain.RoleAdmin {
			must(w.t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, r.ID, meta))
			return
		}
	}
	w.t.Fatal("no administrator role")
}

// oldSession is what an application holds for a sign-in: the tokens of a
// direct sign-in and, from a second sign-in through the authorization
// request, a code it has not redeemed yet.
type oldSession struct {
	tok      *service.Tokens
	req      service.AuthorizeRequest
	code     string
	verifier string
}

// openOld signs the user with email in twice with the password, as above.
func (w *world) openOld(email string) *oldSession {
	w.t.Helper()
	req, verifier := authRequest(w.app)
	res, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: email, Password: password}, appOrigin, meta)
	must(w.t, err)
	return &oldSession{tok: w.login(email), req: req, code: res.Code, verifier: verifier}
}

// wantLive checks the access token with Authenticate and Introspect, which
// write nothing.
func (w *world) wantLive(s *oldSession, live bool) {
	w.t.Helper()
	p, err := w.Svc.Authenticate(ctx, s.tok.AccessToken)
	if live {
		must(w.t, err)
	} else if !errors.Is(err, domain.ErrInvalidToken) || p != nil {
		w.t.Fatalf("Authenticate: principal %v, error %v; want invalid_token", p != nil, err)
	}
	in, err := w.Svc.Introspect(ctx, w.app, s.tok.AccessToken)
	must(w.t, err)
	if in.Active != live {
		w.t.Fatalf("Introspect: active %v, want %v", in.Active, live)
	}
}

// wantRefresh refreshes once. A refusal under the rule does not spend the
// refresh token, so it refreshes again once the rule is off.
func (w *world) wantRefresh(s *oldSession, live bool) {
	w.t.Helper()
	tok, err := w.Svc.Refresh(ctx, w.app, s.tok.RefreshToken, meta)
	if !live {
		if !errors.Is(err, domain.ErrInvalidRefreshToken) || tok != nil {
			w.t.Fatalf("Refresh: tokens %v, error %v; want invalid_refresh_token", tok != nil, err)
		}
		return
	}
	must(w.t, err)
	s.tok = tok
}

// wantExchange redeems the code, which is spent either way.
func (w *world) wantExchange(s *oldSession, live bool) {
	w.t.Helper()
	tok, _, err := w.Svc.ExchangeCode(ctx, w.app, s.code, s.req.RedirectURI, s.verifier, meta)
	if live {
		must(w.t, err)
	} else if !errors.Is(err, domain.ErrInvalidGrant) || tok != nil {
		w.t.Fatalf("ExchangeCode: tokens %v, error %v; want invalid_grant", tok != nil, err)
	}
}

// wantChecks runs every check of a session: Authenticate, Introspect,
// refresh and code exchange.
func (w *world) wantChecks(s *oldSession, live bool) {
	w.t.Helper()
	w.wantLive(s, live)
	w.wantRefresh(s, live)
	w.wantExchange(s, live)
}

// wantNotRevoked fails if the session behind s was revoked.
func (w *world) wantNotRevoked(s *oldSession) {
	w.t.Helper()
	if w.session(s.tok.SessionID).RevokedAt != nil {
		w.t.Fatal("the session was revoked")
	}
}

// TestTenantMFARuleEndsOldSessions pins R4 and Review Focus 3: once the rule
// covers its user, a session opened without a second factor stops at every
// check (code exchange, refresh, Authenticate, Introspect), without being
// revoked; a session opened with one keeps working.
func TestTenantMFARuleEndsOldSessions(t *testing.T) {
	for _, c := range []struct {
		name    string
		methods []string // nil: as a password sign-in records them
		live    bool
	}{
		{"password", nil, false},
		{"no_methods", []string{}, false},
		{"social", []string{domain.AuthExternal}, false},
		{"totp", []string{domain.AuthPassword, domain.AuthTOTP}, true},
		{"recovery", []string{domain.AuthPassword, domain.AuthRecovery}, true},
		{"webauthn", []string{domain.AuthPassword, domain.AuthWebAuthn}, true},
		{"passkey", []string{domain.AuthPasskey}, true},
		{"remembered", []string{domain.AuthPassword, domain.AuthRemembered}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, st := newPolicyWorld(t)
			u := w.register("ada@example.com")
			st.methods, st.override = c.methods, c.methods != nil
			s := w.openOld(u.Email)
			st.override = false
			want := c.methods
			if want == nil {
				want = []string{domain.AuthPassword}
			}
			if got := w.session(s.tok.SessionID).AuthMethods; !slices.Equal(got, want) {
				t.Fatalf("the session stores %q, want %q", got, want)
			}
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			w.wantChecks(s, c.live)
			w.wantNotRevoked(s)
		})
	}

	t.Run("made_admin_later", func(t *testing.T) {
		w, _ := newPolicyWorld(t)
		ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
		adaS, bobS := w.openOld(ada.Email), w.openOld(bob.Email)
		w.setPolicy(w.tenant.ID, mfaRule("admins"))
		w.wantLive(adaS, true)
		w.wantLive(bobS, true)
		w.makeAdmin(ada)
		w.wantChecks(adaS, false)
		w.wantNotRevoked(adaS)
		w.wantChecks(bobS, true)
	})

	t.Run("rule_off_again", func(t *testing.T) {
		w, _ := newPolicyWorld(t)
		u := w.register("ada@example.com")
		a, b := w.openOld(u.Email), w.openOld(u.Email)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		w.wantChecks(a, false)
		w.wantLive(b, false)
		w.setPolicy(w.tenant.ID, mfaRule("off"))
		// Nothing was revoked and the refused refresh token was not spent:
		// the same token refreshes now. (a's code was spent, as any code is.)
		w.wantNotRevoked(a)
		w.wantLive(a, true)
		w.wantRefresh(a, true)
		w.wantLive(a, true)
		w.wantNotRevoked(a)
		w.wantChecks(b, true)
	})

	// Refusing a refresh before the token is spent must not hide a reused
	// token: under the rule, a token used before still revokes its session.
	t.Run("reuse_under_rule", func(t *testing.T) {
		w, _ := newPolicyWorld(t)
		u := w.register("ada@example.com")
		s := w.openOld(u.Email)
		used := s.tok.RefreshToken
		w.wantRefresh(s, true)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		_, err := w.Svc.Refresh(ctx, w.app, used, meta)
		wantErr(t, err, domain.ErrRefreshTokenReused)
		if w.session(s.tok.SessionID).RevokedAt == nil {
			t.Fatal("a reused refresh token did not revoke its session")
		}
	})

	t.Run("read_fails", func(t *testing.T) {
		for _, c := range []struct {
			rule string
			fail func(*policyStore) *atomic.Bool
		}{
			{"all", func(st *policyStore) *atomic.Bool { return &st.failTenant }},
			{"admins", func(st *policyStore) *atomic.Bool { return &st.failRoles }},
		} {
			w, st := newPolicyWorld(t)
			u := w.register("ada@example.com")
			w.makeAdmin(u)
			s := w.openOld(u.Email)
			w.setPolicy(w.tenant.ID, mfaRule(c.rule))
			// Armed before each check. Under admins only the next roles
			// read fails, the rule's own: a check that took that failure as
			// "not an administrator" would let the session through.
			fail := c.fail(st)
			fail.Store(true)
			if p, err := w.Svc.Authenticate(ctx, s.tok.AccessToken); err == nil || p != nil {
				t.Fatalf("%s: Authenticate gave a principal %v, error %v", c.rule, p != nil, err)
			}
			fail.Store(true)
			if in, err := w.Svc.Introspect(ctx, w.app, s.tok.AccessToken); err == nil && in.Active {
				t.Fatalf("%s: Introspect said active", c.rule)
			}
			fail.Store(true)
			if tok, err := w.Svc.Refresh(ctx, w.app, s.tok.RefreshToken, meta); err == nil || tok != nil {
				t.Fatalf("%s: Refresh gave tokens %v, error %v", c.rule, tok != nil, err)
			}
			fail.Store(true)
			if tok, _, err := w.Svc.ExchangeCode(ctx, w.app, s.code, s.req.RedirectURI, s.verifier, meta); err == nil || tok != nil {
				t.Fatalf("%s: ExchangeCode gave tokens %v, error %v", c.rule, tok != nil, err)
			}
		}
	})
}

// newRuleMFAWorld is an MFA world under rule for ada, who has MFA (and the
// administrator role if admin) and a session opened with a code.
func newRuleMFAWorld(t *testing.T, rule string, admin bool) *mfaWorld {
	t.Helper()
	w := &mfaWorld{world: newWorld(t, policyServer)}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()
	if admin {
		w.makeAdmin(w.user)
	}
	w.setPolicy(w.tenant.ID, mfaRule(rule))
	w.p = w.principal(w.login2FA(t))
	w.Clock.Advance(time.Minute) // past the code just used
	return w
}

// TestTenantMFARuleBlocksDisable pins R7: a user the rule covers cannot turn
// MFA off, and nothing they send is checked or counted; a user it does not
// cover can.
func TestTenantMFARuleBlocksDisable(t *testing.T) {
	for _, c := range []struct {
		name    string
		rule    string
		admin   bool
		covered bool
	}{
		{"all", "all", false, true},
		{"admins_admin", "admins", true, true},
		{"off", "off", false, false},
		{"admins_plain_user", "admins", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newRuleMFAWorld(t, c.rule, c.admin)
			if !c.covered {
				must(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta))
				if w.mfaRecordOf(w.user) != nil {
					t.Fatal("MFA is still on")
				}
				return
			}
			wantErr(t, w.Svc.DisableMFA(ctx, w.p, "wrong password!", w.wrongCode(), meta), domain.ErrMFARequiredByPolicy)
			wantErr(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta), domain.ErrMFARequiredByPolicy)
			if rec := w.mfaRecordOf(w.user); rec == nil || rec.ConfirmedAt == nil || rec.Failures != 0 {
				t.Fatalf("MFA record after refusals: %+v", rec)
			}
			if n := w.failedLogins(w.user); n != 0 {
				t.Fatalf("%d wrong passwords counted", n)
			}
			if n := w.events("user.mfa.disabled"); n != 0 {
				t.Fatal("MFA was turned off")
			}
			// The code was not used either: it still works.
			_, err := w.Svc.RegenerateRecoveryCodes(ctx, w.p, password, w.code(), meta)
			must(t, err)
		})
	}
}

// TestAdminMFAResetUnderRule pins Review Focus 5: an administrator can still
// reset a covered user's MFA; the user's session opened with a code keeps
// working, and the next sign-in asks for enrolment.
func TestAdminMFAResetUnderRule(t *testing.T) {
	w := newRuleMFAWorld(t, "all", false)
	tok := w.login2FA(t)
	must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
	if w.mfaRecordOf(w.user) != nil {
		t.Fatal("MFA is still on")
	}
	s := &oldSession{tok: tok}
	w.wantLive(s, true)
	w.wantRefresh(s, true)
	w.wantLive(s, true)
	w.enrollment(w.user)
}

// ruleOffLookup is a shared cache that is out of date: every tenant it
// returns has no policy.
type ruleOffLookup struct{ store.Store }

func (l ruleOffLookup) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	t, err := l.Store.GetTenant(c, id)
	if err != nil {
		return nil, err
	}
	cp := *t
	cp.MFARequired, cp.PasswordMinLength, cp.MaxFailedLogins, cp.LockoutSeconds = domain.MFARequiredOff, 0, 0, 0
	return &cp, nil
}

// TestTenantPolicyIgnoresTheCache pins R13: the policy is read from the main
// database, so a cached tenant that still says "off" changes nothing: not at
// the first step, not at a check of an old session, not for the lockout.
func TestTenantPolicyIgnoresTheCache(t *testing.T) {
	// newCachedWorld gives ada a session, then requires MFA of everyone and
	// lowers the lockout threshold to 3, which the lookup never sees.
	newCachedWorld := func(t *testing.T) (*world, *oldSession) {
		t.Helper()
		st := memory.New()
		l := ruleOffLookup{st}
		w := newWorldOn(t, st, func(o *service.Options) { policyServer(o); o.Lookup = l })
		w.allowRedirects(w.app)
		old := w.openOld(w.register("ada@example.com").Email)
		w.setPolicy(w.tenant.ID, service.TenantPolicyInput{MFARequired: ptr("all"), MaxFailedLogins: ptr(3)})
		if cached, err := l.GetTenant(ctx, w.tenant.ID); err != nil || cached.MFARequired != domain.MFARequiredOff {
			t.Fatalf("the cache says %+v, %v", cached, err)
		}
		return w, old
	}
	t.Run("first_step", func(t *testing.T) {
		w, _ := newCachedWorld(t)
		w.enrollment(w.register("bob@example.com"))
	})
	t.Run("old_session", func(t *testing.T) {
		w, old := newCachedWorld(t)
		w.wantChecks(old, false)
	})
	t.Run("lockout", func(t *testing.T) {
		w, _ := newCachedWorld(t)
		carol := w.register("carol@example.com")
		lockAfter(t, w, 3, func() {
			_, _, err := w.Svc.Login(ctx, w.app, carol.Email, "wrong password!", meta)
			wantErr(t, err, domain.ErrInvalidCredentials)
		}, storedLock(w, carol))
		wantLockedFor(t, storedLock(w, carol)(), w.Clock.Now(), 15*time.Minute)
	})
}

// TestTenantMFARuleRefusesSharedSignInWithoutIt: a shared sign-in opened
// without a second factor is not used once the rule covers its user. The
// answer is login_required, so that the application starts a sign-in, which
// then asks for enrolment; no session and no code are made, and the shared
// sign-in is not ended, so turning the rule off brings it back.
func TestTenantMFARuleRefusesSharedSignInWithoutIt(t *testing.T) {
	// tries opens the target app from the shared sign-in and reports what it
	// left behind.
	tries := func(w *ssoWorld, token string) (a *service.SSOAuthorization, sessions int, coded bool, err error) {
		w.t.Helper()
		before := w.sessionsOf(w.user.ID)
		w.st.at(beforeCode, func() { coded = true })
		a, err = w.use(token)
		w.st.at(beforeCode, nil)
		return a, w.sessionsOf(w.user.ID) - before, coded, err
	}

	t.Run("password", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		a := w.start(w.user)
		x := w.shared(a.SSOToken)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		w.Clock.Advance(time.Minute)

		b, sessions, coded, err := tries(w, a.SSOToken)
		wantSSOCode(t, err, "login_required")
		if b != nil || sessions != 0 || coded {
			t.Fatalf("a refused shared sign-in answered %v, made %d sessions, a code %v", b != nil, sessions, coded)
		}
		if w.ended(x) {
			t.Fatal("the shared sign-in was ended")
		}
		// A sign-in, with the same browser's token, asks for enrolment.
		b, err = w.sso(w.req(), again(w.user, a.SSOToken))
		enrollmentFrom(t, b == nil, err)

		// Turning the rule off brings the shared sign-in back.
		w.setPolicy(w.tenant.ID, mfaRule("off"))
		b, err = w.use(a.SSOToken)
		must(t, err)
		w.redeem(b.Code)
	})

	t.Run("admins_plain_user", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		a := w.start(w.user)
		w.setPolicy(w.tenant.ID, mfaRule("admins"))
		b, err := w.use(a.SSOToken)
		must(t, err)
		w.redeem(b.Code)
	})

	t.Run("admins_admin", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		a := w.start(w.user)
		w.makeAdmin(w.user)
		w.setPolicy(w.tenant.ID, mfaRule("admins"))
		b, sessions, coded, err := tries(w, a.SSOToken)
		wantSSOCode(t, err, "login_required")
		if b != nil || sessions != 0 || coded {
			t.Fatalf("a refused shared sign-in answered %v, made %d sessions, a code %v", b != nil, sessions, coded)
		}
	})

	t.Run("totp", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		secret := w.enrolMFA(w.user)
		a := w.signInWithMFA(w.req(), "", secret)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		b, err := w.use(a.SSOToken)
		must(t, err)
		w.redeem(b.Code)
	})
}
