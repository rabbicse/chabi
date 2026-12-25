package service_test

import (
	"encoding/json"
	"errors"
	"reflect"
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
	wantPolicyValues(t, "stored", p.PolicyValues, service.PolicyValues{MFARequired: "off"})
	wantPolicyValues(t, "effective", p.Effective, service.PolicyValues{MFARequired: "off", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 900})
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
		"mfa_required": "off", "password_min_length": 0.0, "max_failed_logins": 0.0, "lockout_seconds": 0.0,
		"effective": map[string]any{"mfa_required": "off", "password_min_length": 8.0, "max_failed_logins": 5.0, "lockout_seconds": 900.0},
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
	wantPolicyValues(t, "stored after update", p.PolicyValues, service.PolicyValues{MFARequired: "off", PasswordMinLength: 12})
	wantPolicyValues(t, "effective after update", p.Effective, service.PolicyValues{MFARequired: "off", PasswordMinLength: 12, MaxFailedLogins: 5, LockoutSeconds: 900})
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
		"mfa_required": "off", "password_min_length": "12", "max_failed_logins": "0", "lockout_seconds": "0",
		"mfa_required_was": "off", "password_min_length_was": "0", "max_failed_logins_was": "0", "lockout_seconds_was": "0",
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
	wantPolicyValues(t, "stored", p.PolicyValues, service.PolicyValues{MFARequired: "all", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
	wantPolicyValues(t, "effective", p.Effective, service.PolicyValues{MFARequired: "all", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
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
			service.PolicyValues{MFARequired: "off", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 900},
			service.PolicyValues{MFARequired: "off", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800}},
		{"t-strict",
			service.PolicyValues{MFARequired: "admins", PasswordMinLength: 16, MaxFailedLogins: 2, LockoutSeconds: 7200},
			service.PolicyValues{MFARequired: "admins", PasswordMinLength: 16, MaxFailedLogins: 2, LockoutSeconds: 7200}},
		{"t-newer",
			service.PolicyValues{MFARequired: "something-new"},
			service.PolicyValues{MFARequired: "all", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800}},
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
	wantPolicyValues(t, "stored after update", p.PolicyValues, service.PolicyValues{MFARequired: "off", PasswordMinLength: 8, MaxFailedLogins: 5, LockoutSeconds: 3600})
	wantPolicyValues(t, "effective after update", p.Effective, service.PolicyValues{MFARequired: "off", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 3600})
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
}
