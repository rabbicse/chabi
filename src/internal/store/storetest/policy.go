package storetest

import (
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// policy is the four policy fields of a tenant.
type policy struct {
	mfaRequired                     string
	passwordMin, maxFailed, lockout int
}

func policyOf(t *domain.Tenant) policy {
	return policy{t.MFARequired, t.PasswordMinLength, t.MaxFailedLogins, t.LockoutSeconds}
}

// testTenantPolicy checks that a tenant's policy fields are written by
// CreateTenant and UpdateTenant and read back by every tenant read, that an
// empty mfa_required reads as off, and that the policy and the shared
// sign-in application never overwrite each other.
func testTenantPolicy(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	f.tenant("beta") // must be left alone
	a := f.app(tn.ID, "web")

	// check reads the tenant in both ways the store can return it.
	check := func(want policy, ssoApp string, at time.Time) {
		t.Helper()
		got, err := f.st.GetTenant(ctx, tn.ID)
		must(t, err)
		found := []*domain.Tenant{got}
		all, _, err := f.st.ListTenants(ctx, store.Page{Limit: 10})
		must(t, err)
		for _, x := range all {
			if x.ID == tn.ID {
				found = append(found, x)
			} else if p := policyOf(x); p != (policy{domain.MFARequiredOff, 0, 0, 0}) {
				t.Fatalf("another tenant was changed: %+v", x)
			}
		}
		if len(found) != 2 {
			t.Fatalf("ListTenants did not return the tenant: %+v", all)
		}
		for _, x := range found {
			if policyOf(x) != want || x.SSOApplicationID != ssoApp || !x.UpdatedAt.Equal(at) {
				t.Fatalf("tenant = %+v, want policy %+v, sign-in app %q and update time %v", x, want, ssoApp, at)
			}
		}
	}

	// A new tenant has no policy: off, and 0 (follow the server) for the rest.
	check(policy{domain.MFARequiredOff, 0, 0, 0}, "", ts(0))

	got, err := f.st.GetTenant(ctx, tn.ID)
	must(t, err)
	got.MFARequired, got.PasswordMinLength, got.MaxFailedLogins, got.LockoutSeconds = domain.MFARequiredAll, 12, 3, 1800
	got.UpdatedAt = ts(time.Minute)
	must(t, f.st.UpdateTenant(ctx, got, ts(0)))
	check(policy{domain.MFARequiredAll, 12, 3, 1800}, "", ts(time.Minute))

	// The update is still a compare-and-swap: a stale expect changes nothing.
	stale := *got
	stale.MFARequired, stale.PasswordMinLength, stale.MaxFailedLogins, stale.LockoutSeconds = domain.MFARequiredOff, 0, 0, 0
	stale.UpdatedAt = ts(2 * time.Minute)
	wantErr(t, f.st.UpdateTenant(ctx, &stale, ts(0)), store.ErrStale)
	check(policy{domain.MFARequiredAll, 12, 3, 1800}, "", ts(time.Minute))

	// Setting the shared sign-in application leaves the policy.
	must(t, f.st.SetTenantSSOApplication(ctx, tn.ID, a.ID, ts(3*time.Minute)))
	check(policy{domain.MFARequiredAll, 12, 3, 1800}, a.ID, ts(3*time.Minute))

	// An update of the policy, from a record read before the sign-in
	// application was set, leaves the application.
	got.MFARequired, got.PasswordMinLength, got.MaxFailedLogins, got.LockoutSeconds = domain.MFARequiredAdmins, 20, 5, 600
	got.UpdatedAt = ts(4 * time.Minute)
	must(t, f.st.UpdateTenant(ctx, got, time.Time{}))
	check(policy{domain.MFARequiredAdmins, 20, 5, 600}, a.ID, ts(4*time.Minute))

	// An empty mfa_required is written and read as off, on update and on
	// create.
	got.MFARequired, got.UpdatedAt = "", ts(5*time.Minute)
	must(t, f.st.UpdateTenant(ctx, got, ts(4*time.Minute)))
	check(policy{domain.MFARequiredOff, 20, 5, 600}, a.ID, ts(5*time.Minute))

	gamma := &domain.Tenant{ID: security.NewID(), Slug: "gamma", Name: "Gamma", Status: domain.StatusActive,
		CreatedAt: ts(0), UpdatedAt: ts(0), MFARequired: "", PasswordMinLength: 14, MaxFailedLogins: 4, LockoutSeconds: 900}
	must(t, f.st.CreateTenant(ctx, gamma))
	readBoth := func(id string) []*domain.Tenant {
		t.Helper()
		one, err := f.st.GetTenant(ctx, id)
		must(t, err)
		out := []*domain.Tenant{one}
		all, _, err := f.st.ListTenants(ctx, store.Page{Limit: 10})
		must(t, err)
		for _, x := range all {
			if x.ID == id {
				out = append(out, x)
			}
		}
		if len(out) != 2 {
			t.Fatalf("ListTenants did not return tenant %s", id)
		}
		return out
	}
	for _, read := range readBoth(gamma.ID) {
		if p := policyOf(read); p != (policy{domain.MFARequiredOff, 14, 4, 900}) {
			t.Fatalf("a tenant created with a policy reads back %+v", p)
		}
	}
	delta := &domain.Tenant{ID: security.NewID(), Slug: "delta", Name: "Delta", Status: domain.StatusActive,
		CreatedAt: ts(0), UpdatedAt: ts(0), MFARequired: domain.MFARequiredAll}
	must(t, f.st.CreateTenant(ctx, delta))
	for _, read := range readBoth(delta.ID) {
		if read.MFARequired != domain.MFARequiredAll {
			t.Fatalf("a tenant created with mfa_required all reads back %q", read.MFARequired)
		}
	}
}

// sameMethods fails unless got lists the same methods as want, in the same
// order. An empty list may read back as nil or as empty.
func sameMethods(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: auth methods = %q, want %q", what, got, want)
	}
}

// testSessionAuthMethods checks that a session's sign-in methods survive
// every session read, in order, and that a session created without them
// reads back with none.
func testSessionAuthMethods(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	newSession := func(methods []string) *domain.Session {
		t.Helper()
		s := &domain.Session{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID, IP: "1.2.3.4",
			UserAgent: "ua", CreatedAt: ts(0), LastUsedAt: ts(0), ExpiresAt: ts(time.Hour), AuthMethods: methods}
		must(t, f.st.CreateSession(ctx, s))
		return s
	}

	// check reads the session in every way the store can return it.
	check := func(id string, want []string) {
		t.Helper()
		got, err := f.st.GetSession(ctx, id)
		must(t, err)
		sameMethods(t, "GetSession", got.AuthMethods, want)
		for name, filter := range map[string]store.SessionFilter{
			"ListSessions":             {},
			"ListSessions by user":     {UserID: u.ID},
			"ListSessions active only": {UserID: u.ID, ActiveOnly: true, Now: ts(time.Minute)},
		} {
			list, _, err := f.st.ListSessions(ctx, tn.ID, filter, store.Page{Limit: 100})
			must(t, err)
			n := 0
			for _, x := range list {
				if x.ID == id {
					sameMethods(t, name, x.AuthMethods, want)
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%s returned the session %d times", name, n)
			}
		}
	}

	in := []string{domain.AuthPassword, domain.AuthTOTP}
	with := newSession(in)
	check(with.ID, []string{domain.AuthPassword, domain.AuthTOTP})

	// The store keeps its own copy of the list.
	in[0] = "changed"
	check(with.ID, []string{domain.AuthPassword, domain.AuthTOTP})
	got, err := f.st.GetSession(ctx, with.ID)
	must(t, err)
	got.AuthMethods[0] = "changed"
	check(with.ID, []string{domain.AuthPassword, domain.AuthTOTP})

	// Order is kept as written.
	reversed := newSession([]string{domain.AuthWebAuthn, domain.AuthOPAQUE})
	check(reversed.ID, []string{domain.AuthWebAuthn, domain.AuthOPAQUE})

	// Sessions opened before this field existed, or without a list, have none.
	none := newSession(nil)
	check(none.ID, nil)
	empty := newSession([]string{})
	check(empty.ID, nil)
}

// testSSOSessionAuthMethods checks that a shared sign-in's methods survive
// create and every read, that RenewSSOSession replaces them, and that a
// renewal that loses leaves them.
func testSSOSessionAuthMethods(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")

	check := func(id, hash string, want []string) {
		t.Helper()
		byID, err := f.st.GetSSOSession(ctx, tn.ID, id)
		must(t, err)
		sameMethods(t, "GetSSOSession", byID.AuthMethods, want)
		byHash, err := f.st.GetSSOSessionByHash(ctx, tn.ID, hash)
		must(t, err)
		sameMethods(t, "GetSSOSessionByHash", byHash.AuthMethods, want)
	}

	in := []string{domain.AuthPassword, domain.AuthTOTP}
	x := &domain.SSOSession{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID,
		TokenHash: "hash-1", SecurityStamp: "stamp-1", AuthTime: ts(-time.Minute), CreatedAt: ts(0),
		LastUsedAt: ts(0), ExpiresAt: ts(time.Hour), AuthMethods: in}
	must(t, f.st.CreateSSOSession(ctx, x))
	check(x.ID, "hash-1", []string{domain.AuthPassword, domain.AuthTOTP})

	// The store keeps its own copy of the list.
	in[0] = "changed"
	check(x.ID, "hash-1", []string{domain.AuthPassword, domain.AuthTOTP})
	got, err := f.st.GetSSOSession(ctx, tn.ID, x.ID)
	must(t, err)
	got.AuthMethods[0] = "changed"
	check(x.ID, "hash-1", []string{domain.AuthPassword, domain.AuthTOTP})

	// A renewal replaces the list together with the auth time.
	r := *x
	r.TokenHash, r.SecurityStamp, r.AuthTime = "hash-2", "stamp-2", ts(time.Minute)
	r.LastUsedAt, r.ExpiresAt = ts(time.Minute), ts(2*time.Hour)
	r.AuthMethods = []string{domain.AuthPassword, domain.AuthRecovery}
	must(t, f.st.RenewSSOSession(ctx, &r, "hash-1"))
	check(x.ID, "hash-2", []string{domain.AuthPassword, domain.AuthRecovery})
	r.AuthMethods[1] = "changed"
	check(x.ID, "hash-2", []string{domain.AuthPassword, domain.AuthRecovery})

	// A renewal that loses changes nothing.
	lost := r
	lost.TokenHash, lost.AuthMethods = "hash-3", []string{domain.AuthPasskey}
	wantErr(t, f.st.RenewSSOSession(ctx, &lost, "hash-1"), domain.ErrConflict)
	check(x.ID, "hash-2", []string{domain.AuthPassword, domain.AuthRecovery})

	// A renewal may also clear the list.
	cleared := r
	cleared.TokenHash, cleared.AuthMethods = "hash-4", nil
	must(t, f.st.RenewSSOSession(ctx, &cleared, "hash-2"))
	check(x.ID, "hash-4", nil)

	// A shared sign-in created without a list has none.
	y := &domain.SSOSession{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID,
		TokenHash: "hash-y", SecurityStamp: "stamp-y", AuthTime: ts(0), CreatedAt: ts(0),
		LastUsedAt: ts(0), ExpiresAt: ts(time.Hour)}
	must(t, f.st.CreateSSOSession(ctx, y))
	check(y.ID, "hash-y", nil)
}

// testTenantSignUp checks that a tenant's sign_up setting is written by
// CreateTenant and UpdateTenant and read back by every tenant read, that an
// empty one reads as open, and that a value this version does not know is
// kept as it is, since the service counts it as closed.
func testTenantSignUp(t *testing.T, f fixture) {
	check := func(id, want string) {
		t.Helper()
		got, err := f.st.GetTenant(ctx, id)
		must(t, err)
		if got.SignUp != want {
			t.Fatalf("GetTenant: sign_up = %q, want %q", got.SignUp, want)
		}
		all, _, err := f.st.ListTenants(ctx, store.Page{Limit: 10})
		must(t, err)
		n := 0
		for _, x := range all {
			if x.ID == id {
				n++
				if x.SignUp != want {
					t.Fatalf("ListTenants: sign_up = %q, want %q", x.SignUp, want)
				}
			}
		}
		if n != 1 {
			t.Fatalf("ListTenants returned the tenant %d times", n)
		}
	}
	create := func(slug, signUp string) *domain.Tenant {
		t.Helper()
		tn := &domain.Tenant{ID: security.NewID(), Slug: slug, Name: slug, Status: domain.StatusActive,
			CreatedAt: ts(0), UpdatedAt: ts(0), SignUp: signUp}
		must(t, f.st.CreateTenant(ctx, tn))
		return tn
	}
	open, invited := create("open", domain.SignUpOpen), create("invited", domain.SignUpInvited)
	unset, unknown := create("unset", ""), create("unknown", "by-letter")
	check(open.ID, domain.SignUpOpen)
	check(invited.ID, domain.SignUpInvited)
	check(unset.ID, domain.SignUpOpen)
	check(unknown.ID, "by-letter")

	open.SignUp, open.UpdatedAt = domain.SignUpInvited, ts(time.Minute)
	must(t, f.st.UpdateTenant(ctx, open, ts(0)))
	check(open.ID, domain.SignUpInvited)
	check(unset.ID, domain.SignUpOpen) // left alone

	// A stale update changes nothing, and neither does setting the shared
	// sign-in application.
	stale := *open
	stale.SignUp, stale.UpdatedAt = domain.SignUpOpen, ts(2*time.Minute)
	wantErr(t, f.st.UpdateTenant(ctx, &stale, ts(0)), store.ErrStale)
	check(open.ID, domain.SignUpInvited)
	must(t, f.st.SetTenantSSOApplication(ctx, open.ID, f.app(open.ID, "web").ID, ts(3*time.Minute)))
	check(open.ID, domain.SignUpInvited)

	open.SignUp, open.UpdatedAt = "", ts(4*time.Minute)
	must(t, f.st.UpdateTenant(ctx, open, ts(3*time.Minute)))
	check(open.ID, domain.SignUpOpen)
}
