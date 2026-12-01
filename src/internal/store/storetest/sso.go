package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

func testSSOSettings(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	a := f.app(tn.ID, "web")

	// check reads both settings in every way the store can return them.
	check := func(appID string, enabled bool, at time.Time) {
		t.Helper()
		gotTenant, err := f.st.GetTenant(ctx, tn.ID)
		must(t, err)
		tenants := []*domain.Tenant{gotTenant}
		all, _, err := f.st.ListTenants(ctx, store.Page{Limit: 10})
		must(t, err)
		for _, x := range all {
			if x.ID == tn.ID {
				tenants = append(tenants, x)
			} else if x.SSOApplicationID != "" {
				t.Fatalf("another tenant was changed: %+v", x)
			}
		}
		if len(tenants) != 2 {
			t.Fatalf("ListTenants did not return the tenant: %+v", all)
		}
		for _, x := range tenants {
			if x.SSOApplicationID != appID || !x.UpdatedAt.Equal(at) {
				t.Fatalf("tenant = %+v, want sign-in app %q and update time %v", x, appID, at)
			}
		}

		byID, err := f.st.GetApplication(ctx, tn.ID, a.ID)
		must(t, err)
		byClientID, err := f.st.GetApplicationByClientID(ctx, a.ClientID)
		must(t, err)
		apps, _, err := f.st.ListApplications(ctx, tn.ID, store.Page{Limit: 10})
		must(t, err)
		if len(apps) != 1 {
			t.Fatalf("ListApplications returned %d applications, want 1", len(apps))
		}
		for _, x := range append(apps, byID, byClientID) {
			if x.SSOEnabled != enabled || !x.UpdatedAt.Equal(at) {
				t.Fatalf("application = %+v, want SSOEnabled %v and update time %v", x, enabled, at)
			}
		}
	}

	check("", false, ts(0))
	oldTenant, err := f.st.GetTenant(ctx, tn.ID)
	must(t, err)
	oldApp, err := f.st.GetApplication(ctx, tn.ID, a.ID)
	must(t, err)

	for range 2 { // setting the same value again is not an error
		must(t, f.st.SetTenantSSOApplication(ctx, tn.ID, a.ID, ts(time.Minute)))
		must(t, f.st.SetApplicationSSO(ctx, tn.ID, a.ID, true, ts(time.Minute)))
	}
	check(a.ID, true, ts(time.Minute))

	// An edit that started before the settings changed must not undo them.
	oldTenant.Name, oldTenant.UpdatedAt = "New name", ts(2*time.Minute)
	must(t, f.st.UpdateTenant(ctx, oldTenant))
	oldApp.Name, oldApp.UpdatedAt = "new-name", ts(2*time.Minute)
	must(t, f.st.UpdateApplication(ctx, oldApp))
	check(a.ID, true, ts(2*time.Minute))
	gotTenant, err := f.st.GetTenant(ctx, tn.ID)
	must(t, err)
	gotApp, err := f.st.GetApplication(ctx, tn.ID, a.ID)
	must(t, err)
	if gotTenant.Name != "New name" || gotApp.Name != "new-name" {
		t.Fatalf("the names were not updated: %q, %q", gotTenant.Name, gotApp.Name)
	}

	// Nor may it turn them back on once they are off.
	must(t, f.st.SetTenantSSOApplication(ctx, tn.ID, "", ts(3*time.Minute)))
	must(t, f.st.SetApplicationSSO(ctx, tn.ID, a.ID, false, ts(3*time.Minute)))
	check("", false, ts(3*time.Minute))
	gotTenant.UpdatedAt, gotApp.UpdatedAt = ts(4*time.Minute), ts(4*time.Minute)
	must(t, f.st.UpdateTenant(ctx, gotTenant))
	must(t, f.st.UpdateApplication(ctx, gotApp))
	check("", false, ts(4*time.Minute))

	wantErr(t, f.st.SetTenantSSOApplication(ctx, "missing", a.ID, ts(5*time.Minute)), domain.ErrNotFound)
	wantErr(t, f.st.SetApplicationSSO(ctx, other.ID, a.ID, true, ts(5*time.Minute)), domain.ErrNotFound)
	wantErr(t, f.st.SetApplicationSSO(ctx, tn.ID, "missing", true, ts(5*time.Minute)), domain.ErrNotFound)
	check("", false, ts(4*time.Minute))

	// Creating a record saves its settings.
	gamma := &domain.Tenant{ID: "gamma", Slug: "gamma", Name: "Gamma", Status: domain.StatusActive,
		SSOApplicationID: "app", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateTenant(ctx, gamma))
	b := *a
	b.ID, b.TenantID, b.ClientID, b.SSOEnabled = "app", gamma.ID, "app_gamma", true
	must(t, f.st.CreateApplication(ctx, &b))
	gotTenant, err = f.st.GetTenant(ctx, gamma.ID)
	must(t, err)
	gotApp, err = f.st.GetApplication(ctx, gamma.ID, b.ID)
	must(t, err)
	if gotTenant.SSOApplicationID != "app" || !gotApp.SSOEnabled {
		t.Fatalf("settings were not saved: %+v, %+v", gotTenant, gotApp)
	}
}

// linked adds a session opened from a shared sign-in. Nothing checks that the
// shared sign-in exists.
func (f fixture) linked(u *domain.User, a *domain.Application, ssoSessionID string) *domain.Session {
	f.t.Helper()
	s := &domain.Session{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID, IP: "1.2.3.4",
		UserAgent: "ua", CreatedAt: ts(0), LastUsedAt: ts(0), ExpiresAt: ts(time.Hour),
		SSOSessionID: ssoSessionID, AuthTime: ts(-time.Hour)}
	must(f.t, f.st.CreateSession(ctx, s))
	return s
}

func testSSOSessionLinks(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")

	// check reads the session in both ways the store can return it.
	check := func(id, link string, authTime time.Time) {
		t.Helper()
		got, err := f.st.GetSession(ctx, id)
		must(t, err)
		found := []*domain.Session{got}
		all, _, err := f.st.ListSessions(ctx, tn.ID, store.SessionFilter{}, store.Page{Limit: 100})
		must(t, err)
		for _, x := range all {
			if x.ID == id {
				found = append(found, x)
			}
		}
		if len(found) != 2 {
			t.Fatalf("ListSessions did not return session %s", id)
		}
		for _, x := range found {
			if x.SSOSessionID != link || !x.AuthTime.Equal(authTime) {
				t.Fatalf("session = %+v, want link %q and auth time %v", x, link, authTime)
			}
		}
	}

	// An ordinary session that does not set AuthTime uses its creation time.
	plain := f.session(u, a)
	check(plain.ID, "", ts(0))

	s := f.linked(u, a, "sso-1")
	check(s.ID, "sso-1", ts(-time.Hour))
	must(t, f.st.TouchSession(ctx, s.ID, ts(time.Minute), ts(2*time.Hour)))
	check(s.ID, "sso-1", ts(-time.Hour))

	// Every condition must hold. The session now expires at ts(2*time.Hour).
	for name, detach := range map[string]func() error{
		"wrong tenant": func() error { return f.st.DetachSession(ctx, "other", u.ID, s.ID, "sso-1", ts(0)) },
		"wrong user":   func() error { return f.st.DetachSession(ctx, tn.ID, "other", s.ID, "sso-1", ts(0)) },
		"wrong ID":     func() error { return f.st.DetachSession(ctx, tn.ID, u.ID, "other", "sso-1", ts(0)) },
		"wrong link":   func() error { return f.st.DetachSession(ctx, tn.ID, u.ID, s.ID, "sso-2", ts(0)) },
		"empty link":   func() error { return f.st.DetachSession(ctx, tn.ID, u.ID, s.ID, "", ts(0)) },
		"expired":      func() error { return f.st.DetachSession(ctx, tn.ID, u.ID, s.ID, "sso-1", ts(2*time.Hour)) },
		"not linked":   func() error { return f.st.DetachSession(ctx, tn.ID, u.ID, plain.ID, "", ts(0)) },
	} {
		if err := detach(); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrConflict)
		}
		check(s.ID, "sso-1", ts(-time.Hour))
	}

	must(t, f.st.DetachSession(ctx, tn.ID, u.ID, s.ID, "sso-1", ts(2*time.Hour-time.Millisecond)))
	check(s.ID, "", ts(-time.Hour))
	wantErr(t, f.st.DetachSession(ctx, tn.ID, u.ID, s.ID, "sso-1", ts(0)), domain.ErrConflict)

	revoked := f.linked(u, a, "sso-1")
	must(t, f.st.RevokeSession(ctx, revoked.ID, ts(time.Minute)))
	wantErr(t, f.st.DetachSession(ctx, tn.ID, u.ID, revoked.ID, "sso-1", ts(2*time.Minute)), domain.ErrConflict)
	check(revoked.ID, "sso-1", ts(-time.Hour))
}
