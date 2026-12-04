package storetest

import (
	"errors"
	"fmt"
	"sync"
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
	must(t, f.st.UpdateTenant(ctx, oldTenant, time.Time{}))
	oldApp.Name, oldApp.UpdatedAt = "new-name", ts(2*time.Minute)
	must(t, f.st.UpdateApplication(ctx, oldApp, time.Time{}))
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
	must(t, f.st.UpdateTenant(ctx, gotTenant, time.Time{}))
	must(t, f.st.UpdateApplication(ctx, gotApp, time.Time{}))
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

// ssoSession adds a shared sign-in with the given token hash.
func (f fixture) ssoSession(u *domain.User, a *domain.Application, hash string) *domain.SSOSession {
	f.t.Helper()
	x := &domain.SSOSession{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID,
		TokenHash: hash, SecurityStamp: "stamp-" + hash, AuthTime: ts(-time.Minute), CreatedAt: ts(0),
		LastUsedAt: ts(0), ExpiresAt: ts(time.Hour)}
	must(f.t, f.st.CreateSSOSession(ctx, x))
	return x
}

// sameSSO fails unless got has exactly the fields of want.
func sameSSO(t *testing.T, got, want *domain.SSOSession) {
	t.Helper()
	ended := func(x *domain.SSOSession) string {
		if x.EndedAt == nil {
			return "never"
		}
		return x.EndedAt.UTC().String()
	}
	if got.ID != want.ID || got.TenantID != want.TenantID || got.UserID != want.UserID ||
		got.ApplicationID != want.ApplicationID || got.TokenHash != want.TokenHash ||
		got.SecurityStamp != want.SecurityStamp || !got.AuthTime.Equal(want.AuthTime) ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.LastUsedAt.Equal(want.LastUsedAt) ||
		!got.ExpiresAt.Equal(want.ExpiresAt) || ended(got) != ended(want) {
		t.Fatalf("shared sign-in = %+v (ended %s)\nwant %+v (ended %s)", got, ended(got), want, ended(want))
	}
}

// checkSSO reads a shared sign-in by its ID and by its hash, and compares both
// with want.
func (f fixture) checkSSO(want *domain.SSOSession) {
	f.t.Helper()
	byID, err := f.st.GetSSOSession(ctx, want.TenantID, want.ID)
	must(f.t, err)
	sameSSO(f.t, byID, want)
	byHash, err := f.st.GetSSOSessionByHash(ctx, want.TenantID, want.TokenHash)
	must(f.t, err)
	sameSSO(f.t, byHash, want)
}

func testSSOSessions(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	otherUser, otherApp := f.user(other.ID, "bob@example.com"), f.app(other.ID, "web")

	x := f.ssoSession(u, a, "hash-1")
	want := *x
	f.checkSSO(&want)

	// The store keeps its own copies.
	x.TokenHash, x.UserID = "changed", "changed"
	f.checkSSO(&want)
	got, err := f.st.GetSSOSession(ctx, tn.ID, want.ID)
	must(t, err)
	got.TokenHash, got.SecurityStamp = "changed", "changed"
	f.checkSSO(&want)

	// Reads never cross tenants, and an unknown ID or hash is not found.
	for name, read := range map[string]func() error{
		"other tenant's ID":   func() error { _, err := f.st.GetSSOSession(ctx, other.ID, want.ID); return err },
		"other tenant's hash": func() error { _, err := f.st.GetSSOSessionByHash(ctx, other.ID, "hash-1"); return err },
		"unknown ID":          func() error { _, err := f.st.GetSSOSession(ctx, tn.ID, "missing"); return err },
		"unknown hash":        func() error { _, err := f.st.GetSSOSessionByHash(ctx, tn.ID, "missing"); return err },
	} {
		if err := read(); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
	}

	// Create needs the user and application in the same tenant, and a new ID
	// and hash. A refused create stores nothing.
	for name, c := range map[string]struct {
		change func(*domain.SSOSession)
		err    error
	}{
		"unknown user":        {func(y *domain.SSOSession) { y.UserID = "missing" }, domain.ErrNotFound},
		"unknown application": {func(y *domain.SSOSession) { y.ApplicationID = "missing" }, domain.ErrNotFound},
		"other tenant's user": {func(y *domain.SSOSession) { y.UserID = otherUser.ID }, domain.ErrNotFound},
		"other tenant's app":  {func(y *domain.SSOSession) { y.ApplicationID = otherApp.ID }, domain.ErrNotFound},
		"hash already used":   {func(y *domain.SSOSession) { y.TokenHash = "hash-1" }, domain.ErrConflict},
		"ID already used":     {func(y *domain.SSOSession) { y.ID = want.ID }, domain.ErrConflict},
		"ID used in other tenant": {func(y *domain.SSOSession) {
			y.ID, y.TenantID, y.UserID, y.ApplicationID = want.ID, other.ID, otherUser.ID, otherApp.ID
		}, domain.ErrConflict},
	} {
		y := want
		y.ID, y.TokenHash = security.NewID(), "hash-"+security.NewID()
		c.change(&y)
		wantErr(t, f.st.CreateSSOSession(ctx, &y), c.err)
		if y.ID != want.ID {
			_, err := f.st.GetSSOSession(ctx, y.TenantID, y.ID)
			if !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("%s: the refused shared sign-in was stored (%v)", name, err)
			}
		}
		f.checkSSO(&want)
	}

	// Touch moves the last-used time forward only, and never the expiry.
	must(t, f.st.TouchSSOSession(ctx, tn.ID, want.ID, "hash-1", ts(10*time.Minute)))
	want.LastUsedAt = ts(10 * time.Minute)
	f.checkSSO(&want)
	must(t, f.st.TouchSSOSession(ctx, tn.ID, want.ID, "hash-1", ts(5*time.Minute)))
	f.checkSSO(&want) // an earlier time changes nothing
	must(t, f.st.TouchSSOSession(ctx, tn.ID, want.ID, "hash-1", ts(10*time.Minute)))
	f.checkSSO(&want) // nor does the same time
	for name, touch := range map[string]func() error{
		"wrong tenant": func() error { return f.st.TouchSSOSession(ctx, other.ID, want.ID, "hash-1", ts(time.Hour)) },
		"wrong ID":     func() error { return f.st.TouchSSOSession(ctx, tn.ID, "missing", "hash-1", ts(time.Hour)) },
		"wrong hash":   func() error { return f.st.TouchSSOSession(ctx, tn.ID, want.ID, "hash-2", ts(time.Hour)) },
	} {
		if err := touch(); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("touch with %s: got error %v, want %v", name, err, domain.ErrConflict)
		}
		f.checkSSO(&want)
	}

	// Renew sets only the token hash, security stamp, auth time, last-used
	// time and expiry, and only if every ID and the old hash match.
	renewed := want
	renewed.TokenHash, renewed.SecurityStamp = "hash-2", "stamp-2"
	renewed.AuthTime, renewed.LastUsedAt, renewed.ExpiresAt = ts(20*time.Minute), ts(20*time.Minute), ts(3*time.Hour)
	for name, c := range map[string]struct {
		change  func(*domain.SSOSession)
		oldHash string
	}{
		"wrong ID":     {func(y *domain.SSOSession) { y.ID = "missing" }, "hash-1"},
		"wrong tenant": {func(y *domain.SSOSession) { y.TenantID = other.ID }, "hash-1"},
		"wrong user":   {func(y *domain.SSOSession) { y.UserID = f.user(tn.ID, security.NewID()+"@example.com").ID }, "hash-1"},
		"wrong app":    {func(y *domain.SSOSession) { y.ApplicationID = f.app(tn.ID, security.NewID()).ID }, "hash-1"},
		"wrong hash":   {func(*domain.SSOSession) {}, "hash-2"},
		"empty hash":   {func(*domain.SSOSession) {}, ""},
	} {
		y := renewed
		c.change(&y)
		if err := f.st.RenewSSOSession(ctx, &y, c.oldHash); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("renew with %s: got error %v, want %v", name, err, domain.ErrConflict)
		}
		f.checkSSO(&want)
	}
	taken := f.ssoSession(u, a, "hash-taken")
	y := renewed
	y.TokenHash = "hash-taken"
	wantErr(t, f.st.RenewSSOSession(ctx, &y, "hash-1"), domain.ErrConflict)
	f.checkSSO(&want)
	f.checkSSO(taken)

	y = renewed
	y.CreatedAt, y.EndedAt = ts(time.Minute), &renewed.CreatedAt // not changed by Renew
	must(t, f.st.RenewSSOSession(ctx, &y, "hash-1"))
	f.checkSSO(&renewed)
	_, err = f.st.GetSSOSessionByHash(ctx, tn.ID, "hash-1")
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.TouchSSOSession(ctx, tn.ID, want.ID, "hash-1", ts(time.Hour)), domain.ErrConflict)
	wantErr(t, f.st.RenewSSOSession(ctx, &renewed, "hash-1"), domain.ErrConflict)
	f.checkSSO(&renewed)

	// An expired shared sign-in can be read, used and renewed. The service
	// checks the time limits.
	old := f.ssoSession(u, a, "hash-old")
	must(t, f.st.TouchSSOSession(ctx, tn.ID, old.ID, "hash-old", ts(2*time.Hour)))
	old.LastUsedAt = ts(2 * time.Hour)
	f.checkSSO(old)
	r := *old
	r.TokenHash, r.ExpiresAt = "hash-old-2", ts(4*time.Hour)
	must(t, f.st.RenewSSOSession(ctx, &r, "hash-old"))
	f.checkSSO(&r)
}

func testSSORenewRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	x := f.ssoSession(u, a, "hash-0")

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			y := *x
			y.TokenHash, y.SecurityStamp = fmt.Sprintf("hash-%d", i+1), fmt.Sprintf("stamp-%d", i+1)
			y.ExpiresAt = ts(2 * time.Hour)
			<-start
			errs[i] = f.st.RenewSSOSession(ctx, &y, "hash-0")
		}()
	}
	close(start)
	wg.Wait()

	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner >= 0:
			t.Fatalf("renewals %d and %d both succeeded", winner+1, i+1)
		case err == nil:
			winner = i
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("renewal %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if winner < 0 {
		t.Fatal("no renewal succeeded")
	}
	got, err := f.st.GetSSOSession(ctx, tn.ID, x.ID)
	must(t, err)
	if got.TokenHash != fmt.Sprintf("hash-%d", winner+1) || got.SecurityStamp != fmt.Sprintf("stamp-%d", winner+1) {
		t.Fatalf("stored hash %q and stamp %q, but renewal %d won", got.TokenHash, got.SecurityStamp, winner+1)
	}
}

func testSSOEnd(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u1, u2, a := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com"), f.app(tn.ID, "web")
	u3, b := f.user(other.ID, "cy@example.com"), f.app(other.ID, "web")
	s1, s2, s3 := f.ssoSession(u1, a, "h1"), f.ssoSession(u1, a, "h2"), f.ssoSession(u2, a, "h3")
	o1 := f.ssoSession(u3, b, "h4")

	l1a, l1b, l2, l3 := f.linked(u1, a, s1.ID), f.linked(u1, a, s1.ID), f.linked(u1, a, s2.ID), f.linked(u2, a, s3.ID)
	lr := f.linked(u1, a, s2.ID) // revoked before the shared sign-in ends
	must(t, f.st.RevokeSession(ctx, lr.ID, ts(time.Minute)))
	lm := f.linked(u1, a, "missing") // its shared sign-in is gone
	lo := f.linked(u3, b, o1.ID)
	plain := f.session(u1, a)

	// state lists when each record ended or was revoked, or "-".
	state := func() map[string]string {
		t.Helper()
		got := map[string]string{}
		show := func(at *time.Time) string {
			if at == nil {
				return "-"
			}
			return at.Sub(ts(0)).String()
		}
		for name, x := range map[string]*domain.SSOSession{"s1": s1, "s2": s2, "s3": s3, "o1": o1} {
			y, err := f.st.GetSSOSession(ctx, x.TenantID, x.ID)
			must(t, err)
			got[name] = show(y.EndedAt)
		}
		for name, x := range map[string]*domain.Session{"l1a": l1a, "l1b": l1b, "l2": l2, "l3": l3, "lr": lr, "lm": lm, "lo": lo, "plain": plain} {
			y, err := f.st.GetSession(ctx, x.ID)
			must(t, err)
			got[name] = show(y.RevokedAt)
		}
		return got
	}
	want := state()
	for _, name := range []string{"s1", "s2", "s3", "o1", "l1a", "l1b", "l2", "l3", "lm", "lo", "plain"} {
		if want[name] != "-" {
			t.Fatalf("%s has ended or been revoked already: %v", name, want)
		}
	}
	expect := func(step string, changes map[string]string) {
		t.Helper()
		for k, v := range changes {
			want[k] = v
		}
		if got := state(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("after %s:\n got %v\nwant %v", step, got, want)
		}
	}
	end := func(step string, filter store.SSOFilter, at time.Duration, n int) {
		t.Helper()
		got, err := f.st.EndSSOSessions(ctx, tn.ID, filter, ts(at))
		must(t, err)
		if got != n {
			t.Fatalf("%s ended %d shared sign-ins, want %d", step, got, n)
		}
	}
	revoke := func(step string, filter store.SSOFilter, at time.Duration, n int) {
		t.Helper()
		got, err := f.st.RevokeSSOSessions(ctx, tn.ID, filter, ts(at))
		must(t, err)
		if got != n {
			t.Fatalf("%s revoked %d sessions, want %d", step, got, n)
		}
	}

	// A filter must set exactly one field.
	for _, filter := range []store.SSOFilter{{}, {ID: s1.ID, UserID: u1.ID}, {ID: s1.ID, All: true},
		{UserID: u1.ID, All: true}, {ID: s1.ID, UserID: u1.ID, All: true}} {
		if filter.Validate() == nil {
			t.Fatalf("Validate accepted %+v", filter)
		}
		if n, err := f.st.EndSSOSessions(ctx, tn.ID, filter, ts(time.Minute)); err == nil || n != 0 {
			t.Fatalf("EndSSOSessions(%+v) = %d, %v; want an error", filter, n, err)
		}
		if n, err := f.st.RevokeSSOSessions(ctx, tn.ID, filter, ts(time.Minute)); err == nil || n != 0 {
			t.Fatalf("RevokeSSOSessions(%+v) = %d, %v; want an error", filter, n, err)
		}
		expect(fmt.Sprintf("the invalid filter %+v", filter), nil)
	}
	for _, filter := range []store.SSOFilter{{ID: "x"}, {UserID: "x"}, {All: true}} {
		must(t, filter.Validate())
	}

	// One shared sign-in. Doing it again changes nothing.
	end("ending s1", store.SSOFilter{ID: s1.ID}, 2*time.Minute, 1)
	expect("ending s1", map[string]string{"s1": "2m0s"})
	revoke("revoking s1", store.SSOFilter{ID: s1.ID}, 2*time.Minute, 2)
	expect("revoking s1", map[string]string{"l1a": "2m0s", "l1b": "2m0s"})
	end("ending s1 again", store.SSOFilter{ID: s1.ID}, 3*time.Minute, 0)
	revoke("revoking s1 again", store.SSOFilter{ID: s1.ID}, 3*time.Minute, 0)
	expect("doing it again", nil)

	// Another tenant's shared sign-in is never touched.
	end("ending o1 from the wrong tenant", store.SSOFilter{ID: o1.ID}, 3*time.Minute, 0)
	revoke("revoking o1 from the wrong tenant", store.SSOFilter{ID: o1.ID}, 3*time.Minute, 0)
	expect("using the wrong tenant", nil)

	// Sessions are revoked even if their shared sign-in is missing.
	end("ending a missing one", store.SSOFilter{ID: "missing"}, 4*time.Minute, 0)
	revoke("revoking a missing one", store.SSOFilter{ID: "missing"}, 4*time.Minute, 1)
	expect("revoking a missing one", map[string]string{"lm": "4m0s"})

	// One user: s2 ends, and s1 keeps its first end time. lr keeps its own.
	end("ending ada's", store.SSOFilter{UserID: u1.ID}, 5*time.Minute, 1)
	revoke("revoking ada's", store.SSOFilter{UserID: u1.ID}, 5*time.Minute, 1)
	expect("ending ada's", map[string]string{"s2": "5m0s", "l2": "5m0s"})

	// The whole tenant, but no other tenant and no ordinary session.
	end("ending all", store.SSOFilter{All: true}, 6*time.Minute, 1)
	revoke("revoking all", store.SSOFilter{All: true}, 6*time.Minute, 1)
	expect("ending all", map[string]string{"s3": "6m0s", "l3": "6m0s"})
	end("ending all again", store.SSOFilter{All: true}, 7*time.Minute, 0)
	revoke("revoking all again", store.SSOFilter{All: true}, 7*time.Minute, 0)
	expect("ending all again", nil)

	// An ended shared sign-in can never be used again.
	wantErr(t, f.st.CheckSSOSession(ctx, tn.ID, u1.ID, s1.ID), domain.ErrNotFound)
	wantErr(t, f.st.TouchSSOSession(ctx, tn.ID, s1.ID, "h1", ts(time.Hour)), domain.ErrConflict)
	r := *s1
	r.TokenHash = "h1-new"
	wantErr(t, f.st.RenewSSOSession(ctx, &r, "h1"), domain.ErrConflict)
	expect("using an ended shared sign-in", nil)

	// Check passes an expired shared sign-in that has not ended, but only with
	// all three IDs right.
	old := &domain.SSOSession{ID: security.NewID(), TenantID: tn.ID, UserID: u1.ID, ApplicationID: a.ID, TokenHash: "h5",
		SecurityStamp: "x", AuthTime: ts(-3 * time.Hour), CreatedAt: ts(-3 * time.Hour), LastUsedAt: ts(-3 * time.Hour),
		ExpiresAt: ts(-2 * time.Hour)}
	must(t, f.st.CreateSSOSession(ctx, old))
	must(t, f.st.CheckSSOSession(ctx, tn.ID, u1.ID, old.ID))
	must(t, f.st.CheckSSOSession(ctx, other.ID, u3.ID, o1.ID))
	for name, check := range map[string]func() error{
		"wrong tenant": func() error { return f.st.CheckSSOSession(ctx, other.ID, u1.ID, old.ID) },
		"wrong user":   func() error { return f.st.CheckSSOSession(ctx, tn.ID, u2.ID, old.ID) },
		"wrong ID":     func() error { return f.st.CheckSSOSession(ctx, tn.ID, u1.ID, s3.ID) },
		"unknown ID":   func() error { return f.st.CheckSSOSession(ctx, tn.ID, u1.ID, "missing") },
		"empty ID":     func() error { return f.st.CheckSSOSession(ctx, tn.ID, u1.ID, "") },
	} {
		if err := check(); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("check with %s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
	}
}

func testSSOEndRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	for round := range 20 {
		old := fmt.Sprintf("hash-%d", round)
		x := f.ssoSession(u, a, old)
		renewed := *x
		renewed.TokenHash = old + "-renewed"
		var renewErr, endErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			renewErr = f.st.RenewSSOSession(ctx, &renewed, old)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, endErr = f.st.EndSSOSessions(ctx, tn.ID, store.SSOFilter{ID: x.ID}, ts(time.Minute))
		}()
		close(start)
		wg.Wait()
		must(t, endErr)
		if renewErr != nil && !errors.Is(renewErr, domain.ErrConflict) {
			t.Fatalf("round %d: renew: %v", round, renewErr)
		}
		got, err := f.st.GetSSOSession(ctx, tn.ID, x.ID)
		must(t, err)
		if got.EndedAt == nil {
			t.Fatalf("round %d: the shared sign-in did not end", round)
		}
		for _, hash := range []string{old, renewed.TokenHash} {
			y := renewed
			y.TokenHash = hash + "-again"
			wantErr(t, f.st.RenewSSOSession(ctx, &y, hash), domain.ErrConflict)
		}
	}
}

// ssoUntil adds a shared sign-in that expires at the given time.
func (f fixture) ssoUntil(u *domain.User, a *domain.Application, hash string, expires time.Time) *domain.SSOSession {
	f.t.Helper()
	x := &domain.SSOSession{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID,
		TokenHash: hash, SecurityStamp: "stamp", AuthTime: ts(-3 * time.Hour), CreatedAt: ts(-3 * time.Hour),
		LastUsedAt: ts(-3 * time.Hour), ExpiresAt: expires}
	must(f.t, f.st.CreateSSOSession(ctx, x))
	return x
}

// ssoExists reports whether the shared sign-in is still stored.
func (f fixture) ssoExists(x *domain.SSOSession) bool {
	f.t.Helper()
	_, err := f.st.GetSSOSession(ctx, x.TenantID, x.ID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		f.t.Fatal(err)
	}
	return err == nil
}

func testSSODeletes(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u1, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	signIn, web, unrelated := f.app(tn.ID, "sign-in"), f.app(tn.ID, "web"), f.app(tn.ID, "unrelated")
	u3, b := f.user(other.ID, "cy@example.com"), f.app(other.ID, "sign-in")
	x1, x2, x3 := f.ssoSession(u1, signIn, "h1"), f.ssoSession(u2, signIn, "h2"), f.ssoSession(u1, web, "h3")
	o1 := f.ssoSession(u3, b, "h4")

	// Deleting a user deletes its shared sign-ins, whichever app holds them.
	must(t, f.st.DeleteUser(ctx, tn.ID, u1.ID))
	if f.ssoExists(x1) || f.ssoExists(x3) || !f.ssoExists(x2) || !f.ssoExists(o1) {
		t.Fatalf("after deleting a user: %v %v %v %v; want false false true true",
			f.ssoExists(x1), f.ssoExists(x3), f.ssoExists(x2), f.ssoExists(o1))
	}

	// Deleting an app that is not the sign-in app keeps them.
	linked := f.linked(u2, web, x2.ID)
	must(t, f.st.DeleteApplication(ctx, tn.ID, unrelated.ID))
	if !f.ssoExists(x2) {
		t.Fatal("deleting another application deleted a shared sign-in")
	}
	must(t, f.st.CheckSSOSession(ctx, tn.ID, u2.ID, x2.ID))

	// Deleting the sign-in app deletes them. A session in another app keeps
	// its link, and counts as ended because the shared sign-in is missing.
	must(t, f.st.DeleteApplication(ctx, tn.ID, signIn.ID))
	if f.ssoExists(x2) || !f.ssoExists(o1) {
		t.Fatalf("after deleting the sign-in app: %v %v; want false true", f.ssoExists(x2), f.ssoExists(o1))
	}
	got, err := f.st.GetSession(ctx, linked.ID)
	must(t, err)
	if got.SSOSessionID != x2.ID || got.RevokedAt != nil {
		t.Fatalf("session = %+v, want it unchanged", got)
	}
	wantErr(t, f.st.CheckSSOSession(ctx, tn.ID, u2.ID, x2.ID), domain.ErrNotFound)
}

func testSSOCleanup(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	before := ts(2 * time.Hour)
	expired, later := ts(time.Hour), ts(3*time.Hour)

	// Kept: expired, but a session links to it, active or revoked.
	withActive, withRevoked := f.ssoUntil(u, a, "h1", expired), f.ssoUntil(u, a, "h2", expired)
	s1, s2 := f.linked(u, a, withActive.ID), f.linked(u, a, withRevoked.ID)
	must(t, f.st.TouchSession(ctx, s1.ID, ts(0), later))
	must(t, f.st.TouchSession(ctx, s2.ID, ts(0), later))
	must(t, f.st.RevokeSession(ctx, s2.ID, ts(time.Minute)))
	// Kept: not expired, ended or not, or expiring exactly at before.
	notExpired, endedNotExpired := f.ssoUntil(u, a, "h3", later), f.ssoUntil(u, a, "h4", later)
	atBefore := f.ssoUntil(u, a, "h5", before)
	// Kept: renewed after it expired.
	renewed := f.ssoUntil(u, a, "h6", expired)
	r := *renewed
	r.TokenHash, r.ExpiresAt = "h6-new", later
	must(t, f.st.RenewSSOSession(ctx, &r, "h6"))

	// Deleted: expired with no links, ended or not. Also one whose only
	// session has expired too, so one call deletes both.
	gone, endedGone := f.ssoUntil(u, a, "h7", expired), f.ssoUntil(u, a, "h8", expired)
	bothExpired := f.ssoUntil(u, a, "h9", expired)
	s3 := f.linked(u, a, bothExpired.ID) // expires at ts(time.Hour)
	for _, x := range []*domain.SSOSession{endedNotExpired, endedGone} {
		_, err := f.st.EndSSOSessions(ctx, tn.ID, store.SSOFilter{ID: x.ID}, ts(time.Minute))
		must(t, err)
	}

	n, err := f.st.DeleteExpired(ctx, before)
	must(t, err)
	if n != 4 {
		t.Errorf("DeleteExpired deleted %d records, want 4: 3 shared sign-ins and 1 session", n)
	}
	for name, c := range map[string]struct {
		x    *domain.SSOSession
		kept bool
	}{
		"expired with an active session": {withActive, true}, "expired with a revoked session": {withRevoked, true},
		"not expired": {notExpired, true}, "ended, not expired": {endedNotExpired, true},
		"expiring at the cutoff": {atBefore, true}, "renewed": {renewed, true},
		"expired": {gone, false}, "ended and expired": {endedGone, false}, "expired with its session": {bothExpired, false},
	} {
		if f.ssoExists(c.x) != c.kept {
			t.Errorf("%s: kept = %v, want %v", name, !c.kept, c.kept)
		}
	}
	if _, err := f.st.GetSession(ctx, s3.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("the expired session was not deleted: %v", err)
	}
	for _, s := range []*domain.Session{s1, s2} {
		if _, err := f.st.GetSession(ctx, s.ID); err != nil {
			t.Errorf("session %s: %v", s.ID, err)
		}
	}
}
