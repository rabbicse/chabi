package storetest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// testRepresentationsRoundTrip checks that a tenant, an application, a user
// and a role read back with exactly the JSON they were written with, through
// every read. The API's entity tags are hashes of that JSON, and the tag a
// write answers is computed from the record the service wrote, so any field
// whose form changes in the store (an empty list read back as null, a time in
// another zone) makes the next read's tag differ and the client's next
// If-Match fail. The records are in the form the service writes: every list
// non-nil, empty ones included, and times in UTC to the millisecond.
func testRepresentationsRoundTrip(t *testing.T, f fixture) {
	at := ts(0).Add(123 * time.Millisecond)
	same := func(what string, written, read any) {
		t.Helper()
		w, _ := json.Marshal(written)
		r, _ := json.Marshal(read)
		if string(w) != string(r) {
			t.Fatalf("%s reads back differently:\nwritten %s\nread    %s", what, w, r)
		}
	}

	tn := &domain.Tenant{ID: security.NewID(), Slug: "acme", Name: "Acme", Status: domain.StatusActive,
		CreatedAt: at, UpdatedAt: at, MFARememberDays: 0,
		MFARequired: "admins", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800}
	must(t, f.st.CreateTenant(ctx, tn))
	got, err := f.st.GetTenant(ctx, tn.ID)
	must(t, err)
	same("a tenant", tn, got)

	// An application with every list empty, then one with values whose
	// lists are emptied by an update.
	empty := &domain.Application{ID: security.NewID(), TenantID: tn.ID, Name: "empty", Type: domain.AppPublic,
		ClientID: "app_" + security.NewID(), RedirectURIs: []string{}, AllowedOrigins: []string{},
		AccessTokenTTL: 900, RefreshTokenTTL: 3600, Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at,
		WebAuthnOrigins: []string{}}
	must(t, f.st.CreateApplication(ctx, empty))
	full := &domain.Application{ID: security.NewID(), TenantID: tn.ID, Name: "full", Type: domain.AppConfidential,
		ClientID: "app_" + security.NewID(), ClientSecretHash: "x", RedirectURIs: []string{"https://a.test/cb"},
		AllowedOrigins: []string{"https://a.test"}, AccessTokenTTL: 900, RefreshTokenTTL: 3600, Status: domain.StatusActive,
		CreatedAt: at, UpdatedAt: at, WebAuthnRPID: "a.test", WebAuthnOrigins: []string{"https://a.test"}, TrackDevices: true,
		RequireDPoP: true}
	must(t, f.st.CreateApplication(ctx, full))
	checkApp := func(what string, a *domain.Application) {
		t.Helper()
		x, err := f.st.GetApplication(ctx, tn.ID, a.ID)
		must(t, err)
		same(what+" (GetApplication)", a, x)
		x, err = f.st.GetApplicationByClientID(ctx, a.ClientID)
		must(t, err)
		same(what+" (GetApplicationByClientID)", a, x)
		list, _, err := f.st.ListApplications(ctx, tn.ID, store.Page{Limit: 10})
		must(t, err)
		for _, x := range list {
			if x.ID == a.ID {
				same(what+" (ListApplications)", a, x)
			}
		}
	}
	checkApp("an application with empty lists", empty)
	checkApp("an application with lists", full)
	emptied := *full
	emptied.RedirectURIs, emptied.AllowedOrigins, emptied.WebAuthnRPID, emptied.WebAuthnOrigins = []string{}, []string{}, "", []string{}
	emptied.UpdatedAt = at.Add(time.Millisecond)
	must(t, f.st.UpdateApplication(ctx, &emptied, at))
	checkApp("an application whose lists were emptied", &emptied)

	u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: "ada@example.com", Name: "", PasswordHash: "h",
		Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}
	must(t, f.st.CreateUser(ctx, u))
	x, err := f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	same("a user", u, x)

	r := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "empty", Permissions: []string{}, CreatedAt: at, UpdatedAt: at}
	must(t, f.st.CreateRole(ctx, r))
	y, err := f.st.GetRole(ctx, tn.ID, r.ID)
	must(t, err)
	same("a role without permissions", r, y)
	roles, _, err := f.st.ListRoles(ctx, tn.ID, store.Page{Limit: 10})
	must(t, err)
	if len(roles) != 1 {
		t.Fatalf("ListRoles: %d roles", len(roles))
	}
	same("a role without permissions (ListRoles)", r, roles[0])
}
