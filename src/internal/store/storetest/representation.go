package storetest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// sameJSON checks that the record read has exactly the JSON of the one written.
func sameJSON(t *testing.T, what string, written, read any) {
	t.Helper()
	w, _ := json.Marshal(written)
	r, _ := json.Marshal(read)
	if string(w) != string(r) {
		t.Fatalf("%s reads back differently:\nwritten %s\nread    %s", what, w, r)
	}
}

// testRepresentationsRoundTrip checks that a tenant, an application, a user, a
// role, a group and an invitation read back with exactly the JSON they were written with, through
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
		sameJSON(t, what, written, read)
	}

	tn := &domain.Tenant{ID: security.NewID(), Slug: "acme", Name: "Acme", Status: domain.StatusActive,
		CreatedAt: at, UpdatedAt: at, MFARememberDays: 0,
		MFARequired: "admins", PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800, SignUp: domain.SignUpInvited}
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

	// A provider with its lists empty, as a built-in one has them, and one
	// that uses every field; a link with an issuer and one without.
	builtIn := &domain.IdentityProvider{TenantID: tn.ID, Provider: domain.ProviderGoogle, ClientID: "id", ClientSecret: "sealed",
		AllowedDomains: []string{}, Scopes: []string{}, CreatedAt: at, UpdatedAt: at}
	generic := f.genericIdP(tn.ID, "acme-sso")
	generic.CreatedAt, generic.UpdatedAt = at, at
	for _, p := range []*domain.IdentityProvider{builtIn, generic} {
		must(t, f.st.PutIdentityProvider(ctx, p, store.PutCondition{}))
		x, err := f.st.GetIdentityProvider(ctx, tn.ID, p.Provider)
		must(t, err)
		same("identity provider "+p.Provider, p, x)
	}
	providers, err := f.st.ListIdentityProviders(ctx, tn.ID)
	must(t, err)
	if len(providers) != 2 {
		t.Fatalf("ListIdentityProviders: %d providers", len(providers))
	}
	same("a generic provider (ListIdentityProviders)", generic, providers[0])
	same("a built-in provider (ListIdentityProviders)", builtIn, providers[1])

	for _, e := range []*domain.ExternalIdentity{
		{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, Provider: domain.ProviderGoogle, Subject: "1", CreatedAt: at},
		{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, Provider: "acme-sso", Subject: "1", Issuer: generic.Issuer, CreatedAt: at},
	} {
		must(t, f.st.CreateExternalIdentity(ctx, e))
		x, err := f.st.GetExternalIdentity(ctx, tn.ID, e.Provider, e.Subject)
		must(t, err)
		same("an external identity at "+e.Provider, e, x)
	}

	t.Run("group", func(t *testing.T) {
		for _, description := range []string{"", "who runs it"} {
			g := &domain.Group{ID: security.NewID(), TenantID: tn.ID, Name: "g" + security.NewID(), Description: description, CreatedAt: at, UpdatedAt: at}
			must(t, f.st.CreateGroup(ctx, g))
			must(t, f.st.AddGroupMember(ctx, tn.ID, g.ID, u.ID, at))
			checkGroup := func(what string) {
				t.Helper()
				x, err := f.st.GetGroup(ctx, tn.ID, g.ID)
				must(t, err)
				sameJSON(t, what+" (GetGroup)", g, x)
				list, _, err := f.st.ListGroups(ctx, tn.ID, store.Page{Limit: 10})
				must(t, err)
				held, err := f.st.ListUserGroups(ctx, tn.ID, u.ID)
				must(t, err)
				seen := 0
				for _, x := range append(list, held...) {
					if x.ID == g.ID {
						sameJSON(t, what+" (ListGroups, ListUserGroups)", g, x)
						seen++
					}
				}
				if seen != 2 {
					t.Fatalf("%s: found %d times in ListGroups and ListUserGroups, want 2", what, seen)
				}
			}
			checkGroup("a group")
			g.Description, g.UpdatedAt = "changed", at.Add(time.Millisecond)
			must(t, f.st.UpdateGroup(ctx, g, at))
			checkGroup("an updated group")
		}
	})

	t.Run("invitation", func(t *testing.T) {
		f := fixture{t: t, st: f.st}
		for _, ids := range [][]string{{}, {"b", "a"}} {
			inv := newInvitation(tn.ID, security.NewID()+"@example.com", at)
			inv.RoleIDs, inv.GroupIDs = ids, ids
			f.invite(inv)
			check := func(what string) {
				t.Helper()
				f.checkInvitation(what+" (GetInvitation)", inv, at)
				list, _, err := f.st.ListInvitations(ctx, tn.ID, store.InvitationFilter{Now: at}, store.Page{Limit: 10})
				must(t, err)
				for _, x := range list {
					if x.ID == inv.ID {
						sameInvitation(t, what+" (ListInvitations)", inv, x)
						return
					}
				}
				t.Fatalf("%s: not listed", what)
			}
			check("an invitation")
			byHash, err := f.st.GetInvitationByTokenHash(ctx, inv.TokenHash, at)
			must(t, err)
			sameInvitation(t, "an invitation (GetInvitationByTokenHash)", inv, byHash)
			must(t, f.st.RevokeInvitation(ctx, tn.ID, inv.ID, at.Add(time.Millisecond)))
			inv = closed(inv, domain.InvitationRevoked, "", at.Add(time.Millisecond))
			check("a revoked invitation")
		}
	})
}
