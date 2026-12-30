package storetest

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

func (f fixture) idp(tenantID, provider string) *domain.IdentityProvider {
	return &domain.IdentityProvider{TenantID: tenantID, Provider: provider, ClientID: "client-" + provider,
		ClientSecret: "sealed-secret", Enabled: true, AllowSignUp: true, AllowedDomains: []string{"example.com", "example.org"},
		CreatedAt: ts(0).Add(123 * time.Millisecond), UpdatedAt: ts(time.Minute).Add(456 * time.Millisecond)}
}

func sameIdP(a, b *domain.IdentityProvider) bool {
	return a.TenantID == b.TenantID && a.Provider == b.Provider && a.ClientID == b.ClientID &&
		a.ClientSecret == b.ClientSecret && a.Enabled == b.Enabled && a.AllowSignUp == b.AllowSignUp &&
		reflect.DeepEqual(a.AllowedDomains, b.AllowedDomains) && a.CreatedAt.Equal(b.CreatedAt) && a.UpdatedAt.Equal(b.UpdatedAt) &&
		a.Issuer == b.Issuer && slices.Equal(a.Scopes, b.Scopes) && a.ClaimMapping == b.ClaimMapping &&
		a.TrustEmailVerified == b.TrustEmailVerified && a.DisplayName == b.DisplayName
}

func testIdentityProviders(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	g, gh := f.idp(tn.ID, domain.ProviderGoogle), f.idp(tn.ID, domain.ProviderGitHub)
	gh.AllowedDomains = nil
	must(t, f.st.PutIdentityProvider(ctx, gh, store.PutCondition{}))
	must(t, f.st.PutIdentityProvider(ctx, g, store.PutCondition{}))

	got, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	must(t, err)
	if !sameIdP(got, g) {
		t.Fatalf("got %+v, want %+v", got, g)
	}
	got, err = f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGitHub)
	must(t, err)
	if len(got.AllowedDomains) != 0 {
		t.Fatalf("nil AllowedDomains read as %v", got.AllowedDomains)
	}
	list, err := f.st.ListIdentityProviders(ctx, tn.ID)
	must(t, err)
	if len(list) != 2 || list[0].Provider != domain.ProviderGitHub || list[1].Provider != domain.ProviderGoogle {
		t.Fatalf("list = %+v, want github then google", list)
	}

	// Put again replaces the fields and keeps CreatedAt.
	again := f.idp(tn.ID, domain.ProviderGoogle)
	again.ClientID, again.ClientSecret, again.Enabled, again.AllowSignUp, again.AllowedDomains = "new-id", "new-secret", false, false, nil
	again.CreatedAt, again.UpdatedAt = ts(time.Hour), ts(2*time.Hour).Add(789*time.Millisecond)
	must(t, f.st.PutIdentityProvider(ctx, again, store.PutCondition{}))
	got, err = f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	must(t, err)
	if got.ClientID != "new-id" || got.ClientSecret != "new-secret" || got.Enabled || got.AllowSignUp ||
		len(got.AllowedDomains) != 0 || !got.UpdatedAt.Equal(again.UpdatedAt) || !got.CreatedAt.Equal(g.CreatedAt) {
		t.Fatalf("replaced provider = %+v", got)
	}

	// Another tenant cannot see them.
	_, err = f.st.GetIdentityProvider(ctx, other.ID, domain.ProviderGoogle)
	wantErr(t, err, domain.ErrNotFound)
	list, err = f.st.ListIdentityProviders(ctx, other.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("other tenant lists %d providers", len(list))
	}
	wantErr(t, f.st.DeleteIdentityProvider(ctx, other.ID, domain.ProviderGoogle), domain.ErrNotFound)
	wantErr(t, f.st.PutIdentityProvider(ctx, f.idp("no-such-tenant", domain.ProviderGoogle), store.PutCondition{}), domain.ErrNotFound)

	// The same provider in two tenants is two configurations.
	og := f.idp(other.ID, domain.ProviderGoogle)
	og.ClientID, og.ClientSecret, og.Enabled, og.AllowedDomains = "other-id", "other-secret", false, []string{"beta.test"}
	must(t, f.st.PutIdentityProvider(ctx, og, store.PutCondition{}))
	for tenantID, want := range map[string]*domain.IdentityProvider{tn.ID: again, other.ID: og} {
		x, err := f.st.GetIdentityProvider(ctx, tenantID, domain.ProviderGoogle)
		must(t, err)
		if x.ClientID != want.ClientID || x.ClientSecret != want.ClientSecret || x.Enabled != want.Enabled ||
			!reflect.DeepEqual(x.AllowedDomains, want.AllowedDomains) && len(x.AllowedDomains)+len(want.AllowedDomains) != 0 {
			t.Fatalf("tenant %s reads %+v, want its own %+v", tenantID, x, want)
		}
	}
	must(t, f.st.DeleteIdentityProvider(ctx, other.ID, domain.ProviderGoogle))
	x, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	must(t, err)
	if x.ClientID != "new-id" || x.ClientSecret != "new-secret" {
		t.Fatalf("deleting the other tenant's provider changed this one: %+v", x)
	}
	_, err = f.st.GetIdentityProvider(ctx, other.ID, domain.ProviderGoogle)
	wantErr(t, err, domain.ErrNotFound)

	must(t, f.st.DeleteIdentityProvider(ctx, tn.ID, domain.ProviderGoogle))
	wantErr(t, f.st.DeleteIdentityProvider(ctx, tn.ID, domain.ProviderGoogle), domain.ErrNotFound)
	_, err = f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	wantErr(t, err, domain.ErrNotFound)
	if _, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGitHub); err != nil {
		t.Fatalf("delete removed the other provider: %v", err)
	}
}

func (f fixture) extID(u *domain.User, provider, subject string, at time.Duration) *domain.ExternalIdentity {
	return &domain.ExternalIdentity{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Provider: provider,
		Subject: subject, Email: "x@example.com", CreatedAt: ts(at).Add(123 * time.Millisecond)}
}

func sameExt(a, b *domain.ExternalIdentity) bool {
	return a.ID == b.ID && a.TenantID == b.TenantID && a.UserID == b.UserID && a.Provider == b.Provider &&
		a.Subject == b.Subject && a.Issuer == b.Issuer && a.Email == b.Email && a.CreatedAt.Equal(b.CreatedAt) &&
		((a.LastUsedAt == nil && b.LastUsedAt == nil) || (a.LastUsedAt != nil && b.LastUsedAt != nil && a.LastUsedAt.Equal(*b.LastUsedAt)))
}

func testExternalIdentities(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, ou := f.user(tn.ID, "ada@example.com"), f.user(other.ID, "cy@example.com")
	g, gh := f.extID(u, domain.ProviderGoogle, "sub-1", 2*time.Minute), f.extID(u, domain.ProviderGitHub, "42", time.Minute)
	must(t, f.st.CreateExternalIdentity(ctx, g))
	must(t, f.st.CreateExternalIdentity(ctx, gh))

	got, err := f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-1")
	must(t, err)
	if !sameExt(got, g) || got.LastUsedAt != nil {
		t.Fatalf("got %+v, want %+v", got, g)
	}
	list, err := f.st.ListExternalIdentities(ctx, tn.ID, u.ID)
	must(t, err)
	if len(list) != 2 || !sameExt(list[0], gh) || !sameExt(list[1], g) {
		t.Fatalf("list = %+v, want oldest first", list)
	}

	at := ts(time.Hour).Add(321 * time.Millisecond)
	must(t, f.st.UseExternalIdentity(ctx, tn.ID, g.ID, "new@example.com", at))
	got, err = f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-1")
	must(t, err)
	if got.Email != "new@example.com" || got.LastUsedAt == nil || !got.LastUsedAt.Equal(at) {
		t.Fatalf("used identity = %+v", got)
	}
	wantErr(t, f.st.UseExternalIdentity(ctx, tn.ID, "missing", "a@example.com", at), domain.ErrNotFound)
	wantErr(t, f.st.UseExternalIdentity(ctx, other.ID, g.ID, "a@example.com", at), domain.ErrNotFound)

	// Missing user, and a user of another tenant.
	missing := f.extID(u, domain.ProviderGoogle, "sub-9", 0)
	missing.UserID = "no-such-user"
	wantErr(t, f.st.CreateExternalIdentity(ctx, missing), domain.ErrNotFound)
	foreign := f.extID(ou, domain.ProviderGoogle, "sub-9", 0)
	foreign.TenantID = tn.ID
	wantErr(t, f.st.CreateExternalIdentity(ctx, foreign), domain.ErrNotFound)

	_, err = f.st.GetExternalIdentity(ctx, other.ID, domain.ProviderGoogle, "sub-1")
	wantErr(t, err, domain.ErrNotFound)
	list, err = f.st.ListExternalIdentities(ctx, other.ID, u.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("other tenant lists %d identities", len(list))
	}

	wantErr(t, f.st.DeleteExternalIdentity(ctx, tn.ID, ou.ID, g.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeleteExternalIdentity(ctx, other.ID, u.ID, g.ID), domain.ErrNotFound)
	must(t, f.st.DeleteExternalIdentity(ctx, tn.ID, u.ID, g.ID))
	wantErr(t, f.st.DeleteExternalIdentity(ctx, tn.ID, u.ID, g.ID), domain.ErrNotFound)
	_, err = f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-1")
	wantErr(t, err, domain.ErrNotFound)
	list, err = f.st.ListExternalIdentities(ctx, tn.ID, u.ID)
	must(t, err)
	if len(list) != 1 || !sameExt(list[0], gh) {
		t.Fatalf("after delete: %+v", list)
	}
}

func testExternalIdentitiesAreUnique(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u1, u2, ou := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com"), f.user(other.ID, "cy@example.com")
	first := f.extID(u1, domain.ProviderGoogle, "sub-1", 0)
	must(t, f.st.CreateExternalIdentity(ctx, first))

	dupID := f.extID(u2, domain.ProviderGitHub, "7", 0)
	dupID.ID = first.ID
	wantErr(t, f.st.CreateExternalIdentity(ctx, dupID), domain.ErrConflict)
	wantErr(t, f.st.CreateExternalIdentity(ctx, f.extID(u2, domain.ProviderGoogle, "sub-1", 0)), domain.ErrConflict)
	wantErr(t, f.st.CreateExternalIdentity(ctx, f.extID(u1, domain.ProviderGoogle, "sub-2", 0)), domain.ErrConflict)

	for name, u := range map[string]*domain.User{"u1": u1, "u2": u2} {
		list, err := f.st.ListExternalIdentities(ctx, tn.ID, u.ID)
		must(t, err)
		want := 0
		if name == "u1" {
			want = 1
		}
		if len(list) != want {
			t.Fatalf("after refused creates %s has %d identities, want %d", name, len(list), want)
		}
	}

	// The same subject in another tenant or provider is a different account.
	must(t, f.st.CreateExternalIdentity(ctx, f.extID(ou, domain.ProviderGoogle, "sub-1", 0)))
	must(t, f.st.CreateExternalIdentity(ctx, f.extID(u2, domain.ProviderGitHub, "sub-1", 0)))

	// The refused attempts changed nothing.
	got, err := f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-1")
	must(t, err)
	if !sameExt(got, first) {
		t.Fatalf("identity changed: %+v", got)
	}
}

func testExternalIdentityRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	const n = 8
	users := make([]*domain.User, n)
	for i := range n {
		users[i] = f.user(tn.ID, string(rune('a'+i))+"@example.com")
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.CreateExternalIdentity(ctx, f.extID(users[i], domain.ProviderGoogle, "same-subject", 0))
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("link %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d users linked the subject, want exactly 1", won)
	}

	// One user, eight subjects of the same provider: at most one identity per
	// (tenant, user, provider).
	u := f.user(tn.ID, "one@example.com")
	errs = make([]error, n)
	start = make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.CreateExternalIdentity(ctx, f.extID(u, domain.ProviderGitHub, "subject-"+string(rune('a'+i)), 0))
		}()
	}
	close(start)
	wg.Wait()
	won = 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("link %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d subjects were linked to one user, want exactly 1", won)
	}
	list, err := f.st.ListExternalIdentities(ctx, tn.ID, u.ID)
	must(t, err)
	if len(list) != 1 {
		t.Fatalf("the user has %d identities of one provider, want 1", len(list))
	}
}

// extLogin is an external login. ApplicationID and LinkUserID are random on
// purpose and match no row: external logins have no foreign keys, because
// they expire in 10 minutes.
func (f fixture) extLogin(tenantID, id string) *domain.ExternalLogin {
	return &domain.ExternalLogin{ID: id, TenantID: tenantID, ApplicationID: security.NewID(), Provider: domain.ProviderGoogle,
		RedirectURI: "https://app.test/callback", Verifier: "sealed-verifier", Nonce: "sealed-nonce",
		LinkUserID: security.NewID(), AuthorizeRequest: "sealed-request", ExpiresAt: ts(10 * time.Minute).Add(123 * time.Millisecond)}
}

func testExternalLogins(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	l := f.extLogin(tn.ID, "login-1")
	must(t, f.st.CreateExternalLogin(ctx, l))
	dup := f.extLogin(tn.ID, "login-1")
	wantErr(t, f.st.CreateExternalLogin(ctx, dup), domain.ErrConflict)

	at := ts(time.Minute).Add(250 * time.Millisecond)
	got, err := f.st.ConsumeExternalLogin(ctx, l.ID, at)
	must(t, err)
	if got.UsedAt == nil || !got.UsedAt.Equal(at) {
		t.Fatalf("UsedAt = %v, want %v", got.UsedAt, at)
	}
	if !got.ExpiresAt.Equal(l.ExpiresAt) {
		t.Fatalf("ExpiresAt = %v, want %v", got.ExpiresAt, l.ExpiresAt)
	}
	got.UsedAt, got.ExpiresAt = nil, l.ExpiresAt
	if !reflect.DeepEqual(got, l) {
		t.Fatalf("got %+v, want %+v", got, l)
	}
	_, err = f.st.ConsumeExternalLogin(ctx, l.ID, at)
	wantErr(t, err, domain.ErrNotFound)

	// Not at or after expiry, and not unknown.
	for name, when := range map[string]time.Time{"at expiry": l.ExpiresAt, "after expiry": l.ExpiresAt.Add(time.Second)} {
		x := f.extLogin(tn.ID, "login-"+name)
		must(t, f.st.CreateExternalLogin(ctx, x))
		_, err := f.st.ConsumeExternalLogin(ctx, x.ID, when)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("consume %s: got %v, want %v", name, err, domain.ErrNotFound)
		}
	}
	// One millisecond before expiry works. A consume refused at expiry leaves
	// the login unused, so a consume before expiry still works.
	edge := f.extLogin(tn.ID, "login-edge")
	must(t, f.st.CreateExternalLogin(ctx, edge))
	_, err = f.st.ConsumeExternalLogin(ctx, edge.ID, edge.ExpiresAt)
	wantErr(t, err, domain.ErrNotFound)
	late, err := f.st.ConsumeExternalLogin(ctx, edge.ID, edge.ExpiresAt.Add(-time.Millisecond))
	must(t, err)
	if late.UsedAt == nil || !late.UsedAt.Equal(edge.ExpiresAt.Add(-time.Millisecond)) {
		t.Fatalf("UsedAt = %v", late.UsedAt)
	}
	_, err = f.st.ConsumeExternalLogin(ctx, "missing", at)
	wantErr(t, err, domain.ErrNotFound)

	// A login without a link user round-trips as empty.
	plain := f.extLogin(tn.ID, "login-plain")
	plain.LinkUserID = ""
	must(t, f.st.CreateExternalLogin(ctx, plain))
	got, err = f.st.ConsumeExternalLogin(ctx, plain.ID, at)
	must(t, err)
	if got.LinkUserID != "" {
		t.Fatalf("LinkUserID = %q", got.LinkUserID)
	}
}

func testExternalLoginRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	l := f.extLogin(tn.ID, "race")
	must(t, f.st.CreateExternalLogin(ctx, l))
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = f.st.ConsumeExternalLogin(ctx, l.ID, ts(0))
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrNotFound):
			t.Fatalf("consume %d: got error %v, want %v", i+1, err, domain.ErrNotFound)
		}
	}
	if won != 1 {
		t.Fatalf("%d consumers got the login, want exactly 1", won)
	}
}

func testExternalDeletes(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u1, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	x1, x2 := f.extID(u1, domain.ProviderGoogle, "sub-1", 0), f.extID(u2, domain.ProviderGoogle, "sub-2", 0)
	must(t, f.st.CreateExternalIdentity(ctx, x1))
	must(t, f.st.CreateExternalIdentity(ctx, x2))

	must(t, f.st.DeleteUser(ctx, tn.ID, u1.ID))
	_, err := f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-1")
	wantErr(t, err, domain.ErrNotFound)
	list, err := f.st.ListExternalIdentities(ctx, tn.ID, u1.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("deleted user still has %d identities", len(list))
	}
	if _, err := f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-2"); err != nil {
		t.Fatalf("the other user's identity: %v", err)
	}
	// The subject can be linked again.
	must(t, f.st.CreateExternalIdentity(ctx, f.extID(u2, domain.ProviderGitHub, "sub-1", time.Minute)))
	u3 := f.user(tn.ID, "cy@example.com")
	must(t, f.st.CreateExternalIdentity(ctx, f.extID(u3, domain.ProviderGoogle, "sub-1", time.Minute)))

	// DeleteExpired removes only logins that expired before the cutoff, used
	// or not, and counts them.
	for id, exp := range map[string]time.Time{"old-1": ts(time.Minute), "old-2": ts(2 * time.Minute),
		"edge": ts(3 * time.Minute), "new": ts(4 * time.Minute)} {
		l := f.extLogin(tn.ID, id)
		l.ExpiresAt = exp
		must(t, f.st.CreateExternalLogin(ctx, l))
	}
	_, err = f.st.ConsumeExternalLogin(ctx, "old-1", ts(0))
	must(t, err)
	n, err := f.st.DeleteExpired(ctx, ts(3*time.Minute))
	must(t, err)
	if n != 2 {
		t.Fatalf("DeleteExpired removed %d, want 2", n)
	}
	for id, want := range map[string]bool{"old-1": false, "old-2": false, "edge": true, "new": true} {
		_, err := f.st.ConsumeExternalLogin(ctx, id, ts(0))
		if (err == nil) != want {
			t.Fatalf("login %q: consume error %v, want found %v", id, err, want)
		}
	}
	if _, err := f.st.GetExternalIdentity(ctx, tn.ID, domain.ProviderGoogle, "sub-2"); err != nil {
		t.Fatalf("DeleteExpired changed the identities: %v", err)
	}
}

func testUsersWithoutPassword(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: "social@example.com", Name: "S", PasswordHash: "",
		Status: domain.StatusActive, EmailVerified: true, CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateUser(ctx, u))
	got, err := f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	if got.PasswordHash != "" || got.Email != u.Email {
		t.Fatalf("GetUser = %+v", got)
	}
	got, err = f.st.GetUserByEmail(ctx, tn.ID, u.Email)
	must(t, err)
	if got.PasswordHash != "" || got.ID != u.ID {
		t.Fatalf("GetUserByEmail = %+v", got)
	}
	got.Name, got.UpdatedAt = "Renamed", ts(time.Minute)
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	got, err = f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	if got.PasswordHash != "" || got.Name != "Renamed" {
		t.Fatalf("after update = %+v", got)
	}
}

// genericIdP is a provider that uses every field of a generic one.
func (f fixture) genericIdP(tenantID, provider string) *domain.IdentityProvider {
	p := f.idp(tenantID, provider)
	p.AllowedDomains = []string{}
	p.Issuer = "https://login.example.com/t/1"
	p.Scopes = []string{"openid", "email", "groups"}
	p.ClaimMapping = domain.ClaimMapping{Email: "upn", EmailVerified: "email_verified", Name: "display"}
	p.TrustEmailVerified = true
	p.DisplayName = "Acme SSO"
	return p
}

// longest returns n bytes that start with prefix, the rest being the
// characters a JSON encoder may write as six bytes or two, so that a column
// sized for the value but not for its encoding is found out.
func longest(prefix string, n int) string {
	return (prefix + strings.Repeat(`<&>"\`, n))[:n]
}

func testIdentityProviderOIDCFields(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	const name = "acme-sso"
	// check reads the provider both ways and compares every field.
	check := func(what string, want *domain.IdentityProvider) {
		t.Helper()
		got, err := f.st.GetIdentityProvider(ctx, want.TenantID, want.Provider)
		must(t, err)
		if !sameIdP(got, want) || got.Scopes == nil {
			t.Fatalf("%s: Get = %+v, want %+v", what, got, want)
		}
		list, err := f.st.ListIdentityProviders(ctx, want.TenantID)
		must(t, err)
		for _, x := range list {
			if x.Provider == want.Provider {
				if !sameIdP(x, want) || x.Scopes == nil {
					t.Fatalf("%s: List = %+v, want %+v", what, x, want)
				}
				return
			}
		}
		t.Fatalf("%s: %s is not listed", what, want.Provider)
	}
	// change returns a copy of p with each of the five new fields changed.
	change := func(p *domain.IdentityProvider, n int) *domain.IdentityProvider {
		c := *p
		c.Issuer = fmt.Sprintf("https://login%d.example.com", n)
		c.Scopes = []string{"openid", fmt.Sprintf("scope%d", n)}
		c.ClaimMapping = domain.ClaimMapping{Email: fmt.Sprintf("e%d", n), EmailVerified: fmt.Sprintf("v%d", n), Name: fmt.Sprintf("n%d", n)}
		c.TrustEmailVerified = !p.TrustEmailVerified
		c.DisplayName = fmt.Sprintf("Name %d", n)
		c.UpdatedAt = p.UpdatedAt.Add(time.Second)
		return &c
	}

	first := f.genericIdP(tn.ID, name)
	must(t, f.st.PutIdentityProvider(ctx, first, store.PutCondition{}))
	check("put", first)

	// The store keeps its own copy of the scopes: a caller that changes its
	// slice, given to Put or returned by Get, does not change the record.
	given := f.genericIdP(tn.ID, "own-copy")
	must(t, f.st.PutIdentityProvider(ctx, given, store.PutCondition{}))
	given.Scopes[0] = "changed"
	check("changed after Put", f.genericIdP(tn.ID, "own-copy"))
	read, err := f.st.GetIdentityProvider(ctx, tn.ID, "own-copy")
	must(t, err)
	read.Scopes[0] = "changed"
	check("changed after Get", f.genericIdP(tn.ID, "own-copy"))

	// Every kind of update writes the new fields.
	conditional := change(first, 1)
	must(t, f.st.PutIdentityProvider(ctx, conditional, store.PutCondition{Expect: first.UpdatedAt}))
	check("conditional update", conditional)
	unconditional := change(conditional, 2)
	must(t, f.st.PutIdentityProvider(ctx, unconditional, store.PutCondition{}))
	check("unconditional replace", unconditional)

	// So does the insert that must create.
	created := f.genericIdP(tn.ID, "created-sso")
	must(t, f.st.PutIdentityProvider(ctx, created, store.PutCondition{MustNotExist: true}))
	check("insert that must create", created)

	noScopes := f.genericIdP(tn.ID, "no-scopes")
	noScopes.Scopes = nil
	must(t, f.st.PutIdentityProvider(ctx, noScopes, store.PutCondition{}))
	check("nil scopes", noScopes)

	google := f.idp(tn.ID, domain.ProviderGoogle)
	must(t, f.st.PutIdentityProvider(ctx, google, store.PutCondition{}))
	got, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	must(t, err)
	if got.Issuer != "" || got.Scopes == nil || len(got.Scopes) != 0 || got.ClaimMapping != (domain.ClaimMapping{}) ||
		got.TrustEmailVerified || got.DisplayName != "" {
		t.Fatalf("a built-in provider reads back %+v, want the new fields empty", got)
	}

	// The longest values the service accepts are stored whole.
	long := f.genericIdP(tn.ID, strings.Repeat("a", 32))
	long.Issuer = "https://login.example.com/" + strings.Repeat("i", 255-len("https://login.example.com/"))
	long.Scopes = nil
	for i := range 20 {
		long.Scopes = append(long.Scopes, fmt.Sprintf("%02d", i)+strings.Repeat("<&>", 21)[:62])
	}
	long.ClaimMapping = domain.ClaimMapping{Email: longest("e", 64), EmailVerified: longest("v", 64), Name: longest("n", 64)}
	long.DisplayName = strings.Repeat("\U0001F511", 64)
	must(t, f.st.PutIdentityProvider(ctx, long, store.PutCondition{}))
	check("longest values", long)

	list, err := f.st.ListIdentityProviders(ctx, other.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("other tenant lists %d providers", len(list))
	}
	_, err = f.st.GetIdentityProvider(ctx, other.ID, name)
	wantErr(t, err, domain.ErrNotFound)
}

func testExternalIdentityIssuer(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	linked := f.extID(u, "acme-sso", strings.Repeat("s", 255), time.Minute)
	linked.Issuer = "https://login.example.com/" + strings.Repeat("i", 255-len("https://login.example.com/"))
	plain := f.extID(u, domain.ProviderGoogle, "sub-1", 2*time.Minute)
	must(t, f.st.CreateExternalIdentity(ctx, linked))
	must(t, f.st.CreateExternalIdentity(ctx, plain))

	check := func(what string, want *domain.ExternalIdentity) {
		t.Helper()
		got, err := f.st.GetExternalIdentity(ctx, tn.ID, want.Provider, want.Subject)
		must(t, err)
		if !sameExt(got, want) {
			t.Fatalf("%s: Get = %+v, want %+v", what, got, want)
		}
		list, err := f.st.ListExternalIdentities(ctx, tn.ID, u.ID)
		must(t, err)
		for _, x := range list {
			if x.ID == want.ID {
				if !sameExt(x, want) {
					t.Fatalf("%s: List = %+v, want %+v", what, x, want)
				}
				return
			}
		}
		t.Fatalf("%s: the identity is not listed", what)
	}
	check("with an issuer", linked)
	check("without one", plain)

	at := ts(time.Hour)
	must(t, f.st.UseExternalIdentity(ctx, tn.ID, linked.ID, "new@example.com", at))
	linked.Email, linked.LastUsedAt = "new@example.com", &at
	check("after use", linked)
}
