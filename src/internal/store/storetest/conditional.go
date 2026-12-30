package storetest

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// casTarget is one kind of record that takes a conditional update. write
// stores value in one field of the record id of tenantID, with updated_at =
// at, if its updated_at is expect (or always, for a zero expect); a tenant
// ignores tenantID. read returns the stored updated_at and that field.
type casTarget struct {
	id    string
	write func(tenantID, id, value string, at, expect time.Time) error
	read  func(id string) (time.Time, string, error)
}

// casTargets creates one record of every kind, each with updated_at ts(0).
func (f fixture) casTargets(tn *domain.Tenant) map[string]casTarget {
	t := f.t
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	role := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "editor", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, role))
	// A role of its own, so that the two kinds of role update do not share
	// an updated_at.
	granted := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "viewer", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, granted))
	for _, name := range []string{"stale", "v1", "v2", "v3"} {
		must(t, f.st.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: name, CreatedAt: ts(0)}))
	}
	idp := f.idp(tn.ID, domain.ProviderGoogle)
	idp.UpdatedAt = ts(0)
	must(t, f.st.PutIdentityProvider(ctx, idp, store.PutCondition{}))
	// SetOPAQUERecord compares the user's updated_at; a user of its own.
	ou := f.user(tn.ID, "opaque@example.com")

	targets := map[string]casTarget{
		"tenant": {id: tn.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				c := *tn
				c.ID, c.Name, c.UpdatedAt = id, v, at
				return f.st.UpdateTenant(ctx, &c, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetTenant(ctx, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, x.Name, nil
			}},
		"application": {id: a.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				c := *a
				c.TenantID, c.ID, c.Name, c.UpdatedAt = tenantID, id, v, at
				return f.st.UpdateApplication(ctx, &c, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetApplication(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, x.Name, nil
			}},
		"user": {id: u.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				c := *u
				c.TenantID, c.ID, c.Name, c.UpdatedAt = tenantID, id, v, at
				return f.st.UpdateUser(ctx, &c, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetUser(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, x.Name, nil
			}},
		"role": {id: role.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				c := *role
				c.TenantID, c.ID, c.Name, c.UpdatedAt = tenantID, id, v, at
				return f.st.UpdateRole(ctx, &c, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetRole(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, x.Name, nil
			}},
		"role permissions": {id: granted.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				return f.st.SetRolePermissions(ctx, tenantID, id, []string{v}, at, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetRole(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, strings.Join(x.Permissions, ","), nil
			}},
		"identity provider": {id: domain.ProviderGoogle,
			write: func(tenantID, provider, v string, at, expect time.Time) error {
				c := *idp
				c.TenantID, c.Provider, c.ClientID, c.UpdatedAt = tenantID, provider, v, at
				return f.st.PutIdentityProvider(ctx, &c, store.PutCondition{Expect: expect})
			},
			read: func(provider string) (time.Time, string, error) {
				x, err := f.st.GetIdentityProvider(ctx, tn.ID, provider)
				if err != nil {
					return time.Time{}, "", err
				}
				if !x.CreatedAt.Equal(idp.CreatedAt) {
					t.Errorf("identity provider CreatedAt changed to %v", x.CreatedAt)
				}
				return x.UpdatedAt, x.ClientID, nil
			}},
		"opaque record": {id: ou.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				r := f.opaqueRecord(&domain.User{TenantID: tenantID, ID: id}, 1)
				r.Record = []byte(v)
				return f.st.SetOPAQUERecord(ctx, r, at, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := f.st.GetUser(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				r, err := f.st.GetOPAQUERecord(ctx, tn.ID, id)
				if errors.Is(err, domain.ErrNotFound) {
					return x.UpdatedAt, "", nil
				}
				if err != nil {
					return time.Time{}, "", err
				}
				if x.PasswordHash != r.PasswordHash() {
					t.Errorf("password hash %q does not name the record %q", x.PasswordHash, r.PasswordHash())
				}
				return x.UpdatedAt, string(r.Record), nil
			}},
	}
	if gs, ok := f.st.(store.Groups); ok {
		g := f.group(tn.ID, "staff")
		targets["group"] = casTarget{id: g.ID,
			write: func(tenantID, id, v string, at, expect time.Time) error {
				c := *g
				c.TenantID, c.ID, c.Name, c.UpdatedAt = tenantID, id, v, at
				return gs.UpdateGroup(ctx, &c, expect)
			},
			read: func(id string) (time.Time, string, error) {
				x, err := gs.GetGroup(ctx, tn.ID, id)
				if err != nil {
					return time.Time{}, "", err
				}
				return x.UpdatedAt, x.Name, nil
			}}
	}
	return targets
}

// testConditionalUpdate checks the compare-and-swap of every update that
// takes an expected updated_at.
func testConditionalUpdate(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	missing := map[string]string{"identity provider": domain.ProviderGitHub}
	// Milliseconds are part of the comparison.
	at1, at2, at3 := ts(time.Minute).Add(456*time.Millisecond), ts(2*time.Minute).Add(789*time.Millisecond), ts(3*time.Minute)
	if _, ok := f.st.(store.Groups); !ok {
		t.Run("group", func(t *testing.T) { groupsOf(t, f.st) }) // reports the skip
	}
	for name, c := range f.casTargets(tn) {
		t.Run(name, func(t *testing.T) {
			want := func(at time.Time, value string) {
				t.Helper()
				got, v, err := c.read(c.id)
				must(t, err)
				if !got.Equal(at) || v != value {
					t.Fatalf("stored (%v, %q), want (%v, %q)", got, v, at, value)
				}
			}
			_, initial, err := c.read(c.id)
			must(t, err)

			wantErr(t, c.write(tn.ID, c.id, "stale", at1, ts(time.Second)), store.ErrStale)
			want(ts(0), initial)
			wantErr(t, c.write(tn.ID, c.id, "stale", at1, ts(time.Millisecond)), store.ErrStale)
			want(ts(0), initial)

			must(t, c.write(tn.ID, c.id, "v1", at1, ts(0)))
			want(at1, "v1")
			// The expectation that just succeeded is now out of date.
			wantErr(t, c.write(tn.ID, c.id, "v2", at2, ts(0)), store.ErrStale)
			want(at1, "v1")
			// One millisecond off is stale too.
			wantErr(t, c.write(tn.ID, c.id, "v2", at2, at1.Add(time.Millisecond)), store.ErrStale)
			want(at1, "v1")
			must(t, c.write(tn.ID, c.id, "v2", at2, at1))
			want(at2, "v2")

			id := missing[name]
			if id == "" {
				id = security.NewID()
			}
			wantErr(t, c.write(tn.ID, id, "v3", at3, at2), domain.ErrNotFound)
			wantErr(t, c.write(tn.ID, id, "v3", at3, time.Time{}), func() error {
				if name == "identity provider" {
					return nil // an unconditional put creates it
				}
				return domain.ErrNotFound
			}())
			want(at2, "v2")

			// Through another tenant the record does not exist, whatever the
			// expectation, so it is not found rather than stale.
			if name != "tenant" {
				wantErr(t, c.write(other.ID, c.id, "v3", at3, at2), domain.ErrNotFound)
				wantErr(t, c.write(other.ID, c.id, "v3", at3, ts(time.Second)), domain.ErrNotFound)
				want(at2, "v2")
			}
			if name == "role permissions" {
				// Staleness is reported before an unknown permission.
				wantErr(t, c.write(tn.ID, c.id, "no-such-permission", at3, ts(time.Second)), store.ErrStale)
				want(at2, "v2")
			}

			// A zero expectation writes whatever is stored.
			must(t, c.write(tn.ID, c.id, "v3", at3, time.Time{}))
			want(at3, "v3")
		})
	}
}

// testConditionalUpdateRace checks that the comparison and the write are one
// atomic step: of writers that all expect the same updated_at, one wins.
func testConditionalUpdateRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	targets := f.casTargets(tn)
	for _, name := range []string{"tenant", "role permissions"} {
		c := targets[name]
		t.Run(name, func(t *testing.T) {
			const writers = 8
			values := []string{"stale", "v1", "v2", "v3", "stale", "v1", "v2", "v3"}
			errs := make([]error, writers)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					errs[i] = c.write(tn.ID, c.id, values[i], ts(time.Minute).Add(time.Duration(i+1)*time.Millisecond), ts(0))
				}()
			}
			close(start)
			wg.Wait()
			winner := -1
			for i, err := range errs {
				switch {
				case err == nil && winner < 0:
					winner = i
				case err == nil:
					t.Fatalf("writers %d and %d both succeeded with the same expectation", winner, i)
				default:
					wantErr(t, err, store.ErrStale)
				}
			}
			if winner < 0 {
				t.Fatal("no writer succeeded")
			}
			at, v, err := c.read(c.id)
			must(t, err)
			if !at.Equal(ts(time.Minute).Add(time.Duration(winner+1)*time.Millisecond)) || v != values[winner] {
				t.Fatalf("stored (%v, %q), but writer %d won", at, v, winner)
			}
		})
	}
}

// testPutIdentityProviderMustNotExist checks that a put which must create the
// provider never replaces one, also when several race.
func testPutIdentityProviderMustNotExist(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	first := f.idp(tn.ID, domain.ProviderGoogle)
	must(t, f.st.PutIdentityProvider(ctx, first, store.PutCondition{MustNotExist: true}))
	second := f.idp(tn.ID, domain.ProviderGoogle)
	second.ClientID, second.UpdatedAt = "second", ts(time.Hour)
	wantErr(t, f.st.PutIdentityProvider(ctx, second, store.PutCondition{MustNotExist: true}), store.ErrStale)
	got, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle)
	must(t, err)
	if !sameIdP(got, first) {
		t.Fatalf("got %+v, want the first put %+v", got, first)
	}
	wantErr(t, f.st.PutIdentityProvider(ctx, f.idp("no-such-tenant", domain.ProviderGoogle),
		store.PutCondition{MustNotExist: true}), domain.ErrNotFound)

	// Both conditions at once is a mistake, refused before anything is read.
	for _, p := range []*domain.IdentityProvider{second, f.idp(tn.ID, domain.ProviderGitHub)} {
		err := f.st.PutIdentityProvider(ctx, p, store.PutCondition{Expect: first.UpdatedAt, MustNotExist: true})
		wantErr(t, err, store.ErrInvalidPutCondition)
		var de *domain.Error
		if !errors.As(err, &de) || de.Kind != domain.KindInvalid {
			t.Fatalf("got %v, want a domain error of KindInvalid", err)
		}
	}
	if got, err := f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGoogle); err != nil || !sameIdP(got, first) {
		t.Fatalf("an invalid put changed the provider: %+v, %v", got, err)
	}
	_, err = f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGitHub)
	wantErr(t, err, domain.ErrNotFound)

	const writers = 8
	errs := make([]error, writers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := f.idp(tn.ID, domain.ProviderGitHub)
			p.ClientID = "writer-" + string(rune('a'+i))
			<-start
			errs[i] = f.st.PutIdentityProvider(ctx, p, store.PutCondition{MustNotExist: true})
		}()
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner < 0:
			winner = i
		case err == nil:
			t.Fatalf("writers %d and %d both created the provider", winner, i)
		default:
			wantErr(t, err, store.ErrStale)
		}
	}
	if winner < 0 {
		t.Fatal("no writer created the provider")
	}
	got, err = f.st.GetIdentityProvider(ctx, tn.ID, domain.ProviderGitHub)
	must(t, err)
	if got.ClientID != "writer-"+string(rune('a'+winner)) {
		t.Fatalf("stored %q, but writer %d won", got.ClientID, winner)
	}
}
