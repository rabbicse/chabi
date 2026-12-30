package storetest

import (
	"fmt"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// testCursorPaging walks a list with Page.After (keyset paging) and checks it
// returns the same order as offset paging, with ties on created_at broken by
// ID, without counting the cursor, and without depending on the record the
// cursor names still existing.
func testCursorPaging(t *testing.T, f fixture) {
	tn := f.tenant("paging")
	other := f.tenant("paging-other")
	f.user(other.ID, "elsewhere@example.com")
	// Three users share one created_at, so the ID decides their order.
	for i := 0; i < 7; i++ {
		u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: fmt.Sprintf("p%d@example.com", i), Name: "N",
			PasswordHash: "h", Status: domain.StatusActive, CreatedAt: ts(time.Duration(i/3) * time.Minute), UpdatedAt: ts(0)}
		if i%2 == 1 {
			u.Status = domain.StatusDisabled
		}
		must(t, f.st.CreateUser(ctx, u))
	}
	all, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 100})
	must(t, err)
	if total != 7 || len(all) != 7 {
		t.Fatalf("total=%d len=%d", total, len(all))
	}
	after := func(u *domain.User) *store.Cursor { return &store.Cursor{CreatedAt: u.CreatedAt, ID: u.ID} }

	var walked []*domain.User
	p := store.Page{Limit: 2}
	for i := 0; i < 10; i++ {
		page, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, p)
		must(t, err)
		if total != 7 {
			t.Fatalf("total with a cursor = %d, want the whole count 7", total)
		}
		walked = append(walked, page...)
		if len(page) < 2 {
			break
		}
		p.After = after(page[len(page)-1])
	}
	if len(walked) != 7 {
		t.Fatalf("walked %d users, want 7", len(walked))
	}
	for i := range all {
		if walked[i].ID != all[i].ID {
			t.Fatalf("item %d: cursor order %s, offset order %s", i, walked[i].ID, all[i].ID)
		}
	}

	// Filters still apply after the cursor.
	disabled, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{Status: domain.StatusDisabled},
		store.Page{Limit: 100, After: after(all[0])})
	must(t, err)
	for _, u := range disabled {
		if u.Status != domain.StatusDisabled || u.ID == all[0].ID {
			t.Fatalf("filter or cursor ignored: %+v", u)
		}
	}
	if total != 3 {
		t.Fatalf("filtered total = %d, want 3", total)
	}

	// The cursor names a position, not a record: deleting that record changes
	// nothing for the pages after it.
	rest, _, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 100, After: after(all[2])})
	must(t, err)
	must(t, f.st.DeleteUser(ctx, tn.ID, all[2].ID))
	again, _, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 100, After: after(all[2])})
	must(t, err)
	if len(rest) != 4 || len(again) != 4 || again[0].ID != all[3].ID {
		t.Fatalf("after a deleted cursor record: before %d, after %d", len(rest), len(again))
	}

	// Every other paged list honours After too.
	testCursorOnEachList(t, f)

	// Every paged list honours After: the newest tenant is skipped.
	tenants, _, err := f.st.ListTenants(ctx, store.Page{Limit: 100})
	must(t, err)
	tail, _, err := f.st.ListTenants(ctx, store.Page{Limit: 100, After: &store.Cursor{CreatedAt: tenants[0].CreatedAt, ID: tenants[0].ID}})
	must(t, err)
	if len(tail) != len(tenants)-1 {
		t.Fatalf("tenants after the first: %d of %d", len(tail), len(tenants))
	}
}

// testCursorOnEachList checks After on every paged list besides users and
// tenants: three items, a cursor at the newest, two left in order.
func testCursorOnEachList(t *testing.T, f fixture) {
	tn := f.tenant("paging-each")
	u := f.user(tn.ID, "each@example.com")
	a := f.app(tn.ID, "each")
	type pos = store.Cursor
	type pagedList struct {
		add  func(i int)
		list func(p store.Page) ([]pos, error)
	}
	lists := map[string]pagedList{
		"applications": {
			func(i int) { f.app(tn.ID, fmt.Sprintf("each-%d", i)) },
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListApplications(ctx, tn.ID, p)
				return positions(l, func(x *domain.Application) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
		"permissions": {
			func(i int) {
				must(t, f.st.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: fmt.Sprintf("p:%d", i), CreatedAt: ts(time.Duration(i) * time.Second)}))
			},
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListPermissions(ctx, tn.ID, p)
				return positions(l, func(x *domain.Permission) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
		"roles": {
			func(i int) {
				must(t, f.st.CreateRole(ctx, &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: fmt.Sprintf("r%d", i), CreatedAt: ts(time.Duration(i) * time.Second), UpdatedAt: ts(0)}))
			},
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListRoles(ctx, tn.ID, p)
				return positions(l, func(x *domain.Role) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
		"sessions": {
			func(int) { f.session(u, a) },
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListSessions(ctx, tn.ID, store.SessionFilter{UserID: u.ID}, p)
				return positions(l, func(x *domain.Session) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
		"devices": {
			func(i int) { f.device(u, ts(time.Duration(i)*time.Second)) },
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListDevices(ctx, tn.ID, u.ID, p)
				return positions(l, func(x *domain.Device) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
		"audit": {
			func(i int) {
				must(t, f.st.AppendAuditEvent(ctx, &domain.AuditEvent{ID: security.NewID(), TenantID: tn.ID, Type: "paging", ActorType: "user",
					ActorID: "u1", CreatedAt: ts(time.Duration(i) * time.Second)}))
			},
			func(p store.Page) ([]pos, error) {
				l, _, err := f.st.ListAuditEvents(ctx, tn.ID, store.AuditFilter{Type: "paging"}, p)
				return positions(l, func(x *domain.AuditEvent) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
			},
		},
	}
	g := f.group(tn.ID, "members")
	lists["groups"] = pagedList{
		func(i int) {
			must(t, f.st.CreateGroup(ctx, newGroup(tn.ID, fmt.Sprintf("g%d", i), ts(time.Duration(i+1)*time.Second))))
		},
		func(p store.Page) ([]pos, error) {
			l, _, err := f.st.ListGroups(ctx, tn.ID, p)
			return positions(l, func(x *domain.Group) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
		},
	}
	lists["group members"] = pagedList{
		func(i int) {
			m := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: fmt.Sprintf("member%d@example.com", i), Name: "N",
				PasswordHash: "h", Status: domain.StatusActive, CreatedAt: ts(time.Duration(i) * time.Second), UpdatedAt: ts(0)}
			must(t, f.st.CreateUser(ctx, m))
			must(t, f.st.AddGroupMember(ctx, tn.ID, g.ID, m.ID, ts(0)))
		},
		func(p store.Page) ([]pos, error) {
			l, _, err := f.st.ListGroupMembers(ctx, tn.ID, g.ID, p)
			return positions(l, func(x *domain.User) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
		},
	}
	lists["invitations"] = pagedList{
		func(i int) {
			f.invite(newInvitation(tn.ID, fmt.Sprintf("i%d@example.com", i), ts(time.Duration(i)*time.Second)))
		},
		func(p store.Page) ([]pos, error) {
			l, _, err := f.st.ListInvitations(ctx, tn.ID, store.InvitationFilter{Now: ts(0)}, p)
			return positions(l, func(x *domain.Invitation) pos { return pos{CreatedAt: x.CreatedAt, ID: x.ID} }), err
		},
	}
	for name, l := range lists {
		for i := 0; i < 3; i++ {
			l.add(i)
		}
		all, err := l.list(store.Page{Limit: 100})
		must(t, err)
		if len(all) < 3 {
			t.Fatalf("%s: %d items", name, len(all))
		}
		rest, err := l.list(store.Page{Limit: 100, After: &all[0]})
		must(t, err)
		if len(rest) != len(all)-1 || rest[0].ID != all[1].ID {
			t.Fatalf("%s: After ignored (%d of %d)", name, len(rest), len(all))
		}
	}
}

func positions[T any](items []T, at func(T) store.Cursor) []store.Cursor {
	out := make([]store.Cursor, len(items))
	for i, x := range items {
		out[i] = at(x)
	}
	return out
}
