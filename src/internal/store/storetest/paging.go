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

	// Every paged list honours After: the newest tenant is skipped.
	tenants, _, err := f.st.ListTenants(ctx, store.Page{Limit: 100})
	must(t, err)
	tail, _, err := f.st.ListTenants(ctx, store.Page{Limit: 100, After: &store.Cursor{CreatedAt: tenants[0].CreatedAt, ID: tenants[0].ID}})
	must(t, err)
	if len(tail) != len(tenants)-1 {
		t.Fatalf("tenants after the first: %d of %d", len(tail), len(tenants))
	}
}
