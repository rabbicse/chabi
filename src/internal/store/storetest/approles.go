package storetest

import (
	"fmt"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// testApplicationRoles covers the roles of an application, which are a
// relation of their own beside the roles of a user.
func testApplicationRoles(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	app := f.app(tn.ID, "worker")
	perm := func(name string) *domain.Permission {
		p := &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: name, CreatedAt: ts(0)}
		must(t, f.st.CreatePermission(ctx, p))
		return p
	}
	read, _ := perm("ledger:read"), perm("ledger:write")
	role := func(name string, perms ...string) *domain.Role {
		r := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: name, CreatedAt: ts(0), UpdatedAt: ts(0)}
		must(t, f.st.CreateRole(ctx, r))
		must(t, f.st.SetRolePermissions(ctx, tn.ID, r.ID, perms, ts(0), time.Time{}))
		return r
	}
	writer := role("ledger-writer", "ledger:read", "ledger:write")
	reader := role("reader", "ledger:read")

	// held lists the application's roles as "name[permissions]".
	held := func(applicationID string) []string {
		t.Helper()
		roles, err := f.st.ListApplicationRoles(ctx, tn.ID, applicationID)
		must(t, err)
		if roles == nil {
			t.Fatal("the list of roles is nil, want an empty slice")
		}
		out := []string{}
		for _, r := range roles {
			out = append(out, r.Name+fmt.Sprint(r.Permissions))
		}
		return out
	}
	want := func(applicationID string, roles ...string) {
		t.Helper()
		if got := held(applicationID); fmt.Sprintf("%q", got) != fmt.Sprintf("%q", roles) {
			t.Fatalf("application roles = %q, want %q", got, roles)
		}
	}

	want(app.ID)
	want("missing")

	must(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, writer.ID, ts(0)))
	must(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, writer.ID, ts(time.Minute))) // idempotent
	want(app.ID, "ledger-writer[ledger:read ledger:write]")

	// Sorted by role name, not by the order of assignment.
	audit := role("audit")
	must(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, reader.ID, ts(0)))
	must(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, audit.ID, ts(0)))
	want(app.ID, "audit[]", "ledger-writer[ledger:read ledger:write]", "reader[ledger:read]")
	must(t, f.st.UnassignApplicationRole(ctx, tn.ID, app.ID, audit.ID))

	wantErr(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, "missing", ts(0)), domain.ErrNotFound)
	wantErr(t, f.st.AssignApplicationRole(ctx, tn.ID, "missing", writer.ID, ts(0)), domain.ErrNotFound)
	want("missing")

	// The roles of users and of applications are separate.
	u := f.user(tn.ID, "ada@example.com")
	people := role("people")
	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, people.ID, ts(0)))
	want(app.ID, "ledger-writer[ledger:read ledger:write]", "reader[ledger:read]")
	userRoles, err := f.st.ListUserRoles(ctx, tn.ID, u.ID)
	must(t, err)
	if len(userRoles) != 1 || userRoles[0].ID != people.ID {
		t.Fatalf("user roles=%+v, want only %q", userRoles, people.Name)
	}

	must(t, f.st.UnassignApplicationRole(ctx, tn.ID, app.ID, reader.ID))
	wantErr(t, f.st.UnassignApplicationRole(ctx, tn.ID, app.ID, reader.ID), domain.ErrNotFound)
	wantErr(t, f.st.UnassignApplicationRole(ctx, tn.ID, "missing", writer.ID), domain.ErrNotFound)
	want(app.ID, "ledger-writer[ledger:read ledger:write]")

	// A change to an assigned role is seen at once.
	must(t, f.st.SetRolePermissions(ctx, tn.ID, writer.ID, []string{"ledger:read"}, ts(0), time.Time{}))
	want(app.ID, "ledger-writer[ledger:read]")
	must(t, f.st.SetRolePermissions(ctx, tn.ID, writer.ID, []string{"ledger:read", "ledger:write"}, ts(0), time.Time{}))
	must(t, f.st.DeletePermission(ctx, tn.ID, read.ID))
	want(app.ID, "ledger-writer[ledger:write]")

	// Writing the application keeps its roles.
	stored, err := f.st.GetApplication(ctx, tn.ID, app.ID)
	must(t, err)
	stored.Name = "renamed"
	must(t, f.st.UpdateApplication(ctx, stored, time.Time{}))
	must(t, f.st.SetApplicationSSO(ctx, tn.ID, app.ID, true, ts(time.Minute)))
	want(app.ID, "ledger-writer[ledger:write]")

	// A deleted role is gone from the application, and a new role with its
	// name is not the same role.
	must(t, f.st.DeleteRole(ctx, tn.ID, writer.ID))
	want(app.ID)
	wantErr(t, f.st.UnassignApplicationRole(ctx, tn.ID, app.ID, writer.ID), domain.ErrNotFound)
	again := role("ledger-writer", "ledger:write")
	want(app.ID)

	// A new application with the name of a deleted one has no roles.
	must(t, f.st.AssignApplicationRole(ctx, tn.ID, app.ID, again.ID, ts(0)))
	must(t, f.st.DeleteApplication(ctx, tn.ID, app.ID))
	want(app.ID)
	want(f.app(tn.ID, "renamed").ID)
}
