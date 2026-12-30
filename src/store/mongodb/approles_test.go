package mongostore

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// TestMongoOldApplicationHasNoRoles: applications written before machine clients
// could hold roles have no roles field. They hold none, can be given one, and
// keep it when they are updated.
func TestMongoOldApplicationHasNoRoles(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	tn := p.tenant.ID
	_, err := st.applications.InsertOne(ctx, bson.D{eq("_id", "a1"), eq("tenant_id", tn), eq("name", "Old"),
		eq("type", "confidential"), eq("client_id", "app_old"), eq("client_secret_hash", "h"),
		eq("redirect_uris", bson.A{}), eq("allowed_origins", bson.A{}),
		eq("access_token_ttl", int64(900)), eq("refresh_token_ttl", int64(3600)), eq("status", "active"),
		eq("created_at", now), eq("updated_at", now)})
	must(t, err)
	role := &domain.Role{ID: security.NewID(), TenantID: tn, Name: "reader", CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateRole(ctx, role))
	held := func(want int) {
		t.Helper()
		roles, err := st.ListApplicationRoles(ctx, tn, "a1")
		must(t, err)
		if len(roles) != want || (want == 1 && roles[0].ID != role.ID) {
			t.Fatalf("got %d roles %+v, want %d", len(roles), roles, want)
		}
	}

	held(0)
	must(t, st.AssignApplicationRole(ctx, tn, "a1", role.ID, now))
	held(1)
	a, err := st.GetApplication(ctx, tn, "a1")
	must(t, err)
	a.Name, a.UpdatedAt = "Renamed", now.Add(time.Minute)
	must(t, st.UpdateApplication(ctx, a, now))
	held(1)
}

// TestMongoApplicationRolesStayInTheirTenant: MongoDB has no foreign keys, so
// the list itself must ignore an assignment whose role belongs to another
// tenant. Deleting a role also removes its assignments.
func TestMongoApplicationRolesStayInTheirTenant(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p, other := addPeople(t, st), addPeople(t, st)
	foreign := &domain.Role{ID: security.NewID(), TenantID: other.tenant.ID, Name: "theirs", CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateRole(ctx, foreign))
	_, err := st.applications.UpdateOne(ctx, owned(p.tenant.ID, p.app.ID), bson.D{eq("$push", bson.D{
		eq("roles", bson.D{eq("role_id", foreign.ID), eq("created_at", now)})})})
	must(t, err)
	roles, err := st.ListApplicationRoles(ctx, p.tenant.ID, p.app.ID)
	must(t, err)
	if len(roles) != 0 {
		t.Fatalf("got a role of another tenant: %+v", roles)
	}

	own := &domain.Role{ID: security.NewID(), TenantID: p.tenant.ID, Name: "ours", CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateRole(ctx, own))
	must(t, st.AssignApplicationRole(ctx, p.tenant.ID, p.app.ID, own.ID, now))
	must(t, st.DeleteRole(ctx, p.tenant.ID, own.ID))
	if n := count(t, st.applications, bson.D{eq("roles.role_id", own.ID)}); n != 0 {
		t.Fatalf("%d applications still name the deleted role", n)
	}
}
