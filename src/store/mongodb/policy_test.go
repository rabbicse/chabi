package mongostore

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// TestMongoOldTenantHasNoPolicy: a tenant document written before tenant
// policies has none of the four fields. It reads as off with no limits, in
// GetTenant and ListTenants, and the first update adds the fields.
func TestMongoOldTenantHasNoPolicy(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	id := security.NewID()
	_, err := st.tenants.InsertOne(ctx, bson.D{eq("_id", id), eq("slug", id), eq("name", "old"),
		eq("status", domain.StatusActive), eq("created_at", now), eq("updated_at", now),
		eq("sso_application_id", ""), eq("mfa_remember_days", 0)})
	must(t, err)
	check := func(tn *domain.Tenant, what string) {
		t.Helper()
		if tn.MFARequired != domain.MFARequiredOff || tn.PasswordMinLength != 0 || tn.MaxFailedLogins != 0 || tn.LockoutSeconds != 0 {
			t.Fatalf("%s: old tenant read as %+v, want off, 0, 0, 0", what, tn)
		}
	}
	got, err := st.GetTenant(ctx, id)
	must(t, err)
	check(got, "GetTenant")
	all, _, err := st.ListTenants(ctx, store.Page{Limit: 100})
	must(t, err)
	found := false
	for _, tn := range all {
		if tn.ID == id {
			found = true
			check(tn, "ListTenants")
		}
	}
	if !found {
		t.Fatal("ListTenants did not return the old tenant")
	}
	next := *got
	next.MFARequired, next.PasswordMinLength, next.MaxFailedLogins, next.LockoutSeconds = domain.MFARequiredAll, 14, 3, 600
	next.UpdatedAt = now.Add(1)
	must(t, st.UpdateTenant(ctx, &next, got.UpdatedAt))
	got, err = st.GetTenant(ctx, id)
	must(t, err)
	if got.MFARequired != domain.MFARequiredAll || got.PasswordMinLength != 14 || got.MaxFailedLogins != 3 || got.LockoutSeconds != 600 {
		t.Fatalf("after an update: %+v", got)
	}
}

// TestMongoOldSessionHasNoAuthMethods: a session and a shared sign-in saved
// before sign-in methods were recorded have no auth_methods and read with
// none.
func TestMongoOldSessionHasNoAuthMethods(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	sid, xid := security.NewID(), security.NewID()
	_, err := st.sessions.InsertOne(ctx, bson.D{eq("_id", sid), eq("tenant_id", p.tenant.ID), eq("user_id", p.user.ID),
		eq("application_id", p.app.ID), eq("created_at", now), eq("last_used_at", now), eq("expires_at", now.Add(time.Hour)),
		eq("revoked_at", nil)})
	must(t, err)
	_, err = st.ssoSessions.InsertOne(ctx, bson.D{eq("_id", xid), eq("tenant_id", p.tenant.ID), eq("user_id", p.user.ID),
		eq("application_id", p.app.ID), eq("token_hash", xid), eq("security_stamp", "s"), eq("auth_time", now),
		eq("created_at", now), eq("last_used_at", now), eq("expires_at", now.Add(time.Hour)), eq("ended_at", nil)})
	must(t, err)
	s, err := st.GetSession(ctx, sid)
	must(t, err)
	if len(s.AuthMethods) != 0 {
		t.Fatalf("old session has methods %v", s.AuthMethods)
	}
	x, err := st.GetSSOSession(ctx, p.tenant.ID, xid)
	must(t, err)
	if len(x.AuthMethods) != 0 {
		t.Fatalf("old shared sign-in has methods %v", x.AuthMethods)
	}
}

// TestMongoTenantWithoutSignUp: a tenant document written before the sign_up
// setting has no such field. It reads as open, in GetTenant and ListTenants,
// and an update adds the field.
func TestMongoTenantWithoutSignUp(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	id := security.NewID()
	_, err := st.tenants.InsertOne(ctx, bson.D{eq("_id", id), eq("slug", id), eq("name", "old"),
		eq("status", domain.StatusActive), eq("created_at", now), eq("updated_at", now),
		eq("sso_application_id", ""), eq("mfa_remember_days", 0), eq("mfa_required", domain.MFARequiredOff),
		eq("password_min_length", 0), eq("max_failed_logins", 0), eq("lockout_seconds", 0)})
	must(t, err)
	got, err := st.GetTenant(ctx, id)
	must(t, err)
	if got.SignUp != domain.SignUpOpen {
		t.Fatalf("GetTenant: sign_up = %q, want open", got.SignUp)
	}
	all, _, err := st.ListTenants(ctx, store.Page{Limit: 100})
	must(t, err)
	found := false
	for _, tn := range all {
		if tn.ID == id {
			found = true
			if tn.SignUp != domain.SignUpOpen {
				t.Fatalf("ListTenants: sign_up = %q, want open", tn.SignUp)
			}
		}
	}
	if !found {
		t.Fatal("ListTenants did not return the old tenant")
	}
	next := *got
	next.SignUp, next.UpdatedAt = domain.SignUpInvited, now.Add(time.Millisecond)
	must(t, st.UpdateTenant(ctx, &next, got.UpdatedAt))
	got, err = st.GetTenant(ctx, id)
	must(t, err)
	if got.SignUp != domain.SignUpInvited {
		t.Fatalf("after an update: sign_up = %q, want invited", got.SignUp)
	}
}
