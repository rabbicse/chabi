package mongostore

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// TestMongoOldRecordsHaveNoDPoPFields: applications and refresh tokens written
// before DPoP have no require_dpop and no dpop_jkt. They read as not required
// and not bound, and an update adds the setting.
func TestMongoOldRecordsHaveNoDPoPFields(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)

	_, err := st.applications.InsertOne(ctx, bson.D{eq("_id", "old-app"), eq("tenant_id", p.tenant.ID),
		eq("name", "old"), eq("type", "public"), eq("client_id", "old-client"), eq("client_secret_hash", ""),
		eq("redirect_uris", bson.A{}), eq("allowed_origins", bson.A{}), eq("access_token_ttl", int64(900)),
		eq("refresh_token_ttl", int64(3600)), eq("status", domain.StatusActive), eq("created_at", now),
		eq("updated_at", now), eq("sso_enabled", false), eq("webauthn_rp_id", ""), eq("webauthn_origins", bson.A{}),
		eq("track_devices", false)})
	must(t, err)
	_, err = st.refreshTokens.InsertOne(ctx, bson.D{eq("_id", "old-token"), eq("session_id", "s1"),
		eq("token_hash", "old-hash"), eq("created_at", now), eq("expires_at", now.Add(time.Hour)), eq("used_at", nil)})
	must(t, err)

	a, err := st.GetApplication(ctx, p.tenant.ID, "old-app")
	must(t, err)
	if a.ClientID != "old-client" || a.RequireDPoP {
		t.Fatalf("old application read as %+v, want RequireDPoP false", a)
	}
	rt, err := st.GetRefreshTokenByHash(ctx, "old-hash")
	must(t, err)
	if rt.ID != "old-token" || rt.DPoPJKT != "" {
		t.Fatalf("old refresh token read as %+v, want no DPoPJKT", rt)
	}
	rt, reused, err := st.ConsumeRefreshToken(ctx, "old-hash", now)
	must(t, err)
	if reused || rt.DPoPJKT != "" {
		t.Fatalf("old refresh token used as %+v (reused %v), want no DPoPJKT", rt, reused)
	}

	a.RequireDPoP = true
	must(t, st.UpdateApplication(ctx, a, time.Time{}))
	a, err = st.GetApplication(ctx, p.tenant.ID, "old-app")
	must(t, err)
	if !a.RequireDPoP {
		t.Fatal("after an update: RequireDPoP false, want true")
	}
}
