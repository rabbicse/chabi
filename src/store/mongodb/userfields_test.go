package mongostore

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// TestMongoOldRecordsHaveNoUserFields: users and applications written before
// user fields have no fields and no token_fields. They read as no values and
// an empty list, and an update adds them.
func TestMongoOldRecordsHaveNoUserFields(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	_, err := st.applications.InsertOne(ctx, bson.D{eq("_id", "old-app"), eq("tenant_id", p.tenant.ID),
		eq("name", "old"), eq("type", "public"), eq("client_id", "old-client"), eq("client_secret_hash", ""),
		eq("redirect_uris", bson.A{}), eq("allowed_origins", bson.A{}), eq("access_token_ttl", int64(900)),
		eq("refresh_token_ttl", int64(3600)), eq("status", domain.StatusActive), eq("created_at", now),
		eq("updated_at", now), eq("sso_enabled", false), eq("webauthn_rp_id", ""), eq("webauthn_origins", bson.A{}),
		eq("track_devices", false), eq("require_dpop", false)})
	must(t, err)
	_, err = st.users.InsertOne(ctx, bson.D{eq("_id", "old-user"), eq("tenant_id", p.tenant.ID),
		eq("email", "old@example.com"), eq("name", "Old"), eq("password_hash", "h"), eq("status", domain.StatusActive),
		eq("email_verified", true), eq("failed_logins", 0), eq("locked_until", nil), eq("last_login_at", nil),
		eq("created_at", now), eq("updated_at", now)})
	must(t, err)

	a, err := st.GetApplication(ctx, p.tenant.ID, "old-app")
	must(t, err)
	if a.ClientID != "old-client" || a.TokenFields == nil || len(a.TokenFields) != 0 {
		t.Fatalf("old application read as %+v, want TokenFields []", a)
	}
	u, err := st.GetUser(ctx, p.tenant.ID, "old-user")
	must(t, err)
	if u.Email != "old@example.com" || len(u.Fields) != 0 {
		t.Fatalf("old user read as %+v, want no values", u)
	}

	a.TokenFields, a.UpdatedAt = []string{"f2", "f1"}, now.Add(time.Second)
	must(t, st.UpdateApplication(ctx, a, now))
	a, err = st.GetApplication(ctx, p.tenant.ID, "old-app")
	must(t, err)
	if !slices.Equal(a.TokenFields, []string{"f2", "f1"}) {
		t.Fatalf("after an update: TokenFields = %q, want [f2 f1]", a.TokenFields)
	}
	u.Fields, u.UpdatedAt = map[string]json.RawMessage{"f1": json.RawMessage(`"<é>"`)}, now.Add(time.Second)
	must(t, st.UpdateUser(ctx, u, now))
	u, err = st.GetUser(ctx, p.tenant.ID, "old-user")
	must(t, err)
	if len(u.Fields) != 1 || string(u.Fields["f1"]) != `"<é>"` {
		t.Fatalf("after an update: Fields = %q", u.Fields)
	}
}

// TestUserFieldDocs needs no database: the documents have the keys that the
// filters, the index and the updates use, and values keep their bytes.
func TestUserFieldDocs(t *testing.T) {
	raw, err := encode(&userFieldDoc{})
	must(t, err)
	elems, err := raw.Elements()
	must(t, err)
	var keys []string
	for _, e := range elems {
		keys = append(keys, e.Key())
	}
	if want := []string{"_id", "tenant_id", "name", "label", "type", "options", "max_length", "edit", "visible_to_user",
		"required_at_sign_up", "created_at", "updated_at"}; fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Errorf("keys %v, want %v", keys, want)
	}

	raw, err = encode(&userDoc{Fields: map[string]json.RawMessage{"f1": json.RawMessage(`"\"é\" <b>\u2028"`), "f2": json.RawMessage(`9007199254740991`)}})
	must(t, err)
	var d userDoc
	must(t, bson.Unmarshal(raw, &d))
	if len(d.Fields) != 2 || string(d.Fields["f1"]) != `"\"é\" <b>\u2028"` || string(d.Fields["f2"]) != `9007199254740991` {
		t.Errorf("the values read back as %q", d.Fields)
	}
	if f := toUserField(&userFieldDoc{}); f.Options == nil {
		t.Error("a field without options reads as nil, want an empty list")
	}
	if a := toApplication(&applicationDoc{}); a.TokenFields == nil {
		t.Error("an application without token fields reads as nil, want an empty list")
	}
}
