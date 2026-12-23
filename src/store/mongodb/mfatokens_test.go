package mongostore

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// TestMongoOldMFARecordHasNothingSpent: an MFA subdocument written before
// mfa_tokens were single use has no tokens_spent_through. It reads as 0, so
// nothing is spent, and the first update adds the field.
func TestMongoOldMFARecordHasNothingSpent(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	u := addPeople(t, st).user
	old := bson.D{eq("id", "m1"), eq("version", int64(3)), eq("totp_secret", "sealed"), eq("last_step", int64(7)),
		eq("recovery_hashes", bson.A{"h1"}), eq("failures", 0), eq("locked_until", nil),
		eq("created_at", now), eq("confirmed_at", now)}
	_, err := st.users.UpdateOne(ctx, owned(u.TenantID, u.ID), bson.D{eq("$set", bson.D{eq("mfa", old)})})
	must(t, err)
	if n := count(t, st.users, bson.D{eq("_id", u.ID), eq("mfa.tokens_spent_through", bson.D{eq("$exists", true)})}); n != 0 {
		t.Fatal("the old record already has the field; update this test")
	}
	m, err := st.GetMFA(ctx, u.TenantID, u.ID)
	must(t, err)
	if m.ID != "m1" || m.Version != 3 || m.LastStep != 7 || m.TokensSpentThrough != 0 {
		t.Fatalf("old record read as %+v, want mark 0", m)
	}
	m.TokensSpentThrough = 42
	must(t, st.UpdateMFA(ctx, m))
	m, err = st.GetMFA(ctx, u.TenantID, u.ID)
	must(t, err)
	if m.TokensSpentThrough != 42 || m.LastStep != 7 {
		t.Fatalf("after an update: %+v, want mark 42", m)
	}
}
