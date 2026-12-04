package mongostore

import (
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// TestMongoOPAQUERecordKeepsUserFields: the record lives inside the user
// document, so setting it must change only the password hash and update time,
// and a user saved by an older server, with no record, must read as having none.
func TestMongoOPAQUERecordKeepsUserFields(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	at := func(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
	locked, last := at(9000), at(8000)

	old := bson.D{{Key: "_id", Value: "u0"}, {Key: "tenant_id", Value: "t1"}, {Key: "email", Value: "old@acme.test"},
		{Key: "name", Value: "Old"}, {Key: "password_hash", Value: "hash"}, {Key: "status", Value: "active"},
		{Key: "email_verified", Value: false}, {Key: "failed_logins", Value: int32(0)},
		{Key: "created_at", Value: at(1000)}, {Key: "updated_at", Value: at(2000)}}
	_, err := st.users.InsertOne(ctx, old)
	must(t, err)
	if _, err := st.GetOPAQUERecord(ctx, "t1", "u0"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("a user from an older server has a record: %v", err)
	}

	must(t, st.CreateTenant(ctx, &domain.Tenant{ID: "t1", Slug: "acme", Name: "Acme", Status: "active",
		CreatedAt: at(1000), UpdatedAt: at(1000)}))
	u := &domain.User{ID: "u1", TenantID: "t1", Email: "a@acme.test", Name: "Ann", PasswordHash: "hash",
		Status: "active", EmailVerified: true, FailedLogins: 3, LockedUntil: &locked, LastLoginAt: &last,
		CreatedAt: at(1000), UpdatedAt: at(2000)}
	must(t, st.CreateUser(ctx, u))
	r := &domain.OPAQUERecord{ID: "r1", TenantID: "t1", UserID: "u1", Suite: 1, Record: []byte{1, 2, 3}, CreatedAt: at(3000)}
	must(t, st.SetOPAQUERecord(ctx, r, at(4000), time.Time{}))

	got, err := st.GetUser(ctx, "t1", "u1")
	must(t, err)
	want := *u
	want.PasswordHash, want.UpdatedAt = r.PasswordHash(), at(4000)
	if got.ID != want.ID || got.TenantID != want.TenantID || got.Email != want.Email || got.Name != want.Name ||
		got.Status != want.Status || !got.EmailVerified || got.FailedLogins != 3 ||
		got.LockedUntil == nil || !got.LockedUntil.Equal(locked) || got.LastLoginAt == nil || !got.LastLoginAt.Equal(last) ||
		!got.CreatedAt.Equal(want.CreatedAt) || got.PasswordHash != want.PasswordHash || !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Errorf("user = %+v, want %+v", got, want)
	}
	rec, err := st.GetOPAQUERecord(ctx, "t1", "u1")
	must(t, err)
	if rec.ID != "r1" || rec.TenantID != "t1" || rec.UserID != "u1" || rec.Suite != 1 ||
		string(rec.Record) != "\x01\x02\x03" || !rec.CreatedAt.Equal(at(3000)) {
		t.Errorf("record = %+v", rec)
	}
}
