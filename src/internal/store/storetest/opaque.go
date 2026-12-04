package storetest

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

func (f fixture) opaqueRecord(u *domain.User, bytesOf byte) *domain.OPAQUERecord {
	return &domain.OPAQUERecord{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Suite: 1,
		Record: bytes.Repeat([]byte{bytesOf}, 192), CreatedAt: ts(time.Minute)}
}

func (f fixture) checkOPAQUERecord(want *domain.OPAQUERecord) {
	f.t.Helper()
	got, err := f.st.GetOPAQUERecord(ctx, want.TenantID, want.UserID)
	must(f.t, err)
	if got.ID != want.ID || got.TenantID != want.TenantID || got.UserID != want.UserID || got.Suite != want.Suite ||
		!bytes.Equal(got.Record, want.Record) || !got.CreatedAt.Equal(want.CreatedAt) {
		f.t.Fatalf("record = %+v, want %+v", got, want)
	}
	u, err := f.st.GetUser(ctx, want.TenantID, want.UserID)
	must(f.t, err)
	if u.PasswordHash != want.PasswordHash() {
		f.t.Fatalf("PasswordHash = %q, want %q", u.PasswordHash, want.PasswordHash())
	}
}

func testOPAQUERecords(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, ou := f.user(tn.ID, "ada@example.com"), f.user(other.ID, "cy@example.com")

	_, err := f.st.GetOPAQUERecord(ctx, tn.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)

	r1 := f.opaqueRecord(u, 1)
	must(t, f.st.SetOPAQUERecord(ctx, r1, ts(2*time.Minute), time.Time{}))
	f.checkOPAQUERecord(r1)
	got, err := f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	if !got.UpdatedAt.Equal(ts(2 * time.Minute)) {
		t.Fatalf("user UpdatedAt = %v, want %v", got.UpdatedAt, ts(2*time.Minute))
	}

	// A new record replaces the old one and the password hash.
	r2 := f.opaqueRecord(u, 2)
	must(t, f.st.SetOPAQUERecord(ctx, r2, ts(3*time.Minute), time.Time{}))
	f.checkOPAQUERecord(r2)

	// Another tenant's user, or a missing user, is not found and nothing changes.
	bad := f.opaqueRecord(ou, 3)
	bad.TenantID = tn.ID
	wantErr(t, f.st.SetOPAQUERecord(ctx, bad, ts(4*time.Minute), time.Time{}), domain.ErrNotFound)
	bad = f.opaqueRecord(u, 3)
	bad.UserID = "missing"
	wantErr(t, f.st.SetOPAQUERecord(ctx, bad, ts(4*time.Minute), time.Time{}), domain.ErrNotFound)
	_, err = f.st.GetOPAQUERecord(ctx, other.ID, ou.ID)
	wantErr(t, err, domain.ErrNotFound)
	gotOther, err := f.st.GetUser(ctx, other.ID, ou.ID)
	must(t, err)
	if gotOther.PasswordHash != "h" {
		t.Fatalf("another user's PasswordHash = %q, want it unchanged", gotOther.PasswordHash)
	}
	f.checkOPAQUERecord(r2)

	// Reading from another tenant finds nothing.
	_, err = f.st.GetOPAQUERecord(ctx, other.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)

	// Other changes to the user keep the record.
	cur, err := f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	cur.Name, cur.UpdatedAt = "New name", ts(5*time.Minute)
	must(t, f.st.UpdateUser(ctx, cur, time.Time{}))
	_, err = f.st.IncrementFailedLogins(ctx, tn.ID, u.ID)
	must(t, err)
	f.checkOPAQUERecord(r2)
	must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, nil))
	f.checkOPAQUERecord(r2)

	// The returned slice is a copy.
	a, err := f.st.GetOPAQUERecord(ctx, tn.ID, u.ID)
	must(t, err)
	a.Record[0] ^= 0xff
	f.checkOPAQUERecord(r2)

	// So is the stored one: changing the argument later changes nothing.
	r3 := f.opaqueRecord(u, 4)
	want := *r3
	want.Record = bytes.Clone(r3.Record)
	must(t, f.st.SetOPAQUERecord(ctx, r3, ts(6*time.Minute), time.Time{}))
	r3.Record[0] ^= 0xff
	f.checkOPAQUERecord(&want)
}

// opaqueLogin is a login in tenant tenantID, which must exist.
func (f fixture) opaqueLogin(tenantID, id string) *domain.OPAQUELogin {
	return &domain.OPAQUELogin{ID: id, TenantID: tenantID, UserID: "u", ApplicationID: "a", RecordID: "r",
		State: "sealed-state", ExpiresAt: ts(2 * time.Minute)}
}

func testOPAQUELogins(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	l := f.opaqueLogin(tn.ID, "login-1")
	must(t, f.st.CreateOPAQUELogin(ctx, l))
	wantErr(t, f.st.CreateOPAQUELogin(ctx, f.opaqueLogin(tn.ID, "login-1")), domain.ErrConflict)

	got, err := f.st.ConsumeOPAQUELogin(ctx, l.ID, ts(time.Minute))
	must(t, err)
	if got.ID != l.ID || got.TenantID != l.TenantID || got.UserID != l.UserID || got.ApplicationID != l.ApplicationID ||
		got.RecordID != l.RecordID || got.State != l.State || !got.ExpiresAt.Equal(l.ExpiresAt) {
		t.Fatalf("login = %+v, want %+v", got, l)
	}
	if got.UsedAt == nil || !got.UsedAt.Equal(ts(time.Minute)) {
		t.Fatalf("UsedAt = %v, want %v", got.UsedAt, ts(time.Minute))
	}
	_, err = f.st.ConsumeOPAQUELogin(ctx, l.ID, ts(time.Minute))
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.ConsumeOPAQUELogin(ctx, "missing", ts(0))
	wantErr(t, err, domain.ErrNotFound)

	// At or after ExpiresAt it is not found.
	for i, at := range []time.Time{ts(2 * time.Minute), ts(3 * time.Minute)} {
		x := f.opaqueLogin(tn.ID, "expiring-"+string(rune('a'+i)))
		must(t, f.st.CreateOPAQUELogin(ctx, x))
		_, err = f.st.ConsumeOPAQUELogin(ctx, x.ID, at)
		wantErr(t, err, domain.ErrNotFound)
	}
	// A failed attempt does not use it up.
	x := f.opaqueLogin(tn.ID, "late")
	must(t, f.st.CreateOPAQUELogin(ctx, x))
	_, err = f.st.ConsumeOPAQUELogin(ctx, x.ID, ts(3*time.Minute))
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.ConsumeOPAQUELogin(ctx, x.ID, ts(time.Minute))
	must(t, err)

	// A fake sign-in has no user and no record.
	fake := f.opaqueLogin(tn.ID, "fake")
	fake.UserID, fake.RecordID = "", ""
	must(t, f.st.CreateOPAQUELogin(ctx, fake))
	got, err = f.st.ConsumeOPAQUELogin(ctx, fake.ID, ts(0))
	must(t, err)
	if got.UserID != "" || got.RecordID != "" || got.State != fake.State || got.UsedAt == nil {
		t.Fatalf("fake login = %+v", got)
	}
}

func testOPAQUEConsumeRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	l := f.opaqueLogin(tn.ID, "race")
	must(t, f.st.CreateOPAQUELogin(ctx, l))

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = f.st.ConsumeOPAQUELogin(ctx, l.ID, ts(0))
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		default:
			if !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("consume %d: got error %v, want %v", i+1, err, domain.ErrNotFound)
			}
		}
	}
	if won != 1 {
		t.Fatalf("%d consumers got the login, want exactly 1", won)
	}
}

func testOPAQUEDeletes(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u1, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	r1, r2 := f.opaqueRecord(u1, 1), f.opaqueRecord(u2, 2)
	must(t, f.st.SetOPAQUERecord(ctx, r1, ts(time.Minute), time.Time{}))
	must(t, f.st.SetOPAQUERecord(ctx, r2, ts(time.Minute), time.Time{}))

	// Logins are not removed with their user; they only expire.
	kept := f.opaqueLogin(tn.ID, "of-deleted-user")
	kept.UserID, kept.RecordID, kept.ExpiresAt = u1.ID, r1.ID, ts(10*time.Minute)
	must(t, f.st.CreateOPAQUELogin(ctx, kept))

	must(t, f.st.DeleteUser(ctx, tn.ID, u1.ID))
	_, err := f.st.GetOPAQUERecord(ctx, tn.ID, u1.ID)
	wantErr(t, err, domain.ErrNotFound)
	f.checkOPAQUERecord(r2)
	got, err := f.st.ConsumeOPAQUELogin(ctx, kept.ID, ts(0))
	must(t, err)
	if got.UserID != u1.ID {
		t.Fatalf("login UserID = %q, want %q", got.UserID, u1.ID)
	}

	// DeleteExpired removes only the logins that expired before the cutoff,
	// and counts them.
	for id, exp := range map[string]time.Time{"old-1": ts(time.Minute), "old-2": ts(2 * time.Minute),
		"edge": ts(3 * time.Minute), "new": ts(4 * time.Minute)} {
		l := f.opaqueLogin(tn.ID, id)
		l.ExpiresAt = exp
		must(t, f.st.CreateOPAQUELogin(ctx, l))
	}
	// DeleteExpired removes an expired login whether or not it was used.
	_, err = f.st.ConsumeOPAQUELogin(ctx, "old-1", ts(0))
	must(t, err)
	n, err := f.st.DeleteExpired(ctx, ts(3*time.Minute))
	must(t, err)
	if n != 2 {
		t.Fatalf("DeleteExpired removed %d, want 2", n)
	}
	for id, want := range map[string]bool{"old-1": false, "old-2": false, "edge": true, "new": true} {
		_, err := f.st.ConsumeOPAQUELogin(ctx, id, ts(0))
		if (err == nil) != want {
			t.Fatalf("login %q: consume error %v, want found %v", id, err, want)
		}
	}
	f.checkOPAQUERecord(r2)
}
