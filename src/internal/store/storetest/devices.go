package storetest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

func (f fixture) device(u *domain.User, seen time.Time) *domain.Device {
	f.t.Helper()
	d := &domain.Device{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Name: "Firefox on Linux",
		CreatedAt: seen, LastSeenAt: seen, LastIP: "1.2.3.4", UserAgent: "ua", TokenHash: security.HashToken(security.NewID())}
	must(f.t, f.st.CreateDevice(ctx, d))
	return d
}

func sameDevice(t *testing.T, got, want *domain.Device) {
	t.Helper()
	trusted := func(x *time.Time) string {
		if x == nil {
			return "nil"
		}
		return x.UTC().Format(time.RFC3339Nano)
	}
	if got.ID != want.ID || got.TenantID != want.TenantID || got.UserID != want.UserID || got.Name != want.Name ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.LastSeenAt.Equal(want.LastSeenAt) || got.LastIP != want.LastIP ||
		got.UserAgent != want.UserAgent || trusted(got.TrustedUntil) != trusted(want.TrustedUntil) ||
		got.TrustStamp != want.TrustStamp || got.TokenHash != want.TokenHash {
		t.Fatalf("device\n got %+v (trusted %s)\nwant %+v (trusted %s)", got, trusted(got.TrustedUntil), want, trusted(want.TrustedUntil))
	}
}

func testDevices(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, v := f.user(tn.ID, "ada@x.io"), f.user(tn.ID, "bob@x.io")
	stranger := f.user(other.ID, "ada@x.io")

	d := f.device(u, ts(0))
	got, err := f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	must(t, err)
	sameDevice(t, got, d)
	got, err = f.st.GetDeviceByHash(ctx, d.TokenHash)
	must(t, err)
	sameDevice(t, got, d)
	_, err = f.st.GetDeviceByHash(ctx, security.HashToken("nope"))
	wantErr(t, err, domain.ErrNotFound)

	// Only the owner, in the owner's tenant, finds it.
	for _, owner := range [][2]string{{tn.ID, v.ID}, {other.ID, u.ID}, {other.ID, stranger.ID}} {
		_, err = f.st.GetDevice(ctx, owner[0], owner[1], d.ID)
		wantErr(t, err, domain.ErrNotFound)
		wantErr(t, f.st.RenameDevice(ctx, owner[0], owner[1], d.ID, "x"), domain.ErrNotFound)
		wantErr(t, f.st.TouchDevice(ctx, owner[0], owner[1], d.ID, ts(time.Hour), "9.9.9.9", "x"), domain.ErrNotFound)
		wantErr(t, f.st.SetDeviceTrust(ctx, owner[0], owner[1], d.ID, ts(time.Hour), "s"), domain.ErrNotFound)
		_, err = f.st.DeleteDevice(ctx, owner[0], owner[1], d.ID, ts(time.Hour))
		wantErr(t, err, domain.ErrNotFound)
	}
	got, _ = f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	sameDevice(t, got, d)

	// A device needs a user of its tenant, and unique IDs and hashes.
	dup := *d
	wantErr(t, f.st.CreateDevice(ctx, &dup), domain.ErrConflict)
	dup.ID = security.NewID()
	wantErr(t, f.st.CreateDevice(ctx, &dup), domain.ErrConflict)
	orphan := &domain.Device{ID: security.NewID(), TenantID: other.ID, UserID: u.ID, Name: "x", CreatedAt: ts(0),
		LastSeenAt: ts(0), TokenHash: security.HashToken(security.NewID())}
	wantErr(t, f.st.CreateDevice(ctx, orphan), domain.ErrNotFound)
	orphan.TenantID, orphan.UserID = tn.ID, "missing"
	wantErr(t, f.st.CreateDevice(ctx, orphan), domain.ErrNotFound)

	must(t, f.st.RenameDevice(ctx, tn.ID, u.ID, d.ID, "My laptop"))
	must(t, f.st.TouchDevice(ctx, tn.ID, u.ID, d.ID, ts(time.Hour), "5.6.7.8", "ua2"))
	// An older use does not move it back.
	must(t, f.st.TouchDevice(ctx, tn.ID, u.ID, d.ID, ts(time.Minute), "0.0.0.0", "old"))
	d.Name, d.LastSeenAt, d.LastIP, d.UserAgent = "My laptop", ts(time.Hour), "5.6.7.8", "ua2"
	got, _ = f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	sameDevice(t, got, d)

	// Trust is set per device and cleared for all of a user's devices.
	d2 := f.device(u, ts(2*time.Hour))
	theirs := f.device(v, ts(0))
	until := ts(48 * time.Hour)
	must(t, f.st.SetDeviceTrust(ctx, tn.ID, u.ID, d.ID, until, "stamp1"))
	must(t, f.st.SetDeviceTrust(ctx, tn.ID, v.ID, theirs.ID, until, "stamp2"))
	d.TrustedUntil, d.TrustStamp = &until, "stamp1"
	got, _ = f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	sameDevice(t, got, d)
	n, err := f.st.ClearDeviceTrust(ctx, tn.ID, u.ID)
	must(t, err)
	if n != 1 {
		t.Fatalf("cleared %d trusted devices, want 1", n)
	}
	d.TrustedUntil, d.TrustStamp = nil, ""
	got, _ = f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	sameDevice(t, got, d)
	if n, err := f.st.ClearDeviceTrust(ctx, tn.ID, u.ID); err != nil || n != 0 {
		t.Fatalf("second clear: %d, %v; want 0", n, err)
	}
	got, _ = f.st.GetDevice(ctx, tn.ID, v.ID, theirs.ID)
	if got.TrustedUntil == nil || got.TrustStamp != "stamp2" {
		t.Fatalf("another user's trust was cleared: %+v", got)
	}

	// Lists are per user, newest first, with the total.
	list, total, err := f.st.ListDevices(ctx, tn.ID, u.ID, store.Page{Limit: 1})
	must(t, err)
	if total != 2 || len(list) != 1 || list[0].ID != d2.ID {
		t.Fatalf("list = %v, total %d", list, total)
	}
	list, _, _ = f.st.ListDevices(ctx, tn.ID, u.ID, store.Page{Limit: 10, Offset: 1})
	if len(list) != 1 || list[0].ID != d.ID {
		t.Fatalf("second page = %v", list)
	}
	if list, total, _ := f.st.ListDevices(ctx, other.ID, u.ID, store.Page{}); total != 0 || len(list) != 0 {
		t.Fatalf("another tenant lists %v", list)
	}

	// An empty Page lists every device, past any default page size: the
	// service relies on it to find the oldest devices to evict.
	many := f.user(tn.ID, "carol@x.io")
	const count = 60
	for i := range count {
		f.device(many, ts(time.Duration(i)*time.Second))
	}
	list, total, err = f.st.ListDevices(ctx, tn.ID, many.ID, store.Page{})
	must(t, err)
	if total != count || len(list) != count || !list[0].CreatedAt.Equal(ts(time.Duration(count-1)*time.Second)) || !list[count-1].CreatedAt.Equal(ts(0)) {
		t.Fatalf("an empty page listed %d of %d devices", len(list), total)
	}
}

func testDeviceSessions(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, v := f.user(tn.ID, "ada@x.io"), f.user(tn.ID, "bob@x.io")
	a := f.app(tn.ID, "web")
	d, theirs := f.device(u, ts(0)), f.device(v, ts(0))

	newSession := func(userID, deviceID string) *domain.Session {
		return &domain.Session{ID: security.NewID(), TenantID: tn.ID, UserID: userID, ApplicationID: a.ID, IP: "1.2.3.4",
			UserAgent: "ua", CreatedAt: ts(0), LastUsedAt: ts(0), ExpiresAt: ts(time.Hour), DeviceID: deviceID}
	}
	s1, s2 := newSession(u.ID, d.ID), newSession(u.ID, d.ID)
	must(t, f.st.CreateSession(ctx, s1))
	must(t, f.st.CreateSession(ctx, s2))
	plain := f.session(u, a)
	got, err := f.st.GetSession(ctx, s1.ID)
	must(t, err)
	if got.DeviceID != d.ID {
		t.Fatalf("device_id = %q, want %q", got.DeviceID, d.ID)
	}
	if got, _ := f.st.GetSession(ctx, plain.ID); got.DeviceID != "" {
		t.Fatalf("a session without a device has device_id %q", got.DeviceID)
	}
	list, _, err := f.st.ListSessions(ctx, tn.ID, store.SessionFilter{UserID: u.ID}, store.Page{})
	must(t, err)
	for _, x := range list {
		if (x.ID == plain.ID) != (x.DeviceID == "") {
			t.Fatalf("listed session %s has device_id %q", x.ID, x.DeviceID)
		}
	}

	// A session needs a device of its own user and tenant.
	wantErr(t, f.st.CreateSession(ctx, newSession(u.ID, theirs.ID)), domain.ErrNotFound)
	wantErr(t, f.st.CreateSession(ctx, newSession(u.ID, "missing")), domain.ErrNotFound)
	stranger := f.user(other.ID, "eve@x.io")
	far := f.device(stranger, ts(0))
	wantErr(t, f.st.CreateSession(ctx, newSession(u.ID, far.ID)), domain.ErrNotFound)

	// Deleting a device revokes its sessions and nothing else.
	theirSession := newSession(v.ID, theirs.ID)
	must(t, f.st.CreateSession(ctx, theirSession))
	must(t, f.st.RevokeSession(ctx, s2.ID, ts(time.Minute)))
	n, err := f.st.DeleteDevice(ctx, tn.ID, u.ID, d.ID, ts(2*time.Minute))
	must(t, err)
	if n != 1 {
		t.Fatalf("revoked %d sessions, want 1", n)
	}
	_, err = f.st.GetDevice(ctx, tn.ID, u.ID, d.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetDeviceByHash(ctx, d.TokenHash)
	wantErr(t, err, domain.ErrNotFound)
	got, _ = f.st.GetSession(ctx, s1.ID)
	if got.RevokedAt == nil || !got.RevokedAt.Equal(ts(2*time.Minute)) || got.DeviceID != d.ID {
		t.Fatalf("session on the deleted device = %+v", got)
	}
	if got, _ := f.st.GetSession(ctx, s2.ID); got.RevokedAt == nil || !got.RevokedAt.Equal(ts(time.Minute)) {
		t.Fatalf("an earlier revoke time was not kept: %+v", got)
	}
	for _, id := range []string{plain.ID, theirSession.ID} {
		if got, _ := f.st.GetSession(ctx, id); got.RevokedAt != nil {
			t.Fatalf("session %s of another device was revoked", id)
		}
	}
	_, err = f.st.DeleteDevice(ctx, tn.ID, u.ID, d.ID, ts(time.Hour))
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.CreateSession(ctx, newSession(u.ID, d.ID)), domain.ErrNotFound)

	// Devices go with their user.
	must(t, f.st.DeleteUser(ctx, tn.ID, v.ID))
	_, err = f.st.GetDeviceByHash(ctx, theirs.TokenHash)
	wantErr(t, err, domain.ErrNotFound)
	if list, total, _ := f.st.ListDevices(ctx, tn.ID, v.ID, store.Page{}); total != 0 || len(list) != 0 {
		t.Fatalf("a deleted user still has devices: %v", list)
	}
	// Cleaning up expired records keeps devices.
	if _, err := f.st.DeleteExpired(ctx, ts(1000*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.GetDeviceByHash(ctx, far.TokenHash); err != nil {
		t.Fatalf("an old device was deleted: %v", err)
	}
}

// testDeviceRemovalRace opens sessions on a device while it is deleted. Every
// session must either be refused or end up revoked.
func testDeviceRemovalRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@x.io")
	a := f.app(tn.ID, "web")
	for round := range 3 {
		d := f.device(u, ts(0))
		const n = 8
		var wg sync.WaitGroup
		created := make(chan string, n)
		start := make(chan struct{})
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s := &domain.Session{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID,
					CreatedAt: ts(0), LastUsedAt: ts(0), ExpiresAt: ts(time.Hour), DeviceID: d.ID}
				err := f.st.CreateSession(ctx, s)
				switch {
				case err == nil:
					created <- s.ID
				case !errors.Is(err, domain.ErrNotFound):
					t.Errorf("round %d: create session: %v", round, err)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := f.st.DeleteDevice(ctx, tn.ID, u.ID, d.ID, ts(time.Minute)); err != nil {
				t.Errorf("round %d: delete device: %v", round, err)
			}
		}()
		close(start)
		wg.Wait()
		close(created)
		for id := range created {
			s, err := f.st.GetSession(ctx, id)
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			must(t, err)
			if s.Active(ts(0)) {
				t.Fatalf("round %d: session %s outlived its device", round, id)
			}
		}
	}
}

func testTenantMFARememberDays(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	got, err := f.st.GetTenant(ctx, tn.ID)
	must(t, err)
	if got.MFARememberDays != 0 {
		t.Fatalf("a new tenant remembers devices for %d days", got.MFARememberDays)
	}
	got.MFARememberDays, got.UpdatedAt = 30, ts(time.Minute)
	must(t, f.st.UpdateTenant(ctx, got, time.Time{}))
	got, _ = f.st.GetTenant(ctx, tn.ID)
	if got.MFARememberDays != 30 {
		t.Fatalf("mfa_remember_days = %d, want 30", got.MFARememberDays)
	}
	list, _, err := f.st.ListTenants(ctx, store.Page{})
	must(t, err)
	if len(list) != 1 || list[0].MFARememberDays != 30 {
		t.Fatalf("listed %+v", list)
	}
}
