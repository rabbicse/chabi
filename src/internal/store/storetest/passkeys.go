package storetest

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Passkeys and PasskeyChallenges run one check of Run each on st, which must
// be empty. Tests of a migration use them on the schema it leaves.
func Passkeys(t *testing.T, st store.Store) { testPasskeys(t, fixture{t: t, st: st}) }

// PasskeyChallenges is described with Passkeys.
func PasskeyChallenges(t *testing.T, st store.Store) {
	testPasskeyChallenges(t, fixture{t: t, st: st})
}

// passkey is a passkey of u, with a unique credential ID.
func (f fixture) passkey(u *domain.User, rpID string, at time.Duration) *domain.Passkey {
	return &domain.Passkey{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, RPID: rpID,
		CredentialID: []byte(security.NewID()), PublicKey: []byte{1, 2, 3, 4}, AAGUID: bytes.Repeat([]byte{7}, 16),
		UserHandle: bytes.Repeat([]byte{8}, 32), SignCount: 5, Transports: []string{"internal", "hybrid"},
		BackupEligible: true, BackupState: true, Name: "Phone", CreatedAt: ts(at).Add(123 * time.Millisecond)}
}

func clonePasskey(k *domain.Passkey) *domain.Passkey {
	x := *k
	x.CredentialID, x.PublicKey = bytes.Clone(k.CredentialID), bytes.Clone(k.PublicKey)
	x.AAGUID, x.UserHandle = bytes.Clone(k.AAGUID), bytes.Clone(k.UserHandle)
	x.Transports = append([]string(nil), k.Transports...)
	return &x
}

func scramblePasskey(k *domain.Passkey) {
	k.CredentialID[0] ^= 0xff
	k.PublicKey[0] ^= 0xff
	k.AAGUID[0] ^= 0xff
	k.UserHandle[0] ^= 0xff
	k.Transports[0] = "changed"
}

func samePasskey(a, b *domain.Passkey) bool {
	return a.ID == b.ID && a.TenantID == b.TenantID && a.UserID == b.UserID && a.RPID == b.RPID &&
		bytes.Equal(a.CredentialID, b.CredentialID) && bytes.Equal(a.PublicKey, b.PublicKey) &&
		bytes.Equal(a.AAGUID, b.AAGUID) && bytes.Equal(a.UserHandle, b.UserHandle) &&
		a.SignCount == b.SignCount && reflect.DeepEqual(a.Transports, b.Transports) &&
		a.BackupEligible == b.BackupEligible && a.BackupState == b.BackupState && a.Name == b.Name &&
		a.CreatedAt.Equal(b.CreatedAt) && ((a.LastUsedAt == nil && b.LastUsedAt == nil) ||
		(a.LastUsedAt != nil && b.LastUsedAt != nil && a.LastUsedAt.Equal(*b.LastUsedAt)))
}

func (f fixture) listPasskeys(u *domain.User) []*domain.Passkey {
	f.t.Helper()
	got, err := f.st.ListPasskeys(ctx, u.TenantID, u.ID)
	must(f.t, err)
	return got
}

func (f fixture) getPasskey(k *domain.Passkey) *domain.Passkey {
	f.t.Helper()
	got, err := f.st.GetPasskeyByCredential(ctx, k.TenantID, k.RPID, k.CredentialID)
	must(f.t, err)
	return got
}

func testPasskeys(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	ou := f.user(other.ID, "cy@example.com")
	if got := f.listPasskeys(u); len(got) != 0 {
		t.Fatalf("new user has %d passkeys", len(got))
	}

	k1, k2, k3 := f.passkey(u, "example.com", 3*time.Minute), f.passkey(u, "example.com", time.Minute), f.passkey(u, "other.example", 2*time.Minute)
	for _, k := range []*domain.Passkey{k1, k2, k3} {
		must(t, f.st.CreatePasskey(ctx, k))
	}
	want := []*domain.Passkey{k2, k3, k1} // oldest first, all RP IDs
	got := f.listPasskeys(u)
	if len(got) != 3 {
		t.Fatalf("listed %d passkeys, want 3", len(got))
	}
	for i := range want {
		if !samePasskey(got[i], want[i]) || got[i].LastUsedAt != nil {
			t.Fatalf("passkey %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if g := f.getPasskey(k1); !samePasskey(g, k1) || g.LastUsedAt != nil {
		t.Fatalf("got %+v, want %+v", g, k1)
	}

	// Bytes are copied out of Get and List, and into Create.
	scramblePasskey(f.getPasskey(k1))
	scramblePasskey(f.listPasskeys(u)[2])
	if g := f.getPasskey(k1); !samePasskey(g, k1) {
		t.Fatalf("a returned passkey changed the stored one: %+v", g)
	}
	k4 := f.passkey(u, "example.com", 4*time.Minute)
	want4 := clonePasskey(k4)
	must(t, f.st.CreatePasskey(ctx, k4))
	scramblePasskey(k4)
	if g := f.getPasskey(want4); !samePasskey(g, want4) {
		t.Fatalf("changing the argument changed the stored passkey: %+v", g)
	}

	// A passkey that has no transports or AAGUID reads as none.
	bare := f.passkey(u, "bare.example", 5*time.Minute)
	bare.Transports, bare.AAGUID, bare.BackupEligible, bare.BackupState, bare.SignCount = nil, nil, false, false, 0
	must(t, f.st.CreatePasskey(ctx, bare))
	if g := f.getPasskey(bare); len(g.Transports) != 0 || len(g.AAGUID) != 0 || g.BackupEligible || g.BackupState || g.SignCount != 0 {
		t.Fatalf("bare passkey = %+v", g)
	}

	// Another tenant, RP ID or credential ID finds nothing.
	for name, q := range map[string]struct {
		tenantID, rpID string
		cred           []byte
	}{
		"another tenant":  {other.ID, "example.com", k1.CredentialID},
		"another RP ID":   {tn.ID, "nope.example", k1.CredentialID},
		"another cred ID": {tn.ID, "example.com", []byte("nope")},
	} {
		if _, err := f.st.GetPasskeyByCredential(ctx, q.tenantID, q.rpID, q.cred); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
	}
	for name, q := range map[string][2]string{"another tenant": {other.ID, u.ID}, "another user": {tn.ID, u2.ID}} {
		if got, err := f.st.ListPasskeys(ctx, q[0], q[1]); err != nil || len(got) != 0 {
			t.Fatalf("list for %s = %v, %v", name, got, err)
		}
	}

	// Only a user of that tenant takes passkeys.
	for name, mutate := range map[string]func(*domain.Passkey){
		"missing user":             func(k *domain.Passkey) { k.UserID = "missing" },
		"a user of another tenant": func(k *domain.Passkey) { k.UserID = ou.ID },
		"another tenant":           func(k *domain.Passkey) { k.TenantID = other.ID },
	} {
		k := f.passkey(u, "example.com", 0)
		mutate(k)
		if err := f.st.CreatePasskey(ctx, k); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
		exists, err := f.st.PasskeyCredentialExists(ctx, k.RPID, k.CredentialID)
		must(t, err)
		if exists {
			t.Fatalf("%s: a refused passkey was stored", name)
		}
	}

	// Delete: only the owner's, in its tenant.
	wantErr(t, f.st.DeletePasskey(ctx, tn.ID, u2.ID, k2.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeletePasskey(ctx, other.ID, u.ID, k2.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, "missing"), domain.ErrNotFound)
	if g := f.getPasskey(k2); !samePasskey(g, k2) {
		t.Fatalf("a refused delete changed the passkey: %+v", g)
	}
	must(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, k1.ID))
	wantErr(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, k1.ID), domain.ErrNotFound)
	_, err := f.st.GetPasskeyByCredential(ctx, tn.ID, k1.RPID, k1.CredentialID)
	wantErr(t, err, domain.ErrNotFound)
	if got := f.listPasskeys(u); len(got) != 4 {
		t.Fatalf("%d passkeys after delete, want 4", len(got))
	}
}

func testPasskeyCredentialIDsAreUnique(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	ou := f.user(other.ID, "cy@example.com")
	k := f.passkey(u, "example.com", 0)
	must(t, f.st.CreatePasskey(ctx, k))

	for name, owner := range map[string]*domain.User{"same user": u, "another user": u2, "another tenant": ou} {
		dup := f.passkey(owner, "example.com", time.Minute)
		dup.CredentialID = bytes.Clone(k.CredentialID)
		if err := f.st.CreatePasskey(ctx, dup); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrConflict)
		}
	}
	if got := f.listPasskeys(ou); len(got) != 0 {
		t.Fatalf("the other tenant's user has %d passkeys", len(got))
	}
	// The passkey that exists is untouched.
	if g := f.getPasskey(k); !samePasskey(g, k) {
		t.Fatalf("existing passkey changed: %+v", g)
	}

	// The same credential ID under another RP ID is another passkey.
	ok := f.passkey(ou, "other.example", time.Minute)
	ok.CredentialID = bytes.Clone(k.CredentialID)
	must(t, f.st.CreatePasskey(ctx, ok))

	// An MFA key may share the pair: the two are separate records, and the
	// service decides whether to allow it.
	m := f.confirmedMFA(u)
	mfaKey := f.webauthnKey(m, "example.com", 0)
	mfaKey.CredentialID = bytes.Clone(k.CredentialID)
	must(t, f.st.CreateWebAuthnCredential(ctx, mfaKey))
	second := f.passkey(u, "shared.example", 0)
	mfaFirst := f.webauthnKey(m, "shared.example", 0)
	mfaFirst.CredentialID = bytes.Clone(second.CredentialID)
	must(t, f.st.CreateWebAuthnCredential(ctx, mfaFirst))
	must(t, f.st.CreatePasskey(ctx, second))

	// After deletion the pair is free again.
	must(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, k.ID))
	again := f.passkey(ou, "example.com", 2*time.Minute)
	again.CredentialID = bytes.Clone(k.CredentialID)
	must(t, f.st.CreatePasskey(ctx, again))

	testPasskeyCredentialIDBytes(t, f, u2, ou)
	testPasskeyCreateRace(t, f, tn, other)
}

// testPasskeyCredentialIDBytes checks that a credential ID is kept and matched
// as bytes: it may be any 1 to 1023 of them.
func testPasskeyCredentialIDBytes(t *testing.T, f fixture, u, other *domain.User) {
	t.Helper()
	// Two of the longest IDs, holding every byte value, that differ only in
	// the last byte.
	long := make([]byte, 1023)
	for i := range long {
		long[i] = byte(i)
	}
	long[0], long[1], long[1022] = 0x00, 0xff, 0x00
	longTwin := bytes.Clone(long)
	longTwin[1022] = 0xff
	// Their base64url forms, ABCD and abcd, differ only in letter case.
	upper, lower := []byte{0x00, 0x10, 0x83}, []byte{0x69, 0xb7, 0x1d}

	var made []*domain.Passkey
	for i, cred := range [][]byte{long, longTwin, upper, lower} {
		k := f.passkey(u, "bytes.example", time.Duration(i)*time.Minute)
		k.CredentialID = bytes.Clone(cred)
		exists, err := f.st.PasskeyCredentialExists(ctx, k.RPID, k.CredentialID)
		must(t, err)
		if exists {
			t.Fatalf("credential ID %d exists before it was stored", i)
		}
		must(t, f.st.CreatePasskey(ctx, k))
		made = append(made, k)
	}
	listed := map[string]*domain.Passkey{}
	for _, k := range f.listPasskeys(u) {
		listed[k.ID] = k
	}
	for i, k := range made {
		if g := f.getPasskey(k); !samePasskey(g, k) {
			t.Fatalf("credential ID %d resolved to %+v, want %+v", i, g, k)
		}
		if g := listed[k.ID]; g == nil || !samePasskey(g, k) {
			t.Fatalf("credential ID %d listed as %+v, want %+v", i, g, k)
		}
		exists, err := f.st.PasskeyCredentialExists(ctx, k.RPID, k.CredentialID)
		must(t, err)
		if !exists {
			t.Fatalf("credential ID %d does not exist after it was stored", i)
		}
		dup := f.passkey(other, k.RPID, 0)
		dup.CredentialID = bytes.Clone(k.CredentialID)
		wantErr(t, f.st.CreatePasskey(ctx, dup), domain.ErrConflict)
	}
}

// testPasskeyCreateRace stores one (RP ID, credential ID) for several users of
// two tenants at once: only one may have it.
func testPasskeyCreateRace(t *testing.T, f fixture, a, b *domain.Tenant) {
	t.Helper()
	const n = 8
	keys := make([]*domain.Passkey, n)
	for i := range n {
		tn := a
		if i%2 == 1 {
			tn = b
		}
		keys[i] = f.passkey(f.user(tn.ID, fmt.Sprintf("race%d@example.com", i)), "race.example", 0)
		keys[i].CredentialID = []byte("raced credential")
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.CreatePasskey(ctx, keys[i])
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("create %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d creates succeeded, want exactly 1", won)
	}
	for i, k := range keys {
		got := f.listPasskeys(&domain.User{TenantID: k.TenantID, ID: k.UserID})
		if want := errs[i] == nil; (len(got) == 1) != want || len(got) > 1 {
			t.Fatalf("user %d has %d passkeys, create error %v", i+1, len(got), errs[i])
		}
	}
}

func testPasskeyUseRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	k := f.passkey(u, "example.com", 0)
	// Eligible but not backed up, so that the two flags cannot be mistaken for
	// each other.
	k.SignCount, k.BackupEligible, k.BackupState = 0, true, false
	must(t, f.st.CreatePasskey(ctx, k))
	if g := f.getPasskey(k); !samePasskey(g, k) {
		t.Fatalf("before use: got %+v, want %+v", g, k)
	}
	// used is k as it should read after a use.
	used := func(count uint32, backupState bool, at time.Time) *domain.Passkey {
		x := clonePasskey(k)
		x.SignCount, x.BackupState, x.LastUsedAt = count, backupState, &at
		return x
	}

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.UsePasskey(ctx, tn.ID, u.ID, k.ID, 0, 1, true, ts(time.Hour))
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("use %d: got error %v, want %v", i+1, err, domain.ErrConflict)
		}
	}
	if won != 1 {
		t.Fatalf("%d uses succeeded, want exactly 1", won)
	}
	want := used(1, true, ts(time.Hour))
	if g := f.getPasskey(k); !samePasskey(g, want) {
		t.Fatalf("after use: got %+v, want %+v", g, want)
	}

	// A stale count changes nothing; a current one works again.
	wantErr(t, f.st.UsePasskey(ctx, tn.ID, u.ID, k.ID, 0, 9, false, ts(2*time.Hour)), domain.ErrConflict)
	if g := f.getPasskey(k); !samePasskey(g, want) {
		t.Fatalf("a stale use changed the passkey: %+v", g)
	}
	// The largest count fits, and the time keeps its milliseconds.
	at := ts(2*time.Hour + 456*time.Millisecond)
	must(t, f.st.UsePasskey(ctx, tn.ID, u.ID, k.ID, 1, math.MaxUint32, false, at))
	want = used(math.MaxUint32, false, at)
	if g := f.getPasskey(k); !samePasskey(g, want) {
		t.Fatalf("after second use: got %+v, want %+v", g, want)
	}
	if got := f.listPasskeys(u); len(got) != 1 || !samePasskey(got[0], want) {
		t.Fatalf("listed after second use: %+v, want %+v", got, want)
	}

	// Another user's or tenant's passkey is not found, and is not changed.
	wantErr(t, f.st.UsePasskey(ctx, tn.ID, "other", k.ID, math.MaxUint32, 8, true, ts(3*time.Hour)), domain.ErrNotFound)
	wantErr(t, f.st.UsePasskey(ctx, "other", u.ID, k.ID, math.MaxUint32, 8, true, ts(3*time.Hour)), domain.ErrNotFound)
	if g := f.getPasskey(k); !samePasskey(g, want) {
		t.Fatalf("a refused use changed the passkey: %+v", g)
	}

	// Authenticators without a counter always report 0, so a use that changes
	// no value, even at the same instant, still succeeds.
	zero := f.passkey(u, "example.com", time.Minute)
	zero.SignCount, zero.BackupEligible, zero.BackupState = 0, false, false
	must(t, f.st.CreatePasskey(ctx, zero))
	for range 2 {
		must(t, f.st.UsePasskey(ctx, tn.ID, u.ID, zero.ID, 0, 0, true, ts(time.Hour)))
	}
	// A use never changes whether the passkey is eligible for backup.
	if g := f.getPasskey(zero); g.BackupEligible || !g.BackupState {
		t.Fatalf("after use: backup eligible %v, backup state %v", g.BackupEligible, g.BackupState)
	}

	// A deleted passkey is gone.
	must(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, k.ID))
	wantErr(t, f.st.UsePasskey(ctx, tn.ID, u.ID, k.ID, math.MaxUint32, 8, true, ts(3*time.Hour)), domain.ErrNotFound)
}

func testPasskeyChallenges(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	// A sign-in challenge names no user and no MFA record.
	c := &domain.WebAuthnChallenge{ID: "passkey-1", TenantID: tn.ID, ApplicationID: "a", Kind: domain.PasskeyLogin,
		Challenge: bytes.Repeat([]byte{9}, 32), UserHandle: bytes.Repeat([]byte{8}, 32), ExpiresAt: ts(2 * time.Minute)}
	handle := bytes.Clone(c.UserHandle)
	must(t, f.st.CreateWebAuthnChallenge(ctx, c))
	c.UserHandle[0] ^= 0xff // the stored bytes are a copy

	got, err := f.st.ConsumeWebAuthnChallenge(ctx, c.ID, ts(time.Minute))
	must(t, err)
	if got.UserID != "" || got.MFAID != "" || got.Kind != domain.PasskeyLogin || got.TenantID != tn.ID ||
		got.ApplicationID != "a" || !bytes.Equal(got.Challenge, c.Challenge) || !bytes.Equal(got.UserHandle, handle) {
		t.Fatalf("challenge = %+v", got)
	}
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, c.ID, ts(time.Minute))
	wantErr(t, err, domain.ErrNotFound)

	// A registration challenge keeps its user and handle.
	r := &domain.WebAuthnChallenge{ID: "passkey-reg", TenantID: tn.ID, UserID: "u", ApplicationID: "a",
		Kind: domain.PasskeyRegister, Challenge: bytes.Repeat([]byte{9}, 32), UserHandle: handle, ExpiresAt: ts(2 * time.Minute)}
	must(t, f.st.CreateWebAuthnChallenge(ctx, r))
	got, err = f.st.ConsumeWebAuthnChallenge(ctx, r.ID, ts(0))
	must(t, err)
	if got.UserID != "u" || got.MFAID != "" || got.Kind != domain.PasskeyRegister || !bytes.Equal(got.UserHandle, handle) {
		t.Fatalf("registration challenge = %+v", got)
	}

	// A challenge without a handle reads as none.
	none := f.webauthnChallenge(tn.ID, "no-handle")
	must(t, f.st.CreateWebAuthnChallenge(ctx, none))
	got, err = f.st.ConsumeWebAuthnChallenge(ctx, none.ID, ts(0))
	must(t, err)
	if len(got.UserHandle) != 0 {
		t.Fatalf("challenge without a handle read %d bytes", len(got.UserHandle))
	}

	// DeleteExpired sweeps them.
	old := *c
	old.ID = "passkey-old"
	must(t, f.st.CreateWebAuthnChallenge(ctx, &old))
	n, err := f.st.DeleteExpired(ctx, ts(3*time.Minute))
	must(t, err)
	if n != 4 {
		t.Fatalf("DeleteExpired removed %d, want 4", n)
	}
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, old.ID, ts(0))
	wantErr(t, err, domain.ErrNotFound)
}

func testPasskeyDeletes(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u1, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	ou := f.user(other.ID, "cy@example.com")
	k1, k1b := f.passkey(u1, "example.com", 0), f.passkey(u1, "other.example", time.Minute)
	k2, k2b := f.passkey(u2, "example.com", 0), f.passkey(u2, "example.com", time.Minute)
	ok := f.passkey(ou, "example.com", 0)
	for _, k := range []*domain.Passkey{k1, k1b, k2, k2b, ok} {
		must(t, f.st.CreatePasskey(ctx, k))
	}

	// Passkeys do not belong to the MFA record: removing it keeps them.
	must(t, f.st.DeleteMFA(ctx, f.confirmedMFA(u1)))
	if got := f.listPasskeys(u1); len(got) != 2 {
		t.Fatalf("%d passkeys after DeleteMFA, want 2", len(got))
	}

	must(t, f.st.DeleteUser(ctx, tn.ID, u1.ID))
	if got := f.listPasskeys(u1); len(got) != 0 {
		t.Fatalf("deleted user still has %d passkeys", len(got))
	}
	for _, k := range []*domain.Passkey{k1, k1b} {
		_, err := f.st.GetPasskeyByCredential(ctx, tn.ID, k.RPID, k.CredentialID)
		wantErr(t, err, domain.ErrNotFound)
	}
	wantErr(t, f.st.CreatePasskey(ctx, f.passkey(u1, "example.com", 0)), domain.ErrNotFound)
	if got := f.listPasskeys(u2); len(got) != 2 {
		t.Fatalf("the other user has %d passkeys, want 2", len(got))
	}
	// The deleted user's credential ID is free again.
	again := f.passkey(u2, "example.com", 2*time.Minute)
	again.CredentialID = bytes.Clone(k1.CredentialID)
	must(t, f.st.CreatePasskey(ctx, again))

	// DeleteUserPasskeys removes one user's passkeys in one tenant and counts them.
	for name, q := range map[string][2]string{"another tenant": {other.ID, u2.ID}, "missing user": {tn.ID, "missing"}} {
		n, err := f.st.DeleteUserPasskeys(ctx, q[0], q[1])
		must(t, err)
		if n != 0 {
			t.Fatalf("%s: removed %d, want 0", name, n)
		}
	}
	if got := f.listPasskeys(u2); len(got) != 3 {
		t.Fatalf("the user has %d passkeys, want 3", len(got))
	}
	n, err := f.st.DeleteUserPasskeys(ctx, tn.ID, u2.ID)
	must(t, err)
	if n != 3 {
		t.Fatalf("removed %d, want 3", n)
	}
	if got := f.listPasskeys(u2); len(got) != 0 {
		t.Fatalf("%d passkeys left", len(got))
	}
	if got := f.listPasskeys(ou); len(got) != 1 || !samePasskey(got[0], ok) {
		t.Fatalf("the other user's passkeys = %+v", got)
	}
	n, err = f.st.DeleteUserPasskeys(ctx, tn.ID, u2.ID)
	must(t, err)
	if n != 0 {
		t.Fatalf("second removal counted %d", n)
	}
	// The user stays, and the credential ID is free again.
	back := f.passkey(u2, k2.RPID, 3*time.Minute)
	back.CredentialID = bytes.Clone(k2.CredentialID)
	must(t, f.st.CreatePasskey(ctx, back))

	// DeleteExpired leaves passkeys alone.
	_, err = f.st.DeleteExpired(ctx, ts(24*365*time.Hour))
	must(t, err)
	if got := f.listPasskeys(u2); len(got) != 1 {
		t.Fatalf("DeleteExpired changed the passkeys: %d", len(got))
	}
}

func testCredentialExistsAcrossTables(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	k := f.passkey(u, "example.com", 0)
	mfaKey := f.webauthnKey(f.confirmedMFA(u), "example.com", 0)

	check := func(step string, rpID string, cred []byte, wantPasskey, wantMFAKey bool) {
		t.Helper()
		gotPasskey, err := f.st.PasskeyCredentialExists(ctx, rpID, cred)
		must(t, err)
		gotMFAKey, err := f.st.WebAuthnCredentialExists(ctx, rpID, cred)
		must(t, err)
		if gotPasskey != wantPasskey || gotMFAKey != wantMFAKey {
			t.Fatalf("%s: passkey %v, MFA key %v; want %v, %v", step, gotPasskey, gotMFAKey, wantPasskey, wantMFAKey)
		}
	}

	check("before", k.RPID, k.CredentialID, false, false)
	must(t, f.st.CreatePasskey(ctx, k))
	must(t, f.st.CreateWebAuthnCredential(ctx, mfaKey))
	check("passkey", k.RPID, k.CredentialID, true, false)
	check("MFA key", mfaKey.RPID, mfaKey.CredentialID, false, true)
	check("another RP ID, passkey", "other.example", k.CredentialID, false, false)
	check("another RP ID, MFA key", "other.example", mfaKey.CredentialID, false, false)
	check("another credential ID", "example.com", []byte("nope"), false, false)

	must(t, f.st.DeletePasskey(ctx, tn.ID, u.ID, k.ID))
	must(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, mfaKey.ID))
	check("passkey deleted", k.RPID, k.CredentialID, false, false)
	check("MFA key deleted", mfaKey.RPID, mfaKey.CredentialID, false, false)
}
