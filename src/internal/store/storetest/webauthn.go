package storetest

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// confirmedMFA is a confirmed MFA record of u.
func (f fixture) confirmedMFA(u *domain.User) *domain.MFA {
	f.t.Helper()
	m := f.mfa(u)
	at := ts(time.Minute)
	m.ConfirmedAt = &at
	must(f.t, f.st.UpdateMFA(ctx, m))
	got, err := f.st.GetMFA(ctx, u.TenantID, u.ID)
	must(f.t, err)
	return got
}

// webauthnKey is a key of MFA record m, with a unique credential ID.
func (f fixture) webauthnKey(m *domain.MFA, rpID string, at time.Duration) *domain.WebAuthnCredential {
	return &domain.WebAuthnCredential{ID: security.NewID(), TenantID: m.TenantID, UserID: m.UserID, MFAID: m.ID,
		RPID: rpID, CredentialID: []byte(security.NewID()), PublicKey: []byte{1, 2, 3, 4}, AAGUID: bytes.Repeat([]byte{7}, 16),
		SignCount: 5, Transports: []string{"usb", "nfc"}, BackupEligible: true, BackupState: true, Name: "Blue key",
		CreatedAt: ts(at).Add(123 * time.Millisecond)}
}

func sameKey(a, b *domain.WebAuthnCredential) bool {
	return a.ID == b.ID && a.TenantID == b.TenantID && a.UserID == b.UserID && a.MFAID == b.MFAID && a.RPID == b.RPID &&
		bytes.Equal(a.CredentialID, b.CredentialID) && bytes.Equal(a.PublicKey, b.PublicKey) && bytes.Equal(a.AAGUID, b.AAGUID) &&
		a.SignCount == b.SignCount && reflect.DeepEqual(a.Transports, b.Transports) &&
		a.BackupEligible == b.BackupEligible && a.BackupState == b.BackupState && a.Name == b.Name &&
		a.CreatedAt.Equal(b.CreatedAt) && ((a.LastUsedAt == nil && b.LastUsedAt == nil) ||
		(a.LastUsedAt != nil && b.LastUsedAt != nil && a.LastUsedAt.Equal(*b.LastUsedAt)))
}

func (f fixture) listKeys(m *domain.MFA) []*domain.WebAuthnCredential {
	f.t.Helper()
	got, err := f.st.ListWebAuthnCredentials(ctx, m.TenantID, m.UserID, m.ID)
	must(f.t, err)
	return got
}

func testWebAuthnApplicationFields(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	a := f.app(tn.ID, "web")
	got, err := f.st.GetApplication(ctx, tn.ID, a.ID)
	must(t, err)
	if got.WebAuthnRPID != "" || len(got.WebAuthnOrigins) != 0 {
		t.Fatalf("unset fields read as %q, %v", got.WebAuthnRPID, got.WebAuthnOrigins)
	}

	got.WebAuthnRPID, got.WebAuthnOrigins = "example.com", []string{"https://example.com", "https://app.example.com:8443"}
	must(t, f.st.UpdateApplication(ctx, got))
	for name, get := range map[string]func() (*domain.Application, error){
		"Get":           func() (*domain.Application, error) { return f.st.GetApplication(ctx, tn.ID, a.ID) },
		"GetByClientID": func() (*domain.Application, error) { return f.st.GetApplicationByClientID(ctx, a.ClientID) },
	} {
		x, err := get()
		must(t, err)
		if x.WebAuthnRPID != "example.com" || !reflect.DeepEqual(x.WebAuthnOrigins, []string{"https://example.com", "https://app.example.com:8443"}) {
			t.Fatalf("%s: got %q, %v", name, x.WebAuthnRPID, x.WebAuthnOrigins)
		}
	}

	// Clearing them works too.
	got.WebAuthnRPID, got.WebAuthnOrigins = "", nil
	must(t, f.st.UpdateApplication(ctx, got))
	x, err := f.st.GetApplication(ctx, tn.ID, a.ID)
	must(t, err)
	if x.WebAuthnRPID != "" || len(x.WebAuthnOrigins) != 0 {
		t.Fatalf("cleared fields read as %q, %v", x.WebAuthnRPID, x.WebAuthnOrigins)
	}

	// Create stores them as well.
	b := &domain.Application{ID: security.NewID(), TenantID: tn.ID, Name: "other", Type: domain.AppConfidential,
		ClientID: "app_" + security.NewID(), ClientSecretHash: "x", RedirectURIs: []string{"https://a.test/cb"},
		AccessTokenTTL: 900, RefreshTokenTTL: 3600, Status: domain.StatusActive, CreatedAt: ts(0), UpdatedAt: ts(0),
		WebAuthnRPID: "localhost", WebAuthnOrigins: []string{"http://localhost:3000"}}
	must(t, f.st.CreateApplication(ctx, b))
	x, err = f.st.GetApplicationByClientID(ctx, b.ClientID)
	must(t, err)
	if x.WebAuthnRPID != "localhost" || !reflect.DeepEqual(x.WebAuthnOrigins, []string{"http://localhost:3000"}) {
		t.Fatalf("created application: got %q, %v", x.WebAuthnRPID, x.WebAuthnOrigins)
	}
}

func testWebAuthnCredentials(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, ou := f.user(tn.ID, "ada@example.com"), f.user(other.ID, "cy@example.com")
	m := f.confirmedMFA(u)
	om := f.confirmedMFA(ou)
	if got := f.listKeys(m); len(got) != 0 {
		t.Fatalf("new record has %d keys", len(got))
	}

	k1, k2, k3 := f.webauthnKey(m, "example.com", 3*time.Minute), f.webauthnKey(m, "example.com", time.Minute), f.webauthnKey(m, "other.example", 2*time.Minute)
	for _, k := range []*domain.WebAuthnCredential{k1, k2, k3} {
		must(t, f.st.CreateWebAuthnCredential(ctx, k))
	}
	want := []*domain.WebAuthnCredential{k2, k3, k1} // oldest first, all RP IDs
	got := f.listKeys(m)
	if len(got) != 3 {
		t.Fatalf("listed %d keys, want 3", len(got))
	}
	for i := range want {
		if !sameKey(got[i], want[i]) {
			t.Fatalf("key %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	g, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", k1.CredentialID)
	must(t, err)
	if !sameKey(g, k1) || g.LastUsedAt != nil {
		t.Fatalf("got %+v, want %+v", g, k1)
	}

	// Bytes are copied in and out.
	g.CredentialID[0] ^= 0xff
	g.PublicKey[0] ^= 0xff
	g.AAGUID[0] ^= 0xff
	g.Transports[0] = "changed"
	g2, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", k1.CredentialID)
	must(t, err)
	if !sameKey(g2, k1) {
		t.Fatalf("a returned key changed the stored one: %+v", g2)
	}
	k4 := f.webauthnKey(m, "example.com", 4*time.Minute)
	want4 := *k4
	want4.CredentialID, want4.PublicKey = bytes.Clone(k4.CredentialID), bytes.Clone(k4.PublicKey)
	want4.AAGUID, want4.Transports = bytes.Clone(k4.AAGUID), append([]string{}, k4.Transports...)
	must(t, f.st.CreateWebAuthnCredential(ctx, k4))
	k4.CredentialID[0] ^= 0xff
	k4.PublicKey[0] ^= 0xff
	k4.AAGUID[0] ^= 0xff
	k4.Transports[0] = "changed"
	g4, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", want4.CredentialID)
	must(t, err)
	if !sameKey(g4, &want4) {
		t.Fatalf("changing the argument changed the stored key: %+v", g4)
	}

	// A key that has no transports reads as none.
	bare := f.webauthnKey(m, "bare.example", 5*time.Minute)
	bare.Transports, bare.AAGUID, bare.BackupEligible, bare.BackupState, bare.SignCount = nil, nil, false, false, 0
	must(t, f.st.CreateWebAuthnCredential(ctx, bare))
	gb, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "bare.example", bare.CredentialID)
	must(t, err)
	if len(gb.Transports) != 0 || len(gb.AAGUID) != 0 || gb.BackupEligible || gb.BackupState || gb.SignCount != 0 {
		t.Fatalf("bare key = %+v", gb)
	}

	// Another RP ID, user, MFA ID or tenant finds nothing.
	for name, get := range map[string]func() (*domain.WebAuthnCredential, error){
		"another RP ID": func() (*domain.WebAuthnCredential, error) {
			return f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "nope.example", k1.CredentialID)
		},
		"another tenant": func() (*domain.WebAuthnCredential, error) {
			return f.st.GetWebAuthnCredential(ctx, other.ID, u.ID, m.ID, "example.com", k1.CredentialID)
		},
		"another user": func() (*domain.WebAuthnCredential, error) {
			return f.st.GetWebAuthnCredential(ctx, tn.ID, ou.ID, m.ID, "example.com", k1.CredentialID)
		},
		"another MFA ID": func() (*domain.WebAuthnCredential, error) {
			return f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, om.ID, "example.com", k1.CredentialID)
		},
		"another cred ID": func() (*domain.WebAuthnCredential, error) {
			return f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", []byte("nope"))
		},
	} {
		if _, err := get(); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
	}
	if got, err := f.st.ListWebAuthnCredentials(ctx, other.ID, u.ID, m.ID); err != nil || len(got) != 0 {
		t.Fatalf("list in another tenant = %v, %v", got, err)
	}
	if got, err := f.st.ListWebAuthnCredentials(ctx, tn.ID, u.ID, "other-mfa"); err != nil || len(got) != 0 {
		t.Fatalf("list for another MFA ID = %v, %v", got, err)
	}

	// Only a user's confirmed record with that exact ID takes keys.
	u2, u3 := f.user(tn.ID, "bob@example.com"), f.user(tn.ID, "eve@example.com")
	unconfirmed := f.mfa(u2)
	mine := f.webauthnKey(unconfirmed, "example.com", 0)
	wantErr(t, f.st.CreateWebAuthnCredential(ctx, mine), domain.ErrNotFound) // right ID, not confirmed
	for name, mutate := range map[string]func(*domain.WebAuthnCredential){
		"another user's MFA ID": func(c *domain.WebAuthnCredential) { c.UserID = u3.ID },
		"another tenant":        func(c *domain.WebAuthnCredential) { c.TenantID = other.ID },
		"missing user":          func(c *domain.WebAuthnCredential) { c.UserID = "missing" },
		"missing MFA ID":        func(c *domain.WebAuthnCredential) { c.MFAID = "missing" },
	} {
		c := f.webauthnKey(m, "example.com", 0)
		mutate(c)
		if err := f.st.CreateWebAuthnCredential(ctx, c); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrNotFound)
		}
	}
	if got := f.listKeys(m); len(got) != 5 {
		t.Fatalf("%d keys after rejected creates, want 5", len(got))
	}
	// Once confirmed, the same ID takes keys.
	at := ts(time.Minute)
	unconfirmed.ConfirmedAt = &at
	must(t, f.st.UpdateMFA(ctx, unconfirmed))
	must(t, f.st.CreateWebAuthnCredential(ctx, mine))

	// Delete.
	must(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, k1.ID))
	wantErr(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, k1.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeleteWebAuthnCredential(ctx, other.ID, u.ID, k2.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, ou.ID, k2.ID), domain.ErrNotFound)
	_, err = f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", k1.CredentialID)
	wantErr(t, err, domain.ErrNotFound)
	if got := f.listKeys(m); len(got) != 4 {
		t.Fatalf("%d keys after delete, want 4", len(got))
	}
}

func testWebAuthnCredentialIDsAreUnique(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	u, ou := f.user(tn.ID, "ada@example.com"), f.user(other.ID, "cy@example.com")
	m, om := f.confirmedMFA(u), f.confirmedMFA(ou)
	k := f.webauthnKey(m, "example.com", 0)
	must(t, f.st.CreateWebAuthnCredential(ctx, k))

	for name, dup := range map[string]*domain.WebAuthnCredential{
		"same user":    f.webauthnKey(m, "example.com", time.Minute),
		"another user": f.webauthnKey(om, "example.com", time.Minute),
	} {
		dup.CredentialID = bytes.Clone(k.CredentialID)
		if err := f.st.CreateWebAuthnCredential(ctx, dup); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s: got error %v, want %v", name, err, domain.ErrConflict)
		}
	}
	if got := f.listKeys(om); len(got) != 0 {
		t.Fatalf("the other tenant's user has %d keys", len(got))
	}
	// The key that exists is untouched.
	g, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, "example.com", k.CredentialID)
	must(t, err)
	if !sameKey(g, k) {
		t.Fatalf("existing key changed: %+v", g)
	}

	// Another RP ID is another key.
	ok := f.webauthnKey(om, "other.example", time.Minute)
	ok.CredentialID = bytes.Clone(k.CredentialID)
	must(t, f.st.CreateWebAuthnCredential(ctx, ok))

	// After deletion the pair is free again.
	must(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, k.ID))
	again := f.webauthnKey(om, "example.com", 2*time.Minute)
	again.CredentialID = bytes.Clone(k.CredentialID)
	must(t, f.st.CreateWebAuthnCredential(ctx, again))
}

func testWebAuthnDeadKeys(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	old := f.confirmedMFA(u)
	k := f.webauthnKey(old, "example.com", 0)
	must(t, f.st.CreateWebAuthnCredential(ctx, k))

	must(t, f.st.DeleteMFA(ctx, old))
	fresh := f.confirmedMFA(u)
	if fresh.ID == old.ID {
		t.Fatal("new MFA record has the old ID")
	}
	for _, m := range []*domain.MFA{old, fresh} {
		if got := f.listKeys(m); len(got) != 0 {
			t.Fatalf("MFA %s lists %d keys after the record was replaced", m.ID, len(got))
		}
		_, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, k.RPID, k.CredentialID)
		wantErr(t, err, domain.ErrNotFound)
	}
	// A dead key cannot be used, and its credential ID is free again on
	// backends that remove the row (all but MongoDB, where it may linger).
	err := f.st.UseWebAuthnCredential(ctx, tn.ID, u.ID, k.ID, 5, 6, ts(time.Hour))
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("use of a dead key: %v", err)
	}
	if !strings.Contains(reflect.TypeOf(f.st).String(), "mongodb") {
		wantErr(t, err, domain.ErrNotFound)
		wantErr(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, k.ID), domain.ErrNotFound)
		again := f.webauthnKey(fresh, k.RPID, time.Minute)
		again.CredentialID = bytes.Clone(k.CredentialID)
		must(t, f.st.CreateWebAuthnCredential(ctx, again))
	}
}

func testWebAuthnUseRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	m := f.confirmedMFA(u)
	k := f.webauthnKey(m, "example.com", 0)
	k.SignCount = 0
	must(t, f.st.CreateWebAuthnCredential(ctx, k))

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f.st.UseWebAuthnCredential(ctx, tn.ID, u.ID, k.ID, 0, 1, ts(time.Hour))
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
	g, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, k.RPID, k.CredentialID)
	must(t, err)
	if g.SignCount != 1 || g.LastUsedAt == nil || !g.LastUsedAt.Equal(ts(time.Hour)) {
		t.Fatalf("after use: count %d, last used %v", g.SignCount, g.LastUsedAt)
	}

	// A stale count changes nothing; a current one works again.
	wantErr(t, f.st.UseWebAuthnCredential(ctx, tn.ID, u.ID, k.ID, 0, 9, ts(2*time.Hour)), domain.ErrConflict)
	must(t, f.st.UseWebAuthnCredential(ctx, tn.ID, u.ID, k.ID, 1, 7, ts(2*time.Hour)))
	g, err = f.st.GetWebAuthnCredential(ctx, tn.ID, u.ID, m.ID, k.RPID, k.CredentialID)
	must(t, err)
	if g.SignCount != 7 || !g.LastUsedAt.Equal(ts(2*time.Hour)) {
		t.Fatalf("after second use: count %d, last used %v", g.SignCount, g.LastUsedAt)
	}

	// Another user's or tenant's key is not found; so is a deleted one.
	wantErr(t, f.st.UseWebAuthnCredential(ctx, tn.ID, "other", k.ID, 7, 8, ts(3*time.Hour)), domain.ErrNotFound)
	wantErr(t, f.st.UseWebAuthnCredential(ctx, "other", u.ID, k.ID, 7, 8, ts(3*time.Hour)), domain.ErrNotFound)
	must(t, f.st.DeleteWebAuthnCredential(ctx, tn.ID, u.ID, k.ID))
	wantErr(t, f.st.UseWebAuthnCredential(ctx, tn.ID, u.ID, k.ID, 7, 8, ts(3*time.Hour)), domain.ErrNotFound)
}

func (f fixture) webauthnChallenge(tenantID, id string) *domain.WebAuthnChallenge {
	return &domain.WebAuthnChallenge{ID: id, TenantID: tenantID, UserID: "u", ApplicationID: "a", MFAID: "m",
		Kind: domain.WebAuthnLogin, Challenge: bytes.Repeat([]byte{9}, 32), ExpiresAt: ts(2 * time.Minute)}
}

func testWebAuthnChallenges(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	c := f.webauthnChallenge(tn.ID, "chal-1")
	must(t, f.st.CreateWebAuthnChallenge(ctx, c))
	wantErr(t, f.st.CreateWebAuthnChallenge(ctx, f.webauthnChallenge(tn.ID, "chal-1")), domain.ErrConflict)

	got, err := f.st.ConsumeWebAuthnChallenge(ctx, c.ID, ts(time.Minute))
	must(t, err)
	if got.ID != c.ID || got.TenantID != c.TenantID || got.UserID != c.UserID || got.ApplicationID != c.ApplicationID ||
		got.MFAID != c.MFAID || got.Kind != c.Kind || !bytes.Equal(got.Challenge, c.Challenge) || !got.ExpiresAt.Equal(c.ExpiresAt) {
		t.Fatalf("challenge = %+v, want %+v", got, c)
	}
	if got.UsedAt == nil || !got.UsedAt.Equal(ts(time.Minute)) {
		t.Fatalf("UsedAt = %v, want %v", got.UsedAt, ts(time.Minute))
	}
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, c.ID, ts(time.Minute))
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, "missing", ts(0))
	wantErr(t, err, domain.ErrNotFound)

	// A register challenge and the stored bytes are copies.
	r := f.webauthnChallenge(tn.ID, "chal-reg")
	r.Kind = domain.WebAuthnRegister
	want := bytes.Clone(r.Challenge)
	must(t, f.st.CreateWebAuthnChallenge(ctx, r))
	r.Challenge[0] ^= 0xff
	got, err = f.st.ConsumeWebAuthnChallenge(ctx, r.ID, ts(0))
	must(t, err)
	if got.Kind != domain.WebAuthnRegister || !bytes.Equal(got.Challenge, want) {
		t.Fatalf("register challenge = %+v", got)
	}

	// At or after ExpiresAt it is not found, and a failed try does not use it up.
	for i, at := range []time.Time{ts(2 * time.Minute), ts(3 * time.Minute)} {
		x := f.webauthnChallenge(tn.ID, "expiring-"+string(rune('a'+i)))
		must(t, f.st.CreateWebAuthnChallenge(ctx, x))
		_, err = f.st.ConsumeWebAuthnChallenge(ctx, x.ID, at)
		wantErr(t, err, domain.ErrNotFound)
		_, err = f.st.ConsumeWebAuthnChallenge(ctx, x.ID, ts(time.Minute))
		must(t, err)
	}
}

func testWebAuthnChallengeRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	c := f.webauthnChallenge(tn.ID, "race")
	must(t, f.st.CreateWebAuthnChallenge(ctx, c))

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = f.st.ConsumeWebAuthnChallenge(ctx, c.ID, ts(0))
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrNotFound):
			t.Fatalf("consume %d: got error %v, want %v", i+1, err, domain.ErrNotFound)
		}
	}
	if won != 1 {
		t.Fatalf("%d consumers got the challenge, want exactly 1", won)
	}
}

func testWebAuthnDeletes(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u1, u2 := f.user(tn.ID, "ada@example.com"), f.user(tn.ID, "bob@example.com")
	m1, m2 := f.confirmedMFA(u1), f.confirmedMFA(u2)
	k1, k2 := f.webauthnKey(m1, "example.com", 0), f.webauthnKey(m2, "example.com", 0)
	must(t, f.st.CreateWebAuthnCredential(ctx, k1))
	must(t, f.st.CreateWebAuthnCredential(ctx, k2))

	// Challenges are not removed with their user; they only expire.
	kept := f.webauthnChallenge(tn.ID, "of-deleted-user")
	kept.UserID, kept.ExpiresAt = u1.ID, ts(10*time.Minute)
	must(t, f.st.CreateWebAuthnChallenge(ctx, kept))

	must(t, f.st.DeleteUser(ctx, tn.ID, u1.ID))
	_, err := f.st.GetWebAuthnCredential(ctx, tn.ID, u1.ID, m1.ID, k1.RPID, k1.CredentialID)
	wantErr(t, err, domain.ErrNotFound)
	if got := f.listKeys(m1); len(got) != 0 {
		t.Fatalf("deleted user still has %d keys", len(got))
	}
	if got := f.listKeys(m2); len(got) != 1 || !sameKey(got[0], k2) {
		t.Fatalf("the other user's keys = %+v", got)
	}
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, kept.ID, ts(0))
	must(t, err)
	// The deleted user's credential ID is free again.
	again := f.webauthnKey(m2, "example.com", time.Minute)
	again.CredentialID = bytes.Clone(k1.CredentialID)
	must(t, f.st.CreateWebAuthnCredential(ctx, again))

	// DeleteExpired removes only the challenges that expired before the cutoff,
	// used or not, and counts them.
	for id, exp := range map[string]time.Time{"old-1": ts(time.Minute), "old-2": ts(2 * time.Minute),
		"edge": ts(3 * time.Minute), "new": ts(4 * time.Minute)} {
		c := f.webauthnChallenge(tn.ID, id)
		c.ExpiresAt = exp
		must(t, f.st.CreateWebAuthnChallenge(ctx, c))
	}
	_, err = f.st.ConsumeWebAuthnChallenge(ctx, "old-1", ts(0))
	must(t, err)
	n, err := f.st.DeleteExpired(ctx, ts(3*time.Minute))
	must(t, err)
	if n != 2 {
		t.Fatalf("DeleteExpired removed %d, want 2", n)
	}
	for id, want := range map[string]bool{"old-1": false, "old-2": false, "edge": true, "new": true} {
		_, err := f.st.ConsumeWebAuthnChallenge(ctx, id, ts(0))
		if (err == nil) != want {
			t.Fatalf("challenge %q: consume error %v, want found %v", id, err, want)
		}
	}
	if got := f.listKeys(m2); len(got) != 2 {
		t.Fatalf("DeleteExpired changed the keys: %d", len(got))
	}
}
