package mongostore

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// confirmedMFA gives u a confirmed MFA record.
func confirmedMFA(t *testing.T, st *Store, u *domain.User) *domain.MFA {
	t.Helper()
	at := now
	m := &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: u.TenantID, CreatedAt: now, ConfirmedAt: &at}
	must(t, st.CreateMFA(t.Context(), m))
	got, err := st.GetMFA(t.Context(), u.TenantID, u.ID)
	must(t, err)
	return got
}

func webauthnKey(m *domain.MFA, rpID string, credentialID []byte) *domain.WebAuthnCredential {
	return &domain.WebAuthnCredential{ID: security.NewID(), TenantID: m.TenantID, UserID: m.UserID, MFAID: m.ID,
		RPID: rpID, CredentialID: credentialID, PublicKey: []byte{1, 2, 3}, AAGUID: bytes.Repeat([]byte{7}, 16),
		Name: "key", CreatedAt: now}
}

// TestMongoWebAuthnKeyOnAMFABeingDeleted checks that a key added while its
// MFA record is deleted never outlives it.
func TestMongoWebAuthnKeyOnAMFABeingDeleted(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	for i := range 30 {
		m := confirmedMFA(t, st, p.user)
		k := webauthnKey(m, "example.com", []byte(security.NewID()))
		var wg sync.WaitGroup
		var createErr, deleteErr error
		wg.Add(2)
		go func() { defer wg.Done(); createErr = st.CreateWebAuthnCredential(ctx, k) }()
		go func() { defer wg.Done(); deleteErr = st.DeleteMFA(ctx, m) }()
		wg.Wait()
		must(t, deleteErr)
		if createErr != nil && !errors.Is(createErr, domain.ErrNotFound) {
			t.Fatalf("round %d: create: %v", i, createErr)
		}
		// A key may be left behind only if nothing can see it: the MFA
		// record is gone, so no live record has this ID.
		if err := st.users.FindOne(ctx, bson.D{eq("_id", p.user.ID), eq("mfa.id", m.ID)}).Err(); err == nil {
			t.Fatalf("round %d: the MFA record was not deleted", i)
		}
		n := count(t, st.webauthnCredentials, bson.D{eq("mfa_id", m.ID)})
		if n != 0 {
			// The delete after DeleteMFA ran before the insert finished, or its
			// error was ignored. Create must then have failed its parent check.
			t.Fatalf("round %d: %d keys remain for a deleted MFA record (create error %v)", i, n, createErr)
		}
	}
}

// TestMongoOldApplicationHasNoRP: applications written before WebAuthn have no
// relying party fields.
func TestMongoOldApplicationHasNoRP(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	_, err := st.applications.InsertOne(ctx, bson.D{eq("_id", "a1"), eq("tenant_id", "t1"), eq("name", "Web"),
		eq("type", "confidential"), eq("client_id", "app_old"), eq("client_secret_hash", "h"),
		eq("redirect_uris", bson.A{"https://a.test/cb"}), eq("allowed_origins", bson.A{}),
		eq("access_token_ttl", int64(900)), eq("refresh_token_ttl", int64(3600)), eq("status", "active"),
		eq("created_at", now), eq("updated_at", now)})
	must(t, err)
	a, err := st.GetApplication(ctx, "t1", "a1")
	must(t, err)
	if a.WebAuthnRPID != "" || len(a.WebAuthnOrigins) != 0 {
		t.Fatalf("got RP %q, origins %v", a.WebAuthnRPID, a.WebAuthnOrigins)
	}
}

// TestMongoDeadKeyDoesNotBlockReRegistration: the unique key spans tenants, so
// a key row left behind by a failed delete must not block its authenticator.
func TestMongoDeadKeyDoesNotBlockReRegistration(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p, q := addPeople(t, st), addPeople(t, st)
	credID := []byte(security.NewID())

	// A row whose MFA record is gone, as if the DeleteMany after DeleteMFA failed.
	dead := webauthnKey(&domain.MFA{ID: security.NewID(), UserID: p.user.ID, TenantID: p.tenant.ID}, "example.com", credID)
	must(t, insert(ctx, st.webauthnCredentials, toWebAuthnDoc(dead)))
	if found, err := st.WebAuthnCredentialExists(ctx, "example.com", credID); err != nil || found {
		t.Fatalf("dead key: exists = %v, %v; want false", found, err)
	}

	m := confirmedMFA(t, st, q.user)
	k := webauthnKey(m, "example.com", credID)
	must(t, st.CreateWebAuthnCredential(ctx, k))
	if n := count(t, st.webauthnCredentials, bson.D{eq("rp_id", "example.com")}); n != 1 {
		t.Fatalf("%d rows, want only the new key", n)
	}
	got, err := st.GetWebAuthnCredential(ctx, q.tenant.ID, q.user.ID, m.ID, "example.com", credID)
	must(t, err)
	if got.ID != k.ID {
		t.Fatalf("got key %s, want %s", got.ID, k.ID)
	}

	// A live key still conflicts, for another user and for the same one.
	r := addPeople(t, st)
	other := webauthnKey(confirmedMFA(t, st, r.user), "example.com", credID)
	if err := st.CreateWebAuthnCredential(ctx, other); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("live key: got %v, want ErrConflict", err)
	}
	if n := count(t, st.webauthnCredentials, bson.D{eq("rp_id", "example.com")}); n != 1 {
		t.Fatalf("%d rows after the refused insert, want 1", n)
	}

	// A row of an unconfirmed MFA record, and one of a closed user, are dead too.
	for name, setup := range map[string]func(u *domain.User, m *domain.MFA){
		"closed user": func(u *domain.User, m *domain.MFA) {
			_, err := closeRecords(ctx, st.users, owned(u.TenantID, u.ID))
			must(t, err)
		},
		"unconfirmed": func(u *domain.User, m *domain.MFA) {
			_, err := st.users.UpdateOne(ctx, owned(u.TenantID, u.ID), bson.D{eq("$set", bson.D{eq("mfa.confirmed_at", nil)})})
			must(t, err)
		},
	} {
		s := addPeople(t, st)
		sm := confirmedMFA(t, st, s.user)
		id := []byte(name + security.NewID())
		must(t, st.CreateWebAuthnCredential(ctx, webauthnKey(sm, "example.com", id)))
		setup(s.user, sm)
		fresh := addPeople(t, st)
		must(t, st.CreateWebAuthnCredential(ctx, webauthnKey(confirmedMFA(t, st, fresh.user), "example.com", id)))
	}
}
