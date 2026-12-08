package mongostore

import (
	"bytes"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

func passkey(u *domain.User, rpID string, credentialID []byte) *domain.Passkey {
	return &domain.Passkey{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, RPID: rpID,
		CredentialID: credentialID, PublicKey: []byte{1, 2, 3}, AAGUID: bytes.Repeat([]byte{7}, 16),
		UserHandle: bytes.Repeat([]byte{8}, 32), Name: "key", CreatedAt: now}
}

// TestMongoPasskeyOnAUserBeingDeleted checks that no passkey can be added once
// deleting the user has begun.
func TestMongoPasskeyOnAUserBeingDeleted(t *testing.T) {
	st := newStore(t)
	u := addPeople(t, st).user
	_, err := closeRecords(t.Context(), st.users, owned(u.TenantID, u.ID))
	must(t, err)
	err = st.CreatePasskey(t.Context(), passkey(u, "example.com", []byte(security.NewID())))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
	if n := count(t, st.passkeys, bson.D{}); n != 0 {
		t.Errorf("%d passkeys were left", n)
	}
}

// TestMongoDeadPasskeyDoesNotBlockReRegistration: the unique key spans tenants,
// so a row left behind by a user who is deleted, or being deleted, must not
// block its authenticator.
func TestMongoDeadPasskeyDoesNotBlockReRegistration(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for name, kill := range map[string]func(u *domain.User){
		"closed user": func(u *domain.User) {
			_, err := closeRecords(ctx, st.users, owned(u.TenantID, u.ID))
			must(t, err)
		},
		// As if Chabi stopped before it could remove a passkey that raced
		// the deletion of its user.
		"missing user": func(u *domain.User) {
			must(t, remove(ctx, st.users, owned(u.TenantID, u.ID)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, q, r := addPeople(t, st), addPeople(t, st), addPeople(t, st)
			credID := []byte(security.NewID())
			pair := bson.D{eq("rp_id", "example.com"), eq("credential_id", credID)}
			must(t, st.CreatePasskey(ctx, passkey(p.user, "example.com", credID)))
			kill(p.user)
			if found, err := st.PasskeyCredentialExists(ctx, "example.com", credID); err != nil || found {
				t.Fatalf("dead passkey: exists = %v, %v; want false", found, err)
			}

			k := passkey(q.user, "example.com", credID)
			must(t, st.CreatePasskey(ctx, k))
			if n := count(t, st.passkeys, pair); n != 1 {
				t.Fatalf("%d rows, want only the new passkey", n)
			}
			got, err := st.GetPasskeyByCredential(ctx, q.tenant.ID, "example.com", credID)
			must(t, err)
			if got.ID != k.ID {
				t.Fatalf("got passkey %s, want %s", got.ID, k.ID)
			}

			// A live passkey still conflicts.
			if err := st.CreatePasskey(ctx, passkey(r.user, "example.com", credID)); !errors.Is(err, domain.ErrConflict) {
				t.Fatalf("live passkey: got %v, want ErrConflict", err)
			}
			if n := count(t, st.passkeys, bson.D{eq("_id", k.ID)}); n != 1 {
				t.Fatalf("the live passkey was removed")
			}
		})
	}
}
