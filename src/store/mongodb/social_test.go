package mongostore

import (
	"errors"
	"sync"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// TestMongoExternalIdentityOnAUserBeingDeleted checks that an identity added
// while its user is deleted never outlives the user.
func TestMongoExternalIdentityOnAUserBeingDeleted(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	tn := addPeople(t, st).tenant
	for i := range 30 {
		u := addUser(t, st, tn.ID)
		e := &domain.ExternalIdentity{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID,
			Provider: domain.ProviderGoogle, Subject: security.NewID(), Email: u.Email, CreatedAt: now}
		var wg sync.WaitGroup
		var createErr, deleteErr error
		wg.Add(2)
		go func() { defer wg.Done(); createErr = st.CreateExternalIdentity(ctx, e) }()
		go func() { defer wg.Done(); deleteErr = st.DeleteUser(ctx, tn.ID, u.ID) }()
		wg.Wait()
		must(t, deleteErr)
		if createErr != nil && !errors.Is(createErr, domain.ErrNotFound) {
			t.Fatalf("round %d: create: %v", i, createErr)
		}
		if n := count(t, st.users, bson.D{eq("_id", u.ID)}); n != 0 {
			t.Fatalf("round %d: the user was not deleted", i)
		}
		if n := count(t, st.externalIdentities, bson.D{eq("user_id", u.ID)}); n != 0 {
			t.Fatalf("round %d: %d identities remain for a deleted user (create error %v)", i, n, createErr)
		}
	}

	// Once deleting has begun (the user is closed), no identity can be added.
	u := addUser(t, st, tn.ID)
	_, err := closeRecords(ctx, st.users, owned(tn.ID, u.ID))
	must(t, err)
	err = st.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID,
		Provider: domain.ProviderGitHub, Subject: "1", CreatedAt: now})
	if !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("closed user: got %v, want ErrNotFound", err)
	}
	if n := count(t, st.externalIdentities, bson.D{eq("user_id", u.ID)}); n != 0 {
		t.Error("an identity was added to a closed user")
	}
}
