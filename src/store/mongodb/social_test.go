package mongostore

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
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

	// A stored identity has the keys that the filters and indexes use.
	k := addUser(t, st, tn.ID)
	e := &domain.ExternalIdentity{ID: security.NewID(), TenantID: tn.ID, UserID: k.ID,
		Provider: domain.ProviderGoogle, Subject: security.NewID(), Email: k.Email, CreatedAt: now}
	must(t, st.CreateExternalIdentity(ctx, e))
	if n := count(t, st.externalIdentities, bson.D{eq("_id", e.ID), eq("tenant_id", tn.ID), eq("user_id", k.ID),
		eq("provider", e.Provider), eq("subject", e.Subject)}); n != 1 {
		t.Fatalf("stored identity does not have the expected keys (%d matches)", n)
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

// TestSocialDocKeys needs no server: the documents must use the key names that
// the filters and the indexes in schema.go use, and an _id of their own unless
// they are embedded.
func TestSocialDocKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  any
		keys []string
	}{
		"identity provider": {&identityProviderDoc{}, []string{"_id", "tenant_id", "provider", "client_id", "client_secret",
			"enabled", "allow_sign_up", "allowed_domains", "created_at", "updated_at",
			"issuer", "scopes", "claim_mapping", "trust_email_verified", "display_name"}},
		"claim mapping": {&claimMappingDoc{}, []string{"email", "email_verified", "name"}},
		"external identity": {&externalIdentityDoc{}, []string{"_id", "tenant_id", "user_id", "provider", "subject",
			"email", "created_at", "last_used_at", "issuer"}},
		"external login": {&externalLoginDoc{}, []string{"_id", "tenant_id", "application_id", "provider", "redirect_uri",
			"verifier", "nonce", "link_user_id", "authorize_request", "expires_at", "used_at"}},
	} {
		raw, err := bson.Marshal(tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		elems, err := bson.Raw(raw).Elements()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range elems {
			got = append(got, e.Key())
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.keys) {
			t.Errorf("%s: keys %v, want %v", name, got, tc.keys)
		}
	}
}

// TestMongoOldProviderHasNoIssuer: documents written before generic providers
// have none of their keys, and read as a built-in provider and its link.
func TestMongoOldProviderHasNoIssuer(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	p := addPeople(t, st)
	tn := p.tenant.ID
	_, err := st.identityProviders.InsertOne(ctx, bson.D{eq("_id", idpID(tn, domain.ProviderGoogle)), eq("tenant_id", tn),
		eq("provider", domain.ProviderGoogle), eq("client_id", "id"), eq("client_secret", "sealed"), eq("enabled", true),
		eq("allow_sign_up", false), eq("allowed_domains", bson.A{}), eq("created_at", now), eq("updated_at", now)})
	must(t, err)
	_, err = st.externalIdentities.InsertOne(ctx, bson.D{eq("_id", "e1"), eq("tenant_id", tn), eq("user_id", p.user.ID),
		eq("provider", domain.ProviderGoogle), eq("subject", "1"), eq("email", "ada@example.com"), eq("created_at", now),
		eq("last_used_at", nil)})
	must(t, err)

	old, err := st.GetIdentityProvider(ctx, tn, domain.ProviderGoogle)
	must(t, err)
	if old.Issuer != "" || old.Scopes == nil || len(old.Scopes) != 0 || old.ClaimMapping != (domain.ClaimMapping{}) ||
		old.TrustEmailVerified || old.DisplayName != "" {
		t.Fatalf("an old provider reads as %+v", old)
	}
	e, err := st.GetExternalIdentity(ctx, tn, domain.ProviderGoogle, "1")
	must(t, err)
	if e.Issuer != "" {
		t.Fatalf("an old link has issuer %q", e.Issuer)
	}

	// An update adds the keys to the old document.
	c := *old
	c.Issuer, c.Scopes = "https://login.example.com", []string{"openid", "email"}
	c.ClaimMapping = domain.ClaimMapping{Email: "upn", EmailVerified: "ev", Name: "display"}
	c.TrustEmailVerified, c.DisplayName, c.UpdatedAt = true, "Acme SSO", now.Add(time.Second)
	must(t, st.PutIdentityProvider(ctx, &c, store.PutCondition{Expect: old.UpdatedAt}))
	got, err := st.GetIdentityProvider(ctx, tn, domain.ProviderGoogle)
	must(t, err)
	if got.Issuer != c.Issuer || !slices.Equal(got.Scopes, c.Scopes) || got.ClaimMapping != c.ClaimMapping ||
		!got.TrustEmailVerified || got.DisplayName != c.DisplayName {
		t.Fatalf("after the update: %+v, want %+v", got, c)
	}
}
