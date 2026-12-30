package mongostore

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// idpID is the _id of a provider configuration. The unique index on
// (tenant_id, provider) is what the schema relies on; the _id only lets an
// upsert name its document.
func idpID(tenantID, provider string) string { return tenantID + "/" + provider }

func toIdentityProvider(d *identityProviderDoc) *domain.IdentityProvider {
	return &domain.IdentityProvider{TenantID: d.TenantID, Provider: d.Provider, ClientID: d.ClientID,
		ClientSecret: d.ClientSecret, Enabled: d.Enabled, AllowSignUp: d.AllowSignUp,
		AllowedDomains: d.AllowedDomains, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
		Issuer: d.Issuer, Scopes: append([]string{}, d.Scopes...), ClaimMapping: domain.ClaimMapping(d.ClaimMapping),
		TrustEmailVerified: d.TrustEmailVerified, DisplayName: d.DisplayName}
}

// PutIdentityProvider creates or replaces a configuration; CreatedAt of an
// existing one stays. Tenants are never deleted, so checking that the tenant
// exists is enough. Two upserts of a new document at once can make one fail
// with a duplicate key, so that one runs again, and then updates. With
// cond.MustNotExist it only inserts, and the unique _id refuses a second one;
// with cond.Expect it only updates one whose updated_at is Expect.
func (s *Store) PutIdentityProvider(ctx context.Context, p *domain.IdentityProvider, cond store.PutCondition) error {
	if err := cond.Validate(); err != nil {
		return err
	}
	if err := exists(ctx, s.tenants, bson.D{eq("_id", p.TenantID)}); err != nil {
		return err
	}
	domains := p.AllowedDomains
	if domains == nil {
		domains = []string{}
	}
	scopes := append([]string{}, p.Scopes...)
	mapping := claimMappingDoc(p.ClaimMapping)
	id := idpID(p.TenantID, p.Provider)
	if cond.MustNotExist {
		err := insert(ctx, s.identityProviders, &identityProviderDoc{ID: id, TenantID: p.TenantID, Provider: p.Provider,
			ClientID: p.ClientID, ClientSecret: p.ClientSecret, Enabled: p.Enabled, AllowSignUp: p.AllowSignUp,
			AllowedDomains: domains, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt, Issuer: p.Issuer, Scopes: scopes,
			ClaimMapping: mapping, TrustEmailVerified: p.TrustEmailVerified, DisplayName: p.DisplayName})
		if errors.Is(err, domain.ErrConflict) {
			return store.ErrStale
		}
		return err
	}
	if !cond.Expect.IsZero() {
		return updateCAS(ctx, s.identityProviders, bson.D{eq("_id", id)}, set(
			eq("client_id", p.ClientID), eq("client_secret", p.ClientSecret), eq("enabled", p.Enabled),
			eq("allow_sign_up", p.AllowSignUp), eq("allowed_domains", domains), eq("updated_at", p.UpdatedAt),
			eq("issuer", p.Issuer), eq("scopes", scopes), eq("claim_mapping", mapping),
			eq("trust_email_verified", p.TrustEmailVerified), eq("display_name", p.DisplayName)), cond.Expect)
	}
	change, err := encode(bson.D{
		eq("$set", bson.D{eq("tenant_id", p.TenantID), eq("provider", p.Provider), eq("client_id", p.ClientID),
			eq("client_secret", p.ClientSecret), eq("enabled", p.Enabled), eq("allow_sign_up", p.AllowSignUp),
			eq("allowed_domains", domains), eq("updated_at", p.UpdatedAt), eq("issuer", p.Issuer), eq("scopes", scopes),
			eq("claim_mapping", mapping), eq("trust_email_verified", p.TrustEmailVerified), eq("display_name", p.DisplayName)}),
		eq("$setOnInsert", bson.D{eq("created_at", p.CreatedAt)}),
	})
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		_, err = s.identityProviders.UpdateOne(ctx, bson.D{eq("_id", id)}, change, options.UpdateOne().SetUpsert(true))
		if err = mapErr(err); !errors.Is(err, domain.ErrConflict) || attempt >= 2 {
			return err
		}
	}
}

func (s *Store) GetIdentityProvider(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, error) {
	d, err := findOne[identityProviderDoc](ctx, s.identityProviders, bson.D{eq("tenant_id", tenantID), eq("provider", provider)})
	if err != nil {
		return nil, err
	}
	return toIdentityProvider(d), nil
}

func (s *Store) ListIdentityProviders(ctx context.Context, tenantID string) ([]*domain.IdentityProvider, error) {
	docs, err := findAll[identityProviderDoc](ctx, s.identityProviders, bson.D{eq("tenant_id", tenantID)},
		options.Find().SetSort(bson.D{eq("provider", 1)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.IdentityProvider, len(docs))
	for i := range docs {
		out[i] = toIdentityProvider(&docs[i])
	}
	return out, nil
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, tenantID, provider string) error {
	return remove(ctx, s.identityProviders, bson.D{eq("tenant_id", tenantID), eq("provider", provider)})
}

func toExternalIdentity(d *externalIdentityDoc) *domain.ExternalIdentity {
	return &domain.ExternalIdentity{ID: d.ID, TenantID: d.TenantID, UserID: d.UserID, Provider: d.Provider,
		Subject: d.Subject, Email: d.Email, CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt, Issuer: d.Issuer}
}

// CreateExternalIdentity adds an identity as a child of its user, so that one
// added while the user is deleted never outlives it. The two unique indexes
// refuse a second link of a subject, and a second identity of one provider for
// a user; either is ErrConflict, and the refused insert leaves nothing behind.
func (s *Store) CreateExternalIdentity(ctx context.Context, e *domain.ExternalIdentity) error {
	doc := &externalIdentityDoc{ID: e.ID, TenantID: e.TenantID, UserID: e.UserID, Provider: e.Provider,
		Subject: e.Subject, Email: e.Email, CreatedAt: e.CreatedAt, LastUsedAt: e.LastUsedAt, Issuer: e.Issuer}
	return insertChild(ctx, s.externalIdentities, e.ID, doc, parent{s.users, owned(e.TenantID, e.UserID)})
}

func (s *Store) GetExternalIdentity(ctx context.Context, tenantID, provider, subject string) (*domain.ExternalIdentity, error) {
	d, err := findOne[externalIdentityDoc](ctx, s.externalIdentities,
		bson.D{eq("tenant_id", tenantID), eq("provider", provider), eq("subject", subject)})
	if err != nil {
		return nil, err
	}
	return toExternalIdentity(d), nil
}

func (s *Store) ListExternalIdentities(ctx context.Context, tenantID, userID string) ([]*domain.ExternalIdentity, error) {
	docs, err := findAll[externalIdentityDoc](ctx, s.externalIdentities,
		bson.D{eq("tenant_id", tenantID), eq("user_id", userID)},
		options.Find().SetSort(bson.D{eq("created_at", 1), eq("_id", 1)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ExternalIdentity, len(docs))
	for i := range docs {
		out[i] = toExternalIdentity(&docs[i])
	}
	return out, nil
}

func (s *Store) UseExternalIdentity(ctx context.Context, tenantID, id, email string, at time.Time) error {
	return update(ctx, s.externalIdentities, owned(tenantID, id), set(eq("email", email), eq("last_used_at", at)))
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, tenantID, userID, id string) error {
	return remove(ctx, s.externalIdentities, bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)})
}

// CreateExternalLogin is a plain insert, as for OPAQUE logins: its user and
// application are not checked, and a login that outlives them only expires.
func (s *Store) CreateExternalLogin(ctx context.Context, l *domain.ExternalLogin) error {
	return insert(ctx, s.externalLogins, (*externalLoginDoc)(l))
}

func (s *Store) ConsumeExternalLogin(ctx context.Context, id string, at time.Time) (*domain.ExternalLogin, error) {
	d, err := consume[externalLoginDoc](ctx, s.externalLogins,
		bson.D{eq("_id", id), eq("expires_at", bson.D{eq("$gt", at)})}, at)
	return (*domain.ExternalLogin)(d), err
}

// deleteExpiredExternalLogins deletes logins that expired before the cutoff,
// used or not, and returns how many.
func (s *Store) deleteExpiredExternalLogins(ctx context.Context, before time.Time) (int, error) {
	res, err := s.externalLogins.DeleteMany(ctx, bson.D{eq("expires_at", bson.D{eq("$lt", before)})})
	if err != nil {
		return 0, mapErr(err)
	}
	return int(res.DeletedCount), nil
}
