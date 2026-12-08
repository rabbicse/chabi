package mongostore

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func toWebAuthnDoc(c *domain.WebAuthnCredential) *webAuthnCredentialDoc {
	return &webAuthnCredentialDoc{ID: c.ID, TenantID: c.TenantID, UserID: c.UserID, MFAID: c.MFAID, RPID: c.RPID,
		CredentialID: c.CredentialID, PublicKey: c.PublicKey, AAGUID: c.AAGUID, SignCount: int64(c.SignCount),
		Transports: c.Transports, BackupEligible: c.BackupEligible, BackupState: c.BackupState, Name: c.Name,
		CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt}
}

func toWebAuthn(d *webAuthnCredentialDoc) *domain.WebAuthnCredential {
	return &domain.WebAuthnCredential{ID: d.ID, TenantID: d.TenantID, UserID: d.UserID, MFAID: d.MFAID, RPID: d.RPID,
		CredentialID: d.CredentialID, PublicKey: d.PublicKey, AAGUID: d.AAGUID, SignCount: uint32(d.SignCount),
		Transports: d.Transports, BackupEligible: d.BackupEligible, BackupState: d.BackupState, Name: d.Name,
		CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt}
}

// CreateWebAuthnCredential adds a key as a child of the user's confirmed MFA
// record. That record lives inside the user document, so the parent filter
// names it: once DeleteMFA has unset it, or the user is closed, no key can
// be added, and one that raced it is removed again.
func (s *Store) CreateWebAuthnCredential(ctx context.Context, c *domain.WebAuthnCredential) error {
	doc := toWebAuthnDoc(c)
	p := parent{s.users, append(owned(c.TenantID, c.UserID), eq("mfa.id", c.MFAID),
		eq("mfa.confirmed_at", bson.D{eq("$ne", nil)}))}
	err := insertChild(ctx, s.webauthnCredentials, c.ID, doc, p)
	if !errors.Is(err, domain.ErrConflict) {
		return err
	}
	// The unique key (RP ID, credential ID) spans tenants, and DeleteMFA
	// ignores a failure to delete the keys, so the row in the way may be a
	// dead one. It must not block the authenticator for good.
	cleared, err := s.deleteDeadKey(ctx, c.RPID, c.CredentialID)
	if err != nil {
		return err
	}
	if !cleared {
		return domain.ErrConflict
	}
	return insertChild(ctx, s.webauthnCredentials, c.ID, doc, p)
}

// keyByCredential returns the key with this RP ID and credential ID, in any
// tenant, or nil if there is none, and whether it counts. A key is dead if its
// user is missing or closed, or its MFA record is not the user's current,
// confirmed one.
func (s *Store) keyByCredential(ctx context.Context, rpID string, credentialID []byte) (*webAuthnCredentialDoc, bool, error) {
	k, err := findOne[webAuthnCredentialDoc](ctx, s.webauthnCredentials,
		bson.D{eq("rp_id", rpID), eq("credential_id", credentialID)})
	if errors.Is(err, domain.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var u struct {
		Closed any     `bson:"closed"`
		MFA    *mfaDoc `bson:"mfa"`
	}
	err = s.users.FindOne(ctx, owned(k.TenantID, k.UserID),
		options.FindOne().SetProjection(bson.D{eq("closed", 1), eq("mfa", 1)})).Decode(&u)
	live := err == nil && u.Closed == nil && u.MFA != nil && u.MFA.ID == k.MFAID && u.MFA.ConfirmedAt != nil
	if err != nil && mapErr(err) != domain.ErrNotFound {
		return nil, false, mapErr(err)
	}
	return k, live, nil
}

// deleteDeadKey deletes the key with this RP ID and credential ID if it no
// longer counts, and reports whether the pair may be tried again. Only that
// exact row is deleted.
func (s *Store) deleteDeadKey(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	k, live, err := s.keyByCredential(ctx, rpID, credentialID)
	if err != nil || live {
		return false, err
	}
	if k == nil {
		return true, nil // deleted in the meantime
	}
	if _, err := s.webauthnCredentials.DeleteOne(ctx, bson.D{eq("_id", k.ID), eq("mfa_id", k.MFAID)}); err != nil {
		return false, mapErr(err)
	}
	return true, nil
}

// WebAuthnCredentialExists does not count a dead key: its credential ID is free.
func (s *Store) WebAuthnCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	_, live, err := s.keyByCredential(ctx, rpID, credentialID)
	return live, err
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error) {
	docs, err := findAll[webAuthnCredentialDoc](ctx, s.webauthnCredentials,
		bson.D{eq("tenant_id", tenantID), eq("user_id", userID), eq("mfa_id", mfaID)},
		options.Find().SetSort(bson.D{eq("created_at", 1), eq("_id", 1)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.WebAuthnCredential, len(docs))
	for i := range docs {
		out[i] = toWebAuthn(&docs[i])
	}
	return out, nil
}

func (s *Store) GetWebAuthnCredential(ctx context.Context, tenantID, userID, mfaID, rpID string, credentialID []byte) (*domain.WebAuthnCredential, error) {
	d, err := findOne[webAuthnCredentialDoc](ctx, s.webauthnCredentials, bson.D{eq("tenant_id", tenantID),
		eq("user_id", userID), eq("mfa_id", mfaID), eq("rp_id", rpID), eq("credential_id", credentialID)})
	if err != nil {
		return nil, err
	}
	return toWebAuthn(d), nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, tenantID, userID, id string) error {
	return remove(ctx, s.webauthnCredentials, bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)})
}

func (s *Store) UseWebAuthnCredential(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error {
	mine := bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)}
	res, err := s.webauthnCredentials.UpdateOne(ctx, append(mine[:3:3], eq("sign_count", int64(oldCount))),
		set(eq("sign_count", int64(newCount)), eq("last_used_at", at)))
	if err != nil {
		return mapErr(err)
	}
	if res.MatchedCount > 0 {
		return nil
	}
	// Nothing matched: either the count moved, or the key is gone.
	if err := exists(ctx, s.webauthnCredentials, mine); err != nil {
		return err
	}
	return domain.ErrConflict
}

// CreateWebAuthnChallenge is a plain insert, as for OPAQUE logins: a challenge
// that outlives its user only expires.
func (s *Store) CreateWebAuthnChallenge(ctx context.Context, c *domain.WebAuthnChallenge) error {
	return insert(ctx, s.webauthnChallenges, (*webAuthnChallengeDoc)(c))
}

func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, id string, at time.Time) (*domain.WebAuthnChallenge, error) {
	d, err := consume[webAuthnChallengeDoc](ctx, s.webauthnChallenges,
		bson.D{eq("_id", id), eq("expires_at", bson.D{eq("$gt", at)})}, at)
	return (*domain.WebAuthnChallenge)(d), err
}

// deleteExpiredWebAuthnChallenges deletes challenges that expired before the
// cutoff, used or not, and returns how many.
func (s *Store) deleteExpiredWebAuthnChallenges(ctx context.Context, before time.Time) (int, error) {
	res, err := s.webauthnChallenges.DeleteMany(ctx, bson.D{eq("expires_at", bson.D{eq("$lt", before)})})
	if err != nil {
		return 0, mapErr(err)
	}
	return int(res.DeletedCount), nil
}
