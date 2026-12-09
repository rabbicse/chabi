package mongostore

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func toPasskeyDoc(k *domain.Passkey) *passkeyDoc {
	return &passkeyDoc{ID: k.ID, TenantID: k.TenantID, UserID: k.UserID, RPID: k.RPID, CredentialID: k.CredentialID,
		PublicKey: k.PublicKey, AAGUID: k.AAGUID, UserHandle: k.UserHandle, SignCount: int64(k.SignCount),
		Transports: k.Transports, BackupEligible: k.BackupEligible, BackupState: k.BackupState, Name: k.Name,
		CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
}

func toPasskey(d *passkeyDoc) *domain.Passkey {
	return &domain.Passkey{ID: d.ID, TenantID: d.TenantID, UserID: d.UserID, RPID: d.RPID, CredentialID: d.CredentialID,
		PublicKey: d.PublicKey, AAGUID: d.AAGUID, UserHandle: d.UserHandle, SignCount: uint32(d.SignCount),
		Transports: d.Transports, BackupEligible: d.BackupEligible, BackupState: d.BackupState, Name: d.Name,
		CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt}
}

// passkeyUser is the parent of a passkey.
func (s *Store) passkeyUser(tenantID, userID string) parent {
	return parent{s.users, owned(tenantID, userID)}
}

// CreatePasskey adds a passkey as a child of the user: once the user is closed,
// none can be added, and one that raced that is removed again.
func (s *Store) CreatePasskey(ctx context.Context, k *domain.Passkey) error {
	doc, p := toPasskeyDoc(k), s.passkeyUser(k.TenantID, k.UserID)
	err := insertChild(ctx, s.passkeys, k.ID, doc, p)
	if !errors.Is(err, domain.ErrConflict) {
		return err
	}
	// The unique key (RP ID, credential ID) spans tenants, so the row in the
	// way may be a dead one. It must not block the authenticator for good.
	cleared, err := s.deleteDeadPasskey(ctx, k.RPID, k.CredentialID)
	if err != nil {
		return err
	}
	if !cleared {
		return domain.ErrConflict
	}
	return insertChild(ctx, s.passkeys, k.ID, doc, p)
}

// passkeyByCredential returns the passkey with this RP ID and credential ID, in
// any tenant, or nil if there is none, and whether it counts. A passkey is dead
// if its user is missing or closed: DeleteUser stopped partway, or Chabi
// stopped before it could remove a passkey that raced it.
func (s *Store) passkeyByCredential(ctx context.Context, rpID string, credentialID []byte) (*passkeyDoc, bool, error) {
	k, err := findOne[passkeyDoc](ctx, s.passkeys, bson.D{eq("rp_id", rpID), eq("credential_id", credentialID)})
	if errors.Is(err, domain.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	err = s.passkeyUser(k.TenantID, k.UserID).checkOpen(ctx, readconcern.Majority())
	if errors.Is(err, domain.ErrNotFound) {
		return k, false, nil
	}
	return k, err == nil, err
}

// deleteDeadPasskey deletes the passkey with this RP ID and credential ID if it
// is dead, and reports whether the pair may be tried again. Only that exact row
// is deleted.
func (s *Store) deleteDeadPasskey(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	k, live, err := s.passkeyByCredential(ctx, rpID, credentialID)
	if err != nil || live {
		return false, err
	}
	if k == nil {
		return true, nil // deleted in the meantime
	}
	if _, err := s.passkeys.DeleteOne(ctx, bson.D{eq("_id", k.ID)}); err != nil {
		return false, mapErr(err)
	}
	return true, nil
}

func (s *Store) ListPasskeys(ctx context.Context, tenantID, userID string) ([]*domain.Passkey, error) {
	docs, err := findAll[passkeyDoc](ctx, s.passkeys, bson.D{eq("tenant_id", tenantID), eq("user_id", userID)},
		options.Find().SetSort(bson.D{eq("created_at", 1), eq("_id", 1)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.Passkey, len(docs))
	for i := range docs {
		out[i] = toPasskey(&docs[i])
	}
	return out, nil
}

func (s *Store) GetPasskeyByCredential(ctx context.Context, tenantID, rpID string, credentialID []byte) (*domain.Passkey, error) {
	d, err := findOne[passkeyDoc](ctx, s.passkeys,
		bson.D{eq("tenant_id", tenantID), eq("rp_id", rpID), eq("credential_id", credentialID)})
	if err != nil {
		return nil, err
	}
	return toPasskey(d), nil
}

func (s *Store) DeletePasskey(ctx context.Context, tenantID, userID, id string) error {
	return remove(ctx, s.passkeys, bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)})
}

func (s *Store) DeleteUserPasskeys(ctx context.Context, tenantID, userID string) (int, error) {
	res, err := s.passkeys.DeleteMany(ctx, bson.D{eq("tenant_id", tenantID), eq("user_id", userID)})
	if err != nil {
		return 0, mapErr(err)
	}
	return int(res.DeletedCount), nil
}

// UsePasskey compares the sign count and changes the passkey in one update. It
// counts the records matched, not changed, so a use that changes no value
// succeeds.
func (s *Store) UsePasskey(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, backupState bool, at time.Time) error {
	mine := bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)}
	res, err := s.passkeys.UpdateOne(ctx, append(mine[:3:3], eq("sign_count", int64(oldCount))),
		set(eq("sign_count", int64(newCount)), eq("backup_state", backupState), eq("last_used_at", at)))
	if err != nil {
		return mapErr(err)
	}
	if res.MatchedCount > 0 {
		return nil
	}
	// Nothing matched: either the count moved, or the passkey is gone.
	if err := exists(ctx, s.passkeys, mine); err != nil {
		return err
	}
	return domain.ErrConflict
}

// PasskeyCredentialExists does not count a dead passkey: its credential ID is
// free.
func (s *Store) PasskeyCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	_, live, err := s.passkeyByCredential(ctx, rpID, credentialID)
	return live, err
}
