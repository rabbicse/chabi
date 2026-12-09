package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

const passkeyCols = `id, tenant_id, user_id, rp_id, credential_id, public_key, aaguid, user_handle, sign_count,
	transports, backup_eligible, backup_state, name, created_at, last_used_at`

func (s *Store) CreatePasskey(ctx context.Context, k *domain.Passkey) error {
	// As in CreateWebAuthnCredential, one statement inserts the passkey only
	// if the user is in the tenant, and some parameters need a cast.
	num, flag := "CAST(? AS BIGINT)", "CAST(? AS BOOLEAN)"
	if s.mysql {
		num, flag = "CAST(? AS SIGNED)", "?"
	}
	return s.execOne(ctx, `INSERT INTO passkeys (`+passkeyCols+`)
		SELECT ?, tenant_id, id, ?, ?, ?, ?, ?, `+num+`, ?, `+flag+`, `+flag+`, ?, `+num+`, `+num+`
		FROM users WHERE tenant_id = ? AND id = ?`,
		k.ID, k.RPID, idEnc.EncodeToString(k.CredentialID), keyEnc.EncodeToString(k.PublicKey),
		keyEnc.EncodeToString(k.AAGUID), idEnc.EncodeToString(k.UserHandle), int64(k.SignCount),
		toJSON(nonNil(k.Transports)), k.BackupEligible, k.BackupState, k.Name, ms(k.CreatedAt), nullMs(k.LastUsedAt),
		k.TenantID, k.UserID)
}

func scanPasskey(r scanner) (*domain.Passkey, error) {
	var k domain.Passkey
	var credID, pub, aaguid, handle, transports string
	var count, created int64
	var used sql.NullInt64
	if err := r.Scan(&k.ID, &k.TenantID, &k.UserID, &k.RPID, &credID, &pub, &aaguid, &handle, &count,
		&transports, &k.BackupEligible, &k.BackupState, &k.Name, &created, &used); err != nil {
		return nil, mapErr(err)
	}
	var err error
	// Text that is not base64 is damage, not a missing passkey.
	if k.CredentialID, err = idEnc.DecodeString(credID); err != nil {
		return nil, fmt.Errorf("passkey %s: %w", k.ID, err)
	}
	if k.PublicKey, err = keyEnc.DecodeString(pub); err != nil {
		return nil, fmt.Errorf("passkey %s: %w", k.ID, err)
	}
	if k.AAGUID, err = keyEnc.DecodeString(aaguid); err != nil {
		return nil, fmt.Errorf("passkey %s: %w", k.ID, err)
	}
	if k.UserHandle, err = idEnc.DecodeString(handle); err != nil {
		return nil, fmt.Errorf("passkey %s: %w", k.ID, err)
	}
	k.SignCount = uint32(count)
	k.Transports = listFromJSON(transports)
	k.CreatedAt, k.LastUsedAt = fromMs(created), fromNullMs(used)
	return &k, nil
}

func (s *Store) ListPasskeys(ctx context.Context, tenantID, userID string) ([]*domain.Passkey, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+passkeyCols+` FROM passkeys
		WHERE tenant_id = ? AND user_id = ? ORDER BY created_at, id`), tenantID, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.Passkey{}
	for rows.Next() {
		k, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) GetPasskeyByCredential(ctx context.Context, tenantID, rpID string, credentialID []byte) (*domain.Passkey, error) {
	return scanPasskey(s.db.QueryRowContext(ctx, s.q(`SELECT `+passkeyCols+` FROM passkeys
		WHERE tenant_id = ? AND rp_id = ? AND credential_id = ?`),
		tenantID, rpID, idEnc.EncodeToString(credentialID)))
}

func (s *Store) DeletePasskey(ctx context.Context, tenantID, userID, id string) error {
	return s.execOne(ctx, "DELETE FROM passkeys WHERE tenant_id = ? AND user_id = ? AND id = ?",
		tenantID, userID, id)
}

func (s *Store) DeleteUserPasskeys(ctx context.Context, tenantID, userID string) (int, error) {
	n, err := s.exec(ctx, "DELETE FROM passkeys WHERE tenant_id = ? AND user_id = ?", tenantID, userID)
	return int(n), err
}

func (s *Store) UsePasskey(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, backupState bool, at time.Time) error {
	// On MySQL a matched row counts even if no value changed (see New).
	n, err := s.exec(ctx, `UPDATE passkeys SET sign_count = ?, backup_state = ?, last_used_at = ?
		WHERE id = ? AND tenant_id = ? AND user_id = ? AND sign_count = ?`,
		int64(newCount), backupState, ms(at), id, tenantID, userID, int64(oldCount))
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	// Nothing changed: either the count moved, or the passkey is gone.
	var one int
	err = s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM passkeys WHERE id = ? AND tenant_id = ? AND user_id = ?"),
		id, tenantID, userID).Scan(&one)
	if err != nil {
		return mapErr(err)
	}
	return domain.ErrConflict
}

// PasskeyCredentialExists needs no check of the owner: the foreign keys delete
// a passkey with its user and its tenant.
func (s *Store) PasskeyCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	return s.credentialExists(ctx, "passkeys", rpID, credentialID)
}

// credentialExists looks in table, which is a constant of this package.
func (s *Store) credentialExists(ctx context.Context, table, rpID string, credentialID []byte) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM "+table+" WHERE rp_id = ? AND credential_id = ?"),
		rpID, idEnc.EncodeToString(credentialID)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapErr(err)
	}
	return true, nil
}
