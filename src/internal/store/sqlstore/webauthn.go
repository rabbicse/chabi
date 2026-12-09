package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// webAuthnOriginsJSON is NULL when an application has no origins.
func webAuthnOriginsJSON(origins []string) sql.NullString {
	if len(origins) == 0 {
		return sql.NullString{}
	}
	return sql.NullString{String: toJSON(origins), Valid: true}
}

// Credential IDs are base64url without padding, so that they can be compared
// and indexed as text. Public keys and AAGUIDs are standard base64.
var (
	idEnc  = base64.RawURLEncoding
	keyEnc = base64.StdEncoding
)

const webAuthnCols = `id, tenant_id, user_id, mfa_id, rp_id, credential_id, public_key, aaguid, sign_count,
	transports, backup_eligible, backup_state, name, created_at, last_used_at`

func (s *Store) CreateWebAuthnCredential(ctx context.Context, c *domain.WebAuthnCredential) error {
	// The key is inserted only if the user has this confirmed MFA record, in
	// one statement, so that a record deleted a moment ago cannot be raced.
	// PostgreSQL cannot infer the type of a parameter in a SELECT list, so
	// the numbers and booleans are cast. MySQL has no BIGINT or BOOLEAN to
	// cast to, and needs no cast.
	num, flag := "CAST(? AS BIGINT)", "CAST(? AS BOOLEAN)"
	if s.mysql {
		num, flag = "CAST(? AS SIGNED)", "?"
	}
	n, err := s.exec(ctx, `INSERT INTO webauthn_credentials (`+webAuthnCols+`)
		SELECT ?, tenant_id, user_id, id, ?, ?, ?, ?, `+num+`, ?, `+flag+`, `+flag+`, ?, `+num+`, `+num+`
		FROM user_mfa WHERE user_id = ? AND tenant_id = ? AND id = ? AND confirmed_at IS NOT NULL`,
		c.ID, c.RPID, idEnc.EncodeToString(c.CredentialID), keyEnc.EncodeToString(c.PublicKey),
		keyEnc.EncodeToString(c.AAGUID), int64(c.SignCount), toJSON(nonNil(c.Transports)),
		c.BackupEligible, c.BackupState, c.Name, ms(c.CreatedAt), nullMs(c.LastUsedAt),
		c.UserID, c.TenantID, c.MFAID)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func scanWebAuthn(r scanner) (*domain.WebAuthnCredential, error) {
	var c domain.WebAuthnCredential
	var credID, pub, aaguid, transports string
	var count, created int64
	var used sql.NullInt64
	if err := r.Scan(&c.ID, &c.TenantID, &c.UserID, &c.MFAID, &c.RPID, &credID, &pub, &aaguid, &count,
		&transports, &c.BackupEligible, &c.BackupState, &c.Name, &created, &used); err != nil {
		return nil, mapErr(err)
	}
	var err error
	// Text that is not base64 is damage, not a missing key.
	if c.CredentialID, err = idEnc.DecodeString(credID); err != nil {
		return nil, fmt.Errorf("webauthn credential %s: %w", c.ID, err)
	}
	if c.PublicKey, err = keyEnc.DecodeString(pub); err != nil {
		return nil, fmt.Errorf("webauthn credential %s: %w", c.ID, err)
	}
	if c.AAGUID, err = keyEnc.DecodeString(aaguid); err != nil {
		return nil, fmt.Errorf("webauthn credential %s: %w", c.ID, err)
	}
	c.SignCount = uint32(count)
	c.Transports = listFromJSON(transports)
	c.CreatedAt, c.LastUsedAt = fromMs(created), fromNullMs(used)
	return &c, nil
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+webAuthnCols+` FROM webauthn_credentials
		WHERE tenant_id = ? AND user_id = ? AND mfa_id = ? ORDER BY created_at, id`), tenantID, userID, mfaID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.WebAuthnCredential{}
	for rows.Next() {
		c, err := scanWebAuthn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) GetWebAuthnCredential(ctx context.Context, tenantID, userID, mfaID, rpID string, credentialID []byte) (*domain.WebAuthnCredential, error) {
	return scanWebAuthn(s.db.QueryRowContext(ctx, s.q(`SELECT `+webAuthnCols+` FROM webauthn_credentials
		WHERE tenant_id = ? AND user_id = ? AND mfa_id = ? AND rp_id = ? AND credential_id = ?`),
		tenantID, userID, mfaID, rpID, idEnc.EncodeToString(credentialID)))
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, tenantID, userID, id string) error {
	return s.execOne(ctx, "DELETE FROM webauthn_credentials WHERE tenant_id = ? AND user_id = ? AND id = ?",
		tenantID, userID, id)
}

func (s *Store) UseWebAuthnCredential(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error {
	n, err := s.exec(ctx, `UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ?
		WHERE id = ? AND tenant_id = ? AND user_id = ? AND sign_count = ?`,
		int64(newCount), ms(at), id, tenantID, userID, int64(oldCount))
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	// Nothing changed: either the count moved, or the key is gone.
	var one int
	err = s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM webauthn_credentials WHERE id = ? AND tenant_id = ? AND user_id = ?"),
		id, tenantID, userID).Scan(&one)
	if err != nil {
		return mapErr(err)
	}
	return domain.ErrConflict
}

// WebAuthnCredentialExists needs no check of the owner: the foreign keys delete
// a key with its MFA record, its user and its tenant.
func (s *Store) WebAuthnCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error) {
	return s.credentialExists(ctx, "webauthn_credentials", rpID, credentialID)
}

func (s *Store) CreateWebAuthnChallenge(ctx context.Context, c *domain.WebAuthnChallenge) error {
	_, err := s.exec(ctx, `INSERT INTO webauthn_challenges (id, tenant_id, user_id, application_id, mfa_id, kind, challenge, user_handle, expires_at, used_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TenantID, c.UserID, c.ApplicationID, c.MFAID, c.Kind, keyEnc.EncodeToString(c.Challenge),
		idEnc.EncodeToString(c.UserHandle), ms(c.ExpiresAt), nullMs(c.UsedAt))
	return err
}

func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, id string, at time.Time) (*domain.WebAuthnChallenge, error) {
	// As with OPAQUE logins, the conditional UPDATE picks exactly one winner.
	n, err := s.exec(ctx, "UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?",
		ms(at), id, ms(at))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, domain.ErrNotFound
	}
	var c domain.WebAuthnChallenge
	var challenge, handle string
	var expires int64
	var used sql.NullInt64
	err = s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, user_id, application_id, mfa_id, kind, challenge, user_handle, expires_at, used_at
		FROM webauthn_challenges WHERE id = ?`), id).
		Scan(&c.ID, &c.TenantID, &c.UserID, &c.ApplicationID, &c.MFAID, &c.Kind, &challenge, &handle, &expires, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	if c.Challenge, err = keyEnc.DecodeString(challenge); err != nil {
		return nil, fmt.Errorf("webauthn challenge: %w", err)
	}
	if handle != "" {
		if c.UserHandle, err = idEnc.DecodeString(handle); err != nil {
			return nil, fmt.Errorf("webauthn challenge: %w", err)
		}
	}
	c.ExpiresAt, c.UsedAt = fromMs(expires), fromNullMs(used)
	return &c, nil
}
