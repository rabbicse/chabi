package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func (s *Store) SetOPAQUERecord(ctx context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error {
	return mapErr(retryDeadlock(ctx, func() error { return s.setOPAQUERecord(ctx, r, updatedAt, expect) }))
}

const insertOPAQUERecord = "INSERT INTO opaque_records (user_id, tenant_id, id, suite, record, created_at) VALUES (?,?,?,?,?,?)"

// opaqueArgs are the arguments of insertOPAQUERecord.
func opaqueArgs(r *domain.OPAQUERecord) []any {
	return []any{r.UserID, r.TenantID, r.ID, r.Suite, base64.StdEncoding.EncodeToString(r.Record), ms(r.CreatedAt)}
}

// setOPAQUERecord makes one attempt, in one transaction. It returns driver
// errors unchanged so that its caller can recognise a deadlock.
func (s *Store) setOPAQUERecord(ctx context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := "UPDATE users SET password_hash = ?, updated_at = ? WHERE tenant_id = ? AND id = ?"
	args := []any{r.PasswordHash(), ms(updatedAt), r.TenantID, r.UserID}
	if !expect.IsZero() {
		query, args = query+" AND updated_at = ?", append(args, ms(expect))
	}
	res, err := tx.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if expect.IsZero() {
			return domain.ErrNotFound
		}
		return s.staleOrMissing(ctx, tx, "users", "tenant_id = ? AND id = ?", r.TenantID, r.UserID)
	}
	// Delete and insert, because that is the same on every database.
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM opaque_records WHERE user_id = ?"), r.UserID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(insertOPAQUERecord), opaqueArgs(r)...); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetOPAQUERecord(ctx context.Context, tenantID, userID string) (*domain.OPAQUERecord, error) {
	var r domain.OPAQUERecord
	var record string
	var created int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, user_id, suite, record, created_at
		FROM opaque_records WHERE tenant_id = ? AND user_id = ?`), tenantID, userID).
		Scan(&r.ID, &r.TenantID, &r.UserID, &r.Suite, &record, &created)
	if err != nil {
		return nil, mapErr(err)
	}
	// A record that is not base64 is damage, not a missing record.
	if r.Record, err = base64.StdEncoding.DecodeString(record); err != nil {
		return nil, fmt.Errorf("opaque record %s: %w", r.ID, err)
	}
	r.CreatedAt = fromMs(created)
	return &r, nil
}

func (s *Store) CreateOPAQUELogin(ctx context.Context, l *domain.OPAQUELogin) error {
	_, err := s.exec(ctx, `INSERT INTO opaque_logins (id, tenant_id, user_id, application_id, record_id, state, expires_at, used_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		l.ID, l.TenantID, l.UserID, l.ApplicationID, l.RecordID, l.State, ms(l.ExpiresAt), nullMs(l.UsedAt))
	return err
}

func (s *Store) ConsumeOPAQUELogin(ctx context.Context, id string, at time.Time) (*domain.OPAQUELogin, error) {
	// As with authorization codes, the conditional UPDATE picks exactly one
	// winner; a login that is used or expired is not found.
	n, err := s.exec(ctx, "UPDATE opaque_logins SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?",
		ms(at), id, ms(at))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, domain.ErrNotFound
	}
	var l domain.OPAQUELogin
	var expires int64
	var used sql.NullInt64
	err = s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, user_id, application_id, record_id, state, expires_at, used_at
		FROM opaque_logins WHERE id = ?`), id).
		Scan(&l.ID, &l.TenantID, &l.UserID, &l.ApplicationID, &l.RecordID, &l.State, &expires, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	l.ExpiresAt, l.UsedAt = fromMs(expires), fromNullMs(used)
	return &l, nil
}
