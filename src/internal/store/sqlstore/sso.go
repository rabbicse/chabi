package sqlstore

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

const ssoCols = "id, tenant_id, user_id, application_id, token_hash, security_stamp, auth_time, created_at, last_used_at, expires_at, ended_at, auth_methods"

func scanSSO(r scanner) (*domain.SSOSession, error) {
	var x domain.SSOSession
	var authTime, created, lastUsed, expires int64
	var ended sql.NullInt64
	var methods string
	if err := r.Scan(&x.ID, &x.TenantID, &x.UserID, &x.ApplicationID, &x.TokenHash, &x.SecurityStamp,
		&authTime, &created, &lastUsed, &expires, &ended, &methods); err != nil {
		return nil, mapErr(err)
	}
	x.AuthTime, x.CreatedAt, x.LastUsedAt, x.ExpiresAt = fromMs(authTime), fromMs(created), fromMs(lastUsed), fromMs(expires)
	x.EndedAt = fromNullMs(ended)
	x.AuthMethods = strings.Fields(methods)
	return &x, nil
}

func (s *Store) CreateSSOSession(ctx context.Context, x *domain.SSOSession) error {
	// This inserts nothing unless both the user and the application are in
	// the tenant.
	n, err := s.exec(ctx, `INSERT INTO sso_sessions (`+ssoCols+`)
		SELECT ?, u.tenant_id, u.id, a.id, ?, ?, ?, ?, ?, ?, ?, ?
		FROM users u JOIN applications a ON a.tenant_id = u.tenant_id
		WHERE u.tenant_id = ? AND u.id = ? AND a.id = ?`,
		x.ID, x.TokenHash, x.SecurityStamp, ms(x.AuthTime), ms(x.CreatedAt), ms(x.LastUsedAt), ms(x.ExpiresAt),
		nullMs(x.EndedAt), joinMethods(x.AuthMethods), x.TenantID, x.UserID, x.ApplicationID)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) GetSSOSession(ctx context.Context, tenantID, id string) (*domain.SSOSession, error) {
	return scanSSO(s.db.QueryRowContext(ctx, s.q("SELECT "+ssoCols+" FROM sso_sessions WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) GetSSOSessionByHash(ctx context.Context, tenantID, tokenHash string) (*domain.SSOSession, error) {
	return scanSSO(s.db.QueryRowContext(ctx, s.q("SELECT "+ssoCols+" FROM sso_sessions WHERE tenant_id = ? AND token_hash = ?"), tenantID, tokenHash))
}

// changeSSO runs an UPDATE that must change one shared sign-in that has not
// ended. If no row matches, it returns domain.ErrConflict.
func (s *Store) changeSSO(ctx context.Context, query string, args ...any) error {
	n, err := s.exec(ctx, query+" AND ended_at IS NULL", args...)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrConflict
	}
	return nil
}

func (s *Store) TouchSSOSession(ctx context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error {
	return s.changeSSO(ctx, `UPDATE sso_sessions
		SET last_used_at = CASE WHEN last_used_at > ? THEN last_used_at ELSE ? END
		WHERE tenant_id = ? AND id = ? AND token_hash = ?`,
		ms(lastUsed), ms(lastUsed), tenantID, id, tokenHash)
}

func (s *Store) RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error {
	return s.changeSSO(ctx, `UPDATE sso_sessions
		SET token_hash = ?, security_stamp = ?, auth_time = ?, last_used_at = ?, expires_at = ?, auth_methods = ?
		WHERE tenant_id = ? AND id = ? AND user_id = ? AND application_id = ? AND token_hash = ?`,
		x.TokenHash, x.SecurityStamp, ms(x.AuthTime), ms(x.LastUsedAt), ms(x.ExpiresAt), joinMethods(x.AuthMethods),
		x.TenantID, x.ID, x.UserID, x.ApplicationID, oldTokenHash)
}

// ssoWhere returns the condition for f on a table whose shared sign-in ID is
// in idCol. f must be valid.
func ssoWhere(f store.SSOFilter, idCol string) (string, []any) {
	switch {
	case f.ID != "":
		return " AND " + idCol + " = ?", []any{f.ID}
	case f.UserID != "":
		return " AND user_id = ?", []any{f.UserID}
	}
	return "", nil
}

func (s *Store) EndSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	where, args := ssoWhere(f, "id")
	n, err := s.exec(ctx, "UPDATE sso_sessions SET ended_at = ? WHERE tenant_id = ? AND ended_at IS NULL"+where,
		append([]any{ms(at), tenantID}, args...)...)
	return int(n), err
}

func (s *Store) RevokeSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	// Sessions not opened from a shared sign-in have an empty link.
	where, args := ssoWhere(f, "sso_session_id")
	n, err := s.exec(ctx, `UPDATE sessions SET revoked_at = ?
		WHERE tenant_id = ? AND revoked_at IS NULL AND sso_session_id <> ''`+where,
		append([]any{ms(at), tenantID}, args...)...)
	return int(n), err
}

func (s *Store) CheckSSOSession(ctx context.Context, tenantID, userID, id string) error {
	var one int
	return mapErr(s.db.QueryRowContext(ctx, s.q(`SELECT 1 FROM sso_sessions
		WHERE tenant_id = ? AND user_id = ? AND id = ? AND ended_at IS NULL`), tenantID, userID, id).Scan(&one))
}
