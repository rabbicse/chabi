// Package sqlstore implements store.Store on database/sql for PostgreSQL,
// MySQL and SQLite. It imports no driver: the binary that opens the *sql.DB registers
// one, which keeps third-party code out of the Chabi core module.
package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

const (
	DialectPostgres = "postgres"
	DialectMySQL    = "mysql"
	DialectSQLite   = "sqlite"
)

type Store struct {
	db       *sql.DB
	postgres bool
	mysql    bool
}

var _ store.Store = (*Store)(nil)

// New wraps an open database. dialect is one of the Dialect constants. A MySQL
// connection must report matched rather than changed rows (clientFoundRows in
// go-sql-driver/mysql): the store treats an update that affects no rows as a
// missing record.
func New(db *sql.DB, dialect string) (*Store, error) {
	switch dialect {
	case DialectPostgres, DialectMySQL, DialectSQLite:
		return &Store{db: db, postgres: dialect == DialectPostgres, mysql: dialect == DialectMySQL}, nil
	}
	return nil, fmt.Errorf("sqlstore: unsupported dialect %q", dialect)
}

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) Close() error                   { return s.db.Close() }

// ---- helpers ----

// q rewrites "?" placeholders to "$n" on PostgreSQL. Every value is bound;
// no user input is ever concatenated into SQL text.
func (s *Store) q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(query[i])
	}
	return b.String()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

func nullMs(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

func fromNullMs(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMs(v.Int64)
	return &t
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// listFromJSON reads a list column. It never returns nil: an empty list is
// [] whether it was stored as [], null or NULL, so a record reads back with
// the JSON (and so the entity tag) it was written with.
func listFromJSON(v string) []string {
	out := []string{}
	_ = json.Unmarshal([]byte(v), &out)
	if out == nil {
		out = []string{}
	}
	return out
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func likeContains(v string) string {
	// "!" is the escape character because MySQL, unlike the others, treats a
	// backslash inside a string literal as an escape.
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return "%" + r.Replace(strings.ToLower(v)) + "%"
}

// mapErr translates driver errors into domain errors without importing a driver.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	var st interface{ SQLState() string }
	if errors.As(err, &st) {
		switch st.SQLState() {
		case "23505":
			return domain.ErrConflict
		case "23503":
			return domain.ErrNotFound
		case "22021":
			// e.g. a NUL byte, which PostgreSQL text cannot hold.
			return domain.ErrUnstorable
		}
	}
	msg := err.Error()
	switch mysqlErrorNumber(msg) {
	case "1062": // duplicate key
		return domain.ErrConflict
	case "1452": // foreign key has no parent row
		return domain.ErrNotFound
	case "1366": // e.g. invalid UTF-8
		return domain.ErrUnstorable
	}
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"):
		return domain.ErrConflict
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return domain.ErrNotFound
	}
	return err
}

// mysqlErrorNumber returns the number at the start of a go-sql-driver/mysql
// error ("Error 1062 (23000): ..."), or "". Only the start is read: the rest
// can contain values sent by users.
func mysqlErrorNumber(msg string) string {
	rest, ok := strings.CutPrefix(msg, "Error ")
	if !ok {
		return ""
	}
	n, _, ok := strings.Cut(rest, " (")
	if !ok {
		return ""
	}
	return n
}

// maxAttempts limits how often work that MySQL rolled back to break a deadlock
// is tried again.
const maxAttempts = 5

// isDeadlock reports whether the database ended the work to break a deadlock:
// error 1213 on MySQL, SQLSTATE 40P01 on PostgreSQL.
func isDeadlock(err error) bool {
	var st interface{ SQLState() string }
	if errors.As(err, &st) && st.SQLState() == "40P01" {
		return true
	}
	return mysqlErrorNumber(err.Error()) == "1213"
}

// retryDeadlock runs fn again if the database chose it as a deadlock victim.
// The database has then rolled back all of its changes, so running it again is
// safe. fn must return the driver's error, not one from mapErr.
func retryDeadlock(ctx context.Context, fn func() error) error {
	for attempt := 1; ; attempt++ {
		err := fn()
		if err == nil || !isDeadlock(err) || attempt == maxAttempts || ctx.Err() != nil {
			return err
		}
		// A short random wait keeps the same transactions from colliding again.
		select {
		case <-time.After(time.Duration(rand.Int64N(int64(attempt) * int64(10*time.Millisecond)))):
		case <-ctx.Done():
			return err
		}
	}
}

func (s *Store) execResult(ctx context.Context, query string, args ...any) (res sql.Result, err error) {
	err = retryDeadlock(ctx, func() error {
		res, err = s.db.ExecContext(ctx, s.q(query), args...)
		return err
	})
	return res, mapErr(err)
}

func (s *Store) exec(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := s.execResult(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// execOne runs a statement that must touch exactly one row.
func (s *Store) execOne(ctx context.Context, query string, args ...any) error {
	n, err := s.exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// execCAS runs an UPDATE of one row whose WHERE clause selects it by key, as
// execOne does. A non-zero expect adds "AND updated_at = ?" to the clause, so
// that the comparison and the write are one statement. When no row matches,
// the row is looked up by key alone (in table, with keyWhere and keyArgs) to
// tell a missing record (domain.ErrNotFound) from a changed one
// (store.ErrStale).
func (s *Store) execCAS(ctx context.Context, expect time.Time, query string, args []any, table, keyWhere string, keyArgs ...any) error {
	if expect.IsZero() {
		return s.execOne(ctx, query, args...)
	}
	n, err := s.exec(ctx, query+" AND updated_at = ?", append(args, ms(expect))...)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return mapErr(s.staleOrMissing(ctx, s.db, table, keyWhere, keyArgs...))
}

// staleOrMissing is called after a conditional update matched no row. It
// returns domain.ErrNotFound if the row is gone and store.ErrStale if it is
// there, so its updated_at was not the one expected.
func (s *Store) staleOrMissing(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, table, keyWhere string, keyArgs ...any) error {
	var one int
	if err := q.QueryRowContext(ctx, s.q("SELECT 1 FROM "+table+" WHERE "+keyWhere), keyArgs...).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err // unchanged, so that a deadlock can be recognised
	}
	return store.ErrStale
}

type scanner interface{ Scan(dest ...any) error }

// list runs a COUNT plus a newest-first page query sharing one WHERE clause.
func list[T any](ctx context.Context, s *Store, cols, table, where string, args []any, p store.Page, scan func(scanner) (T, error)) ([]T, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM "+table+" WHERE "+where), args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	limit := p.Limit
	if limit <= 0 {
		limit = 1 << 30
	}
	pageWhere, pageArgs := where, append([]any{}, args...)
	if p.After != nil {
		at := ms(p.After.CreatedAt)
		pageWhere = "(" + where + ") AND (created_at < ? OR (created_at = ? AND id > ?))"
		pageArgs = append(pageArgs, at, at, p.After.ID)
	}
	query := "SELECT " + cols + " FROM " + table + " WHERE " + pageWhere + " ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?"
	rows, err := s.db.QueryContext(ctx, s.q(query), append(pageArgs, limit, p.Offset)...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// ---- tenants ----

func mfaRequiredOrOff(v string) string {
	if v == "" {
		return domain.MFARequiredOff
	}
	return v
}

func signUpOrOpen(v string) string {
	if v == "" {
		return domain.SignUpOpen
	}
	return v
}

// joinMethods stores a session's sign-in methods as one string, joined with
// single spaces; scans read them back with strings.Fields.
func joinMethods(m []string) string { return strings.Join(m, " ") }

const tenantCols = "id, slug, name, status, created_at, updated_at, sso_application_id, mfa_remember_days, mfa_required, password_min_length, max_failed_logins, lockout_seconds, sign_up"

func scanTenant(r scanner) (*domain.Tenant, error) {
	var t domain.Tenant
	var c, u int64
	if err := r.Scan(&t.ID, &t.Slug, &t.Name, &t.Status, &c, &u, &t.SSOApplicationID, &t.MFARememberDays,
		&t.MFARequired, &t.PasswordMinLength, &t.MaxFailedLogins, &t.LockoutSeconds, &t.SignUp); err != nil {
		return nil, mapErr(err)
	}
	t.CreatedAt, t.UpdatedAt = fromMs(c), fromMs(u)
	if t.SignUp == "" {
		t.SignUp = domain.SignUpOpen
	}
	if t.MFARequired == "" {
		t.MFARequired = domain.MFARequiredOff
	}
	return &t, nil
}

func (s *Store) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	_, err := s.exec(ctx, "INSERT INTO tenants ("+tenantCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
		t.ID, t.Slug, t.Name, t.Status, ms(t.CreatedAt), ms(t.UpdatedAt), t.SSOApplicationID, t.MFARememberDays,
		mfaRequiredOrOff(t.MFARequired), t.PasswordMinLength, t.MaxFailedLogins, t.LockoutSeconds, signUpOrOpen(t.SignUp))
	return err
}

func (s *Store) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	return scanTenant(s.db.QueryRowContext(ctx, s.q("SELECT "+tenantCols+" FROM tenants WHERE id = ?"), id))
}

func (s *Store) ListTenants(ctx context.Context, p store.Page) ([]*domain.Tenant, int, error) {
	return list(ctx, s, tenantCols, "tenants", "1 = 1", nil, p, scanTenant)
}

func (s *Store) UpdateTenant(ctx context.Context, t *domain.Tenant, expect time.Time) error {
	return s.execCAS(ctx, expect, "UPDATE tenants SET slug = ?, name = ?, status = ?, mfa_remember_days = ?, mfa_required = ?, password_min_length = ?, max_failed_logins = ?, lockout_seconds = ?, sign_up = ?, updated_at = ? WHERE id = ?",
		[]any{t.Slug, t.Name, t.Status, t.MFARememberDays, mfaRequiredOrOff(t.MFARequired), t.PasswordMinLength, t.MaxFailedLogins, t.LockoutSeconds, signUpOrOpen(t.SignUp), ms(t.UpdatedAt), t.ID}, "tenants", "id = ?", t.ID)
}

func (s *Store) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error {
	return s.execOne(ctx, "UPDATE tenants SET sso_application_id = ?, updated_at = ? WHERE id = ?",
		applicationID, ms(at), tenantID)
}

// ---- applications ----

const appCols = "id, tenant_id, name, type, client_id, client_secret_hash, redirect_uris, allowed_origins, access_token_ttl, refresh_token_ttl, status, created_at, updated_at, sso_enabled, webauthn_rp_id, webauthn_origins, track_devices, require_dpop, token_fields"

func scanApp(r scanner) (*domain.Application, error) {
	var a domain.Application
	var redirects, origins, tokenFields string
	var rpOrigins sql.NullString
	var c, u int64
	if err := r.Scan(&a.ID, &a.TenantID, &a.Name, &a.Type, &a.ClientID, &a.ClientSecretHash, &redirects, &origins,
		&a.AccessTokenTTL, &a.RefreshTokenTTL, &a.Status, &c, &u, &a.SSOEnabled, &a.WebAuthnRPID, &rpOrigins, &a.TrackDevices, &a.RequireDPoP, &tokenFields); err != nil {
		return nil, mapErr(err)
	}
	// webauthn_origins is NULL when there are none (webAuthnOriginsJSON);
	// it reads as [], the form the service writes.
	a.RedirectURIs, a.AllowedOrigins = listFromJSON(redirects), listFromJSON(origins)
	a.WebAuthnOrigins, a.TokenFields = listFromJSON(rpOrigins.String), listFromJSON(tokenFields)
	a.CreatedAt, a.UpdatedAt = fromMs(c), fromMs(u)
	return &a, nil
}

func (s *Store) CreateApplication(ctx context.Context, a *domain.Application) error {
	_, err := s.exec(ctx, "INSERT INTO applications ("+appCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		a.ID, a.TenantID, a.Name, a.Type, a.ClientID, a.ClientSecretHash, toJSON(a.RedirectURIs), toJSON(a.AllowedOrigins),
		a.AccessTokenTTL, a.RefreshTokenTTL, a.Status, ms(a.CreatedAt), ms(a.UpdatedAt), a.SSOEnabled,
		a.WebAuthnRPID, webAuthnOriginsJSON(a.WebAuthnOrigins), a.TrackDevices, a.RequireDPoP, listToJSON(a.TokenFields))
	return err
}

func (s *Store) GetApplication(ctx context.Context, tenantID, id string) (*domain.Application, error) {
	return scanApp(s.db.QueryRowContext(ctx, s.q("SELECT "+appCols+" FROM applications WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	return scanApp(s.db.QueryRowContext(ctx, s.q("SELECT "+appCols+" FROM applications WHERE client_id = ?"), clientID))
}

func (s *Store) ListApplications(ctx context.Context, tenantID string, p store.Page) ([]*domain.Application, int, error) {
	return list(ctx, s, appCols, "applications", "tenant_id = ?", []any{tenantID}, p, scanApp)
}

func (s *Store) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	return s.execCAS(ctx, expect, `UPDATE applications SET name = ?, type = ?, client_secret_hash = ?, redirect_uris = ?, allowed_origins = ?,
		access_token_ttl = ?, refresh_token_ttl = ?, status = ?, track_devices = ?, require_dpop = ?, updated_at = ?,
		webauthn_rp_id = ?, webauthn_origins = ?, token_fields = ? WHERE tenant_id = ? AND id = ?`,
		[]any{a.Name, a.Type, a.ClientSecretHash, toJSON(a.RedirectURIs), toJSON(a.AllowedOrigins),
			a.AccessTokenTTL, a.RefreshTokenTTL, a.Status, a.TrackDevices, a.RequireDPoP, ms(a.UpdatedAt),
			a.WebAuthnRPID, webAuthnOriginsJSON(a.WebAuthnOrigins), listToJSON(a.TokenFields), a.TenantID, a.ID},
		"applications", "tenant_id = ? AND id = ?", a.TenantID, a.ID)
}

func (s *Store) SetApplicationSSO(ctx context.Context, tenantID, id string, enabled bool, at time.Time) error {
	return s.execOne(ctx, "UPDATE applications SET sso_enabled = ?, updated_at = ? WHERE tenant_id = ? AND id = ?",
		enabled, ms(at), tenantID, id)
}

func (s *Store) DeleteApplication(ctx context.Context, tenantID, id string) error {
	return s.execOne(ctx, "DELETE FROM applications WHERE tenant_id = ? AND id = ?", tenantID, id)
}

func (s *Store) ListAllowedOrigins(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT allowed_origins FROM applications WHERE status = ?"), domain.StatusActive)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		for _, o := range listFromJSON(raw) {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	return out, rows.Err()
}

// ---- users ----

const userCols = "id, tenant_id, email, name, password_hash, status, email_verified, failed_logins, locked_until, last_login_at, created_at, updated_at, fields"

func scanUser(r scanner) (*domain.User, error) {
	var u domain.User
	var locked, last sql.NullInt64
	var values sql.NullString
	var c, up int64
	if err := r.Scan(&u.ID, &u.TenantID, &u.Email, &u.Name, &u.PasswordHash, &u.Status, &u.EmailVerified,
		&u.FailedLogins, &locked, &last, &c, &up, &values); err != nil {
		return nil, mapErr(err)
	}
	u.LockedUntil, u.LastLoginAt = fromNullMs(locked), fromNullMs(last)
	u.CreatedAt, u.UpdatedAt = fromMs(c), fromMs(up)
	var err error
	if u.Fields, err = valuesFromJSON("users.fields of user "+u.ID, values); err != nil {
		return nil, err
	}
	return &u, nil
}

const insertUser = "INSERT INTO users (" + userCols + ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"

// userArgs are the arguments of insertUser. values is u.Fields as JSON.
func userArgs(u *domain.User, values string) []any {
	return []any{u.ID, u.TenantID, u.Email, u.Name, u.PasswordHash, u.Status, u.EmailVerified, u.FailedLogins,
		nullMs(u.LockedUntil), nullMs(u.LastLoginAt), ms(u.CreatedAt), ms(u.UpdatedAt), values}
}

func (s *Store) CreateUser(ctx context.Context, u *domain.User) error {
	values, err := valuesToJSON(u.Fields)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, insertUser, userArgs(u, values)...)
	return err
}

func (s *Store) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, s.q("SELECT "+userCols+" FROM users WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) GetUserByEmail(ctx context.Context, tenantID, email string) (*domain.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, s.q("SELECT "+userCols+" FROM users WHERE tenant_id = ? AND email = ?"), tenantID, email))
}

func (s *Store) ListUsers(ctx context.Context, tenantID string, f store.UserFilter, p store.Page) ([]*domain.User, int, error) {
	where, args := "tenant_id = ?", []any{tenantID}
	if f.Email != "" {
		where += ` AND email LIKE ? ESCAPE '!'`
		args = append(args, likeContains(f.Email))
	}
	if f.Status != "" {
		where += " AND status = ?"
		args = append(args, f.Status)
	}
	return list(ctx, s, userCols, "users", where, args, p, scanUser)
}

func (s *Store) UpdateUser(ctx context.Context, u *domain.User, expect time.Time) error {
	values, err := valuesToJSON(u.Fields)
	if err != nil {
		return err
	}
	return s.execCAS(ctx, expect, `UPDATE users SET email = ?, name = ?, password_hash = ?, status = ?, email_verified = ?, updated_at = ?, fields = ?
		WHERE tenant_id = ? AND id = ?`,
		[]any{u.Email, u.Name, u.PasswordHash, u.Status, u.EmailVerified, ms(u.UpdatedAt), values, u.TenantID, u.ID},
		"users", "tenant_id = ? AND id = ?", u.TenantID, u.ID)
}

func (s *Store) DeleteUser(ctx context.Context, tenantID, id string) error {
	return s.execOne(ctx, "DELETE FROM users WHERE tenant_id = ? AND id = ?", tenantID, id)
}

func (s *Store) IncrementFailedLogins(ctx context.Context, tenantID, userID string) (int, error) {
	if s.mysql {
		// MySQL has no RETURNING. LAST_INSERT_ID(expr) sends back the value
		// this update wrote, so concurrent failures each get their own count.
		res, err := s.execResult(ctx,
			"UPDATE users SET failed_logins = LAST_INSERT_ID(failed_logins + 1) WHERE tenant_id = ? AND id = ?", tenantID, userID)
		if err != nil {
			return 0, err
		}
		if rows, err := res.RowsAffected(); err != nil {
			return 0, err
		} else if rows == 0 {
			return 0, domain.ErrNotFound
		}
		n, err := res.LastInsertId()
		return int(n), err
	}
	var n int
	err := s.db.QueryRowContext(ctx,
		s.q("UPDATE users SET failed_logins = failed_logins + 1 WHERE tenant_id = ? AND id = ? RETURNING failed_logins"),
		tenantID, userID).Scan(&n)
	return n, mapErr(err)
}

func (s *Store) LockUser(ctx context.Context, tenantID, userID string, until time.Time) error {
	return s.execOne(ctx, "UPDATE users SET locked_until = ? WHERE tenant_id = ? AND id = ?", ms(until), tenantID, userID)
}

func (s *Store) ClearLoginFailures(ctx context.Context, tenantID, userID string, lastLogin *time.Time) error {
	if lastLogin == nil {
		return s.execOne(ctx, "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE tenant_id = ? AND id = ?", tenantID, userID)
	}
	return s.execOne(ctx, "UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE tenant_id = ? AND id = ?",
		ms(*lastLogin), tenantID, userID)
}

func (s *Store) RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error {
	return s.execOne(ctx, "UPDATE users SET last_login_at = ? WHERE tenant_id = ? AND id = ?", ms(at), tenantID, userID)
}

// ---- permissions & roles ----

const permCols = "id, tenant_id, name, description, created_at"

func scanPerm(r scanner) (*domain.Permission, error) {
	var p domain.Permission
	var c int64
	if err := r.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &c); err != nil {
		return nil, mapErr(err)
	}
	p.CreatedAt = fromMs(c)
	return &p, nil
}

func (s *Store) CreatePermission(ctx context.Context, p *domain.Permission) error {
	_, err := s.exec(ctx, "INSERT INTO permissions ("+permCols+") VALUES (?,?,?,?,?)",
		p.ID, p.TenantID, p.Name, p.Description, ms(p.CreatedAt))
	return err
}

func (s *Store) ListPermissions(ctx context.Context, tenantID string, p store.Page) ([]*domain.Permission, int, error) {
	return list(ctx, s, permCols, "permissions", "tenant_id = ?", []any{tenantID}, p, scanPerm)
}

func (s *Store) DeletePermission(ctx context.Context, tenantID, id string) error {
	return s.execOne(ctx, "DELETE FROM permissions WHERE tenant_id = ? AND id = ?", tenantID, id)
}

const roleCols = "id, tenant_id, name, description, created_at, updated_at"

func scanRole(r scanner) (*domain.Role, error) {
	var x domain.Role
	var c, u int64
	if err := r.Scan(&x.ID, &x.TenantID, &x.Name, &x.Description, &c, &u); err != nil {
		return nil, mapErr(err)
	}
	x.Permissions = []string{}
	x.CreatedAt, x.UpdatedAt = fromMs(c), fromMs(u)
	return &x, nil
}

// loadPermissions fills Role.Permissions for a batch of roles in one query.
func (s *Store) loadPermissions(ctx context.Context, roles []*domain.Role) error {
	if len(roles) == 0 {
		return nil
	}
	byID := make(map[string]*domain.Role, len(roles))
	args := make([]any, 0, len(roles))
	for _, r := range roles {
		byID[r.ID] = r
		args = append(args, r.ID)
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT rp.role_id, p.name FROM role_permissions rp
		JOIN permissions p ON p.id = rp.permission_id WHERE rp.role_id IN (`+placeholders(len(roles))+`) ORDER BY p.name`), args...)
	if err != nil {
		return mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var roleID, name string
		if err := rows.Scan(&roleID, &name); err != nil {
			return err
		}
		byID[roleID].Permissions = append(byID[roleID].Permissions, name)
	}
	return rows.Err()
}

func (s *Store) CreateRole(ctx context.Context, r *domain.Role) error {
	_, err := s.exec(ctx, "INSERT INTO roles ("+roleCols+") VALUES (?,?,?,?,?,?)",
		r.ID, r.TenantID, r.Name, r.Description, ms(r.CreatedAt), ms(r.UpdatedAt))
	return err
}

func (s *Store) GetRole(ctx context.Context, tenantID, id string) (*domain.Role, error) {
	r, err := scanRole(s.db.QueryRowContext(ctx, s.q("SELECT "+roleCols+" FROM roles WHERE tenant_id = ? AND id = ?"), tenantID, id))
	if err != nil {
		return nil, err
	}
	return r, s.loadPermissions(ctx, []*domain.Role{r})
}

func (s *Store) ListRoles(ctx context.Context, tenantID string, p store.Page) ([]*domain.Role, int, error) {
	roles, total, err := list(ctx, s, roleCols, "roles", "tenant_id = ?", []any{tenantID}, p, scanRole)
	if err != nil {
		return nil, 0, err
	}
	return roles, total, s.loadPermissions(ctx, roles)
}

func (s *Store) UpdateRole(ctx context.Context, r *domain.Role, expect time.Time) error {
	return s.execCAS(ctx, expect, "UPDATE roles SET name = ?, description = ?, updated_at = ? WHERE tenant_id = ? AND id = ?",
		[]any{r.Name, r.Description, ms(r.UpdatedAt), r.TenantID, r.ID}, "roles", "tenant_id = ? AND id = ?", r.TenantID, r.ID)
}

func (s *Store) DeleteRole(ctx context.Context, tenantID, id string) error {
	return s.execOne(ctx, "DELETE FROM roles WHERE tenant_id = ? AND id = ?", tenantID, id)
}

func (s *Store) SetRolePermissions(ctx context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	uniq := map[string]bool{}
	for _, n := range names {
		uniq[n] = true
	}
	names = names[:0:0]
	for n := range uniq {
		names = append(names, n)
	}
	sort.Strings(names)
	return mapErr(retryDeadlock(ctx, func() error { return s.setRolePermissions(ctx, tenantID, roleID, names, at, expect) }))
}

// setRolePermissions makes one attempt, in one transaction. It returns driver
// errors unchanged so that its caller can recognise a deadlock.
func (s *Store) setRolePermissions(ctx context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Updating the role first locks its row until the end of the
	// transaction, so a second writer that expects the same updated_at waits
	// and then matches nothing.
	update, args := "UPDATE roles SET updated_at = ? WHERE tenant_id = ? AND id = ?", []any{ms(at), tenantID, roleID}
	if !expect.IsZero() {
		update, args = update+" AND updated_at = ?", append(args, ms(expect))
	}
	res, err := tx.ExecContext(ctx, s.q(update), args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if expect.IsZero() {
			return domain.ErrNotFound
		}
		return s.staleOrMissing(ctx, tx, "roles", "tenant_id = ? AND id = ?", tenantID, roleID)
	}
	var ids []string
	if len(names) > 0 {
		args := []any{tenantID}
		for _, n := range names {
			args = append(args, n)
		}
		rows, err := tx.QueryContext(ctx, s.q("SELECT id FROM permissions WHERE tenant_id = ? AND name IN ("+placeholders(len(names))+")"), args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(ids) != len(names) {
			return domain.ErrNotFound
		}
	}
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM role_permissions WHERE role_id = ?"), roleID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, s.q("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)"), roleID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AssignRole(ctx context.Context, tenantID, userID, roleID string, at time.Time) error {
	// Both sides must belong to the tenant; this is what stops a role from
	// one tenant being attached to a user of another.
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT
		(SELECT COUNT(*) FROM users WHERE tenant_id = ? AND id = ?) +
		(SELECT COUNT(*) FROM roles WHERE tenant_id = ? AND id = ?)`), tenantID, userID, tenantID, roleID).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n != 2 {
		return domain.ErrNotFound
	}
	_, err := s.exec(ctx, "INSERT INTO user_roles (user_id, role_id, created_at) VALUES (?, ?, ?)", userID, roleID, ms(at))
	if errors.Is(err, domain.ErrConflict) {
		return nil // already assigned
	}
	return err
}

func (s *Store) UnassignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return s.execOne(ctx, `DELETE FROM user_roles WHERE user_id = ? AND role_id = ?
		AND user_id IN (SELECT id FROM users WHERE tenant_id = ?)`, userID, roleID, tenantID)
}

func (s *Store) ListUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.Role, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT r.id, r.tenant_id, r.name, r.description, r.created_at, r.updated_at
		FROM roles r JOIN user_roles ur ON ur.role_id = r.id
		WHERE r.tenant_id = ? AND ur.user_id = ? ORDER BY r.name`), tenantID, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	roles := []*domain.Role{}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return roles, s.loadPermissions(ctx, roles)
}

func (s *Store) AssignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string, at time.Time) error {
	// As in AssignRole, both sides must belong to the tenant.
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT
		(SELECT COUNT(*) FROM applications WHERE tenant_id = ? AND id = ?) +
		(SELECT COUNT(*) FROM roles WHERE tenant_id = ? AND id = ?)`), tenantID, applicationID, tenantID, roleID).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n != 2 {
		return domain.ErrNotFound
	}
	_, err := s.exec(ctx, "INSERT INTO application_roles (application_id, role_id, created_at) VALUES (?, ?, ?)", applicationID, roleID, ms(at))
	if errors.Is(err, domain.ErrConflict) {
		return nil // already assigned
	}
	return err
}

func (s *Store) UnassignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string) error {
	return s.execOne(ctx, `DELETE FROM application_roles WHERE application_id = ? AND role_id = ?
		AND application_id IN (SELECT id FROM applications WHERE tenant_id = ?)`, applicationID, roleID, tenantID)
}

func (s *Store) ListApplicationRoles(ctx context.Context, tenantID, applicationID string) ([]*domain.Role, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT r.id, r.tenant_id, r.name, r.description, r.created_at, r.updated_at
		FROM roles r JOIN application_roles ar ON ar.role_id = r.id
		WHERE r.tenant_id = ? AND ar.application_id = ? ORDER BY r.name`), tenantID, applicationID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	roles := []*domain.Role{}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return roles, s.loadPermissions(ctx, roles)
}

// ---- sessions ----

const sessionCols = "id, tenant_id, user_id, application_id, ip, user_agent, created_at, last_used_at, expires_at, revoked_at, sso_session_id, auth_time, device_id, auth_methods"

func scanSession(r scanner) (*domain.Session, error) {
	var x domain.Session
	var c, l, e int64
	var rev, authTime sql.NullInt64
	var methods string
	if err := r.Scan(&x.ID, &x.TenantID, &x.UserID, &x.ApplicationID, &x.IP, &x.UserAgent, &c, &l, &e, &rev,
		&x.SSOSessionID, &authTime, &x.DeviceID, &methods); err != nil {
		return nil, mapErr(err)
	}
	x.CreatedAt, x.LastUsedAt, x.ExpiresAt, x.RevokedAt = fromMs(c), fromMs(l), fromMs(e), fromNullMs(rev)
	x.AuthMethods = strings.Fields(methods)
	x.AuthTime = x.CreatedAt
	if authTime.Valid {
		x.AuthTime = fromMs(authTime.Int64)
	}
	return &x, nil
}

func (s *Store) CreateSession(ctx context.Context, x *domain.Session) error {
	var authTime sql.NullInt64
	if !x.AuthTime.IsZero() {
		authTime = nullMs(&x.AuthTime)
	}
	if x.DeviceID != "" {
		// Checking first saves an insert that would be undone.
		if err := s.deviceExists(ctx, x.TenantID, x.UserID, x.DeviceID); err != nil {
			return err
		}
	}
	_, err := s.exec(ctx, "INSERT INTO sessions ("+sessionCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		x.ID, x.TenantID, x.UserID, x.ApplicationID, x.IP, x.UserAgent, ms(x.CreatedAt), ms(x.LastUsedAt), ms(x.ExpiresAt), nullMs(x.RevokedAt),
		x.SSOSessionID, authTime, x.DeviceID, joinMethods(x.AuthMethods))
	if err != nil || x.DeviceID == "" {
		return err
	}
	return s.checkSessionDevice(ctx, x)
}

func (s *Store) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return scanSession(s.db.QueryRowContext(ctx, s.q("SELECT "+sessionCols+" FROM sessions WHERE id = ?"), id))
}

func (s *Store) ListSessions(ctx context.Context, tenantID string, f store.SessionFilter, p store.Page) ([]*domain.Session, int, error) {
	where, args := "tenant_id = ?", []any{tenantID}
	if f.UserID != "" {
		where += " AND user_id = ?"
		args = append(args, f.UserID)
	}
	if f.ActiveOnly {
		where += " AND revoked_at IS NULL AND expires_at > ?"
		args = append(args, ms(f.Now))
	}
	return list(ctx, s, sessionCols, "sessions", where, args, p, scanSession)
}

func (s *Store) TouchSession(ctx context.Context, id string, lastUsed, expires time.Time) error {
	return s.execOne(ctx, "UPDATE sessions SET last_used_at = ?, expires_at = ? WHERE id = ?", ms(lastUsed), ms(expires), id)
}

func (s *Store) RevokeSession(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", ms(at), id)
}

func (s *Store) RevokeUserSessions(ctx context.Context, tenantID, userID, except string, at time.Time) (int, error) {
	n, err := s.exec(ctx, "UPDATE sessions SET revoked_at = ? WHERE tenant_id = ? AND user_id = ? AND id <> ? AND revoked_at IS NULL",
		ms(at), tenantID, userID, except)
	return int(n), err
}

func (s *Store) DetachSession(ctx context.Context, tenantID, userID, id, ssoSessionID string, now time.Time) error {
	if ssoSessionID == "" {
		return domain.ErrConflict
	}
	err := s.execOne(ctx, `UPDATE sessions SET sso_session_id = '' WHERE tenant_id = ? AND user_id = ? AND id = ?
		AND sso_session_id = ? AND revoked_at IS NULL AND expires_at > ?`, tenantID, userID, id, ssoSessionID, ms(now))
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrConflict
	}
	return err
}

// ---- tokens ----

const refreshCols = "id, session_id, token_hash, created_at, expires_at, used_at, dpop_jkt"

func scanRefresh(r scanner) (*domain.RefreshToken, error) {
	var t domain.RefreshToken
	var c, e int64
	var used sql.NullInt64
	if err := r.Scan(&t.ID, &t.SessionID, &t.TokenHash, &c, &e, &used, &t.DPoPJKT); err != nil {
		return nil, mapErr(err)
	}
	t.CreatedAt, t.ExpiresAt, t.UsedAt = fromMs(c), fromMs(e), fromNullMs(used)
	return &t, nil
}

func (s *Store) CreateRefreshToken(ctx context.Context, t *domain.RefreshToken) error {
	_, err := s.exec(ctx, "INSERT INTO refresh_tokens ("+refreshCols+") VALUES (?,?,?,?,?,?,?)",
		t.ID, t.SessionID, t.TokenHash, ms(t.CreatedAt), ms(t.ExpiresAt), nullMs(t.UsedAt), t.DPoPJKT)
	return err
}

func (s *Store) GetRefreshTokenByHash(ctx context.Context, hash string) (*domain.RefreshToken, error) {
	return scanRefresh(s.db.QueryRowContext(ctx, s.q("SELECT "+refreshCols+" FROM refresh_tokens WHERE token_hash = ?"), hash))
}

func (s *Store) ConsumeRefreshToken(ctx context.Context, hash string, at time.Time) (*domain.RefreshToken, bool, error) {
	// The conditional UPDATE is the atomic step: of any number of concurrent
	// callers presenting the same token, exactly one sees a row change.
	n, err := s.exec(ctx, "UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL", ms(at), hash)
	if err != nil {
		return nil, false, err
	}
	t, err := s.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		return nil, false, err
	}
	return t, n == 0, nil
}

func (s *Store) CreateVerificationToken(ctx context.Context, t *domain.VerificationToken) error {
	_, err := s.exec(ctx, `INSERT INTO verification_tokens (id, tenant_id, user_id, purpose, token_hash, created_at, expires_at, used_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		t.ID, t.TenantID, t.UserID, t.Purpose, t.TokenHash, ms(t.CreatedAt), ms(t.ExpiresAt), nullMs(t.UsedAt))
	return err
}

func (s *Store) ConsumeVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	if err := s.execOne(ctx, `UPDATE verification_tokens SET used_at = ?
		WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?`, ms(at), hash, purpose, ms(at)); err != nil {
		return nil, err
	}
	var t domain.VerificationToken
	var c, e int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, user_id, purpose, token_hash, created_at, expires_at, used_at
		FROM verification_tokens WHERE token_hash = ?`), hash).
		Scan(&t.ID, &t.TenantID, &t.UserID, &t.Purpose, &t.TokenHash, &c, &e, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	t.CreatedAt, t.ExpiresAt, t.UsedAt = fromMs(c), fromMs(e), fromNullMs(used)
	return &t, nil
}

func (s *Store) GetVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	var t domain.VerificationToken
	var c, e int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, user_id, purpose, token_hash, created_at, expires_at, used_at
		FROM verification_tokens WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?`), hash, purpose, ms(at)).
		Scan(&t.ID, &t.TenantID, &t.UserID, &t.Purpose, &t.TokenHash, &c, &e, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	t.CreatedAt, t.ExpiresAt, t.UsedAt = fromMs(c), fromMs(e), fromNullMs(used)
	return &t, nil
}

const codeCols = "id, code_hash, tenant_id, application_id, user_id, session_id, redirect_uri, code_challenge, scope, nonce, created_at, expires_at, used_at"

func (s *Store) CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error {
	_, err := s.exec(ctx, "INSERT INTO authorization_codes ("+codeCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
		c.ID, c.CodeHash, c.TenantID, c.ApplicationID, c.UserID, c.SessionID, c.RedirectURI, c.CodeChallenge, c.Scope, c.Nonce,
		ms(c.CreatedAt), ms(c.ExpiresAt), nullMs(c.UsedAt))
	return err
}

func (s *Store) GetAuthorizationCode(ctx context.Context, hash string) (*domain.AuthorizationCode, error) {
	var c domain.AuthorizationCode
	var created, expires int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, s.q("SELECT "+codeCols+" FROM authorization_codes WHERE code_hash = ?"), hash).
		Scan(&c.ID, &c.CodeHash, &c.TenantID, &c.ApplicationID, &c.UserID, &c.SessionID, &c.RedirectURI, &c.CodeChallenge, &c.Scope, &c.Nonce,
			&created, &expires, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	c.CreatedAt, c.ExpiresAt, c.UsedAt = fromMs(created), fromMs(expires), fromNullMs(used)
	return &c, nil
}

func (s *Store) ConsumeAuthorizationCode(ctx context.Context, hash string, at time.Time) (*domain.AuthorizationCode, bool, error) {
	// As with refresh tokens, the conditional UPDATE picks exactly one winner.
	n, err := s.exec(ctx, "UPDATE authorization_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL", ms(at), hash)
	if err != nil {
		return nil, false, err
	}
	c, err := s.GetAuthorizationCode(ctx, hash)
	if err != nil {
		return nil, false, err
	}
	return c, n == 0, nil
}

func (s *Store) CreateLegacyCredential(ctx context.Context, c *domain.LegacyCredential) error {
	// The sub-select makes the insert a no-op unless the user is in the tenant.
	n, err := s.exec(ctx, `INSERT INTO legacy_credentials (user_id, tenant_id, username, salt, verifier, created_at)
		SELECT id, tenant_id, ?, ?, ?, ? FROM users WHERE tenant_id = ? AND id = ?`,
		c.Username, base64.RawURLEncoding.EncodeToString(c.Salt), base64.RawURLEncoding.EncodeToString(c.Verifier),
		ms(c.CreatedAt), c.TenantID, c.UserID)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) GetLegacyCredential(ctx context.Context, tenantID, username string) (*domain.LegacyCredential, error) {
	var c domain.LegacyCredential
	var salt, verifier string
	var created int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT user_id, tenant_id, username, salt, verifier, created_at
		FROM legacy_credentials WHERE tenant_id = ? AND username = ?`), tenantID, username).
		Scan(&c.UserID, &c.TenantID, &c.Username, &salt, &verifier, &created)
	if err != nil {
		return nil, mapErr(err)
	}
	c.Salt, _ = base64.RawURLEncoding.DecodeString(salt)
	c.Verifier, _ = base64.RawURLEncoding.DecodeString(verifier)
	c.CreatedAt = fromMs(created)
	return &c, nil
}

// ---- multi-factor authentication ----

func (s *Store) CreateMFA(ctx context.Context, m *domain.MFA) error {
	// As above, this inserts nothing unless the user is in the tenant.
	n, err := s.exec(ctx, `INSERT INTO user_mfa (user_id, tenant_id, id, version, totp_secret, last_step, recovery_hashes,
		failures, locked_until, created_at, confirmed_at)
		SELECT id, tenant_id, ?, 1, ?, ?, ?, ?, ?, ?, ? FROM users WHERE tenant_id = ? AND id = ?`,
		m.ID, m.TOTPSecret, m.LastStep, toJSON(m.RecoveryHashes), m.Failures, nullMs(m.LockedUntil),
		ms(m.CreatedAt), nullMs(m.ConfirmedAt), m.TenantID, m.UserID)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	var m domain.MFA
	var hashes string
	var created int64
	var locked, confirmed sql.NullInt64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, user_id, tenant_id, version, totp_secret, last_step, recovery_hashes,
		failures, locked_until, tokens_spent_through, created_at, confirmed_at
		FROM user_mfa WHERE tenant_id = ? AND user_id = ?`), tenantID, userID).
		Scan(&m.ID, &m.UserID, &m.TenantID, &m.Version, &m.TOTPSecret, &m.LastStep, &hashes,
			&m.Failures, &locked, &m.TokensSpentThrough, &created, &confirmed)
	if err != nil {
		return nil, mapErr(err)
	}
	m.RecoveryHashes, m.LockedUntil = listFromJSON(hashes), fromNullMs(locked)
	m.CreatedAt, m.ConfirmedAt = fromMs(created), fromNullMs(confirmed)
	return &m, nil
}

// changeMFA adds a WHERE clause to the statement so that it changes only the
// exact record that was read. If no row matches, the record has changed or is
// gone.
func (s *Store) changeMFA(ctx context.Context, query string, m *domain.MFA, args ...any) error {
	n, err := s.exec(ctx, query+" WHERE user_id = ? AND tenant_id = ? AND id = ? AND version = ?",
		append(args, m.UserID, m.TenantID, m.ID, m.Version)...)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrConflict
	}
	return nil
}

func (s *Store) UpdateMFA(ctx context.Context, m *domain.MFA) error {
	return s.changeMFA(ctx, `UPDATE user_mfa SET last_step = ?, recovery_hashes = ?, failures = ?, locked_until = ?,
		tokens_spent_through = ?, confirmed_at = ?, version = version + 1`, m,
		m.LastStep, toJSON(m.RecoveryHashes), m.Failures, nullMs(m.LockedUntil), m.TokensSpentThrough, nullMs(m.ConfirmedAt))
}

func (s *Store) DeleteMFA(ctx context.Context, m *domain.MFA) error {
	return s.changeMFA(ctx, "DELETE FROM user_mfa", m)
}

// ---- audit & maintenance ----

const auditCols = "id, tenant_id, type, actor_type, actor_id, target_id, ip, user_agent, request_id, metadata, created_at"

func scanAudit(r scanner) (*domain.AuditEvent, error) {
	var e domain.AuditEvent
	var meta string
	var c int64
	if err := r.Scan(&e.ID, &e.TenantID, &e.Type, &e.ActorType, &e.ActorID, &e.TargetID, &e.IP, &e.UserAgent, &e.RequestID, &meta, &c); err != nil {
		return nil, mapErr(err)
	}
	if meta != "" && meta != "null" {
		_ = json.Unmarshal([]byte(meta), &e.Metadata)
	}
	e.CreatedAt = fromMs(c)
	return &e, nil
}

func (s *Store) AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error {
	_, err := s.exec(ctx, "INSERT INTO audit_events ("+auditCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		e.ID, e.TenantID, e.Type, e.ActorType, e.ActorID, e.TargetID, e.IP, e.UserAgent, e.RequestID, toJSON(e.Metadata), ms(e.CreatedAt))
	return err
}

// auditWhere is the condition that both reads of the audit trail share.
func auditWhere(tenantID string, f store.AuditFilter) (string, []any) {
	where, args := "tenant_id = ?", []any{tenantID}
	if f.Type != "" {
		where += " AND type = ?"
		args = append(args, f.Type)
	}
	if f.ActorID != "" {
		where += " AND actor_id = ?"
		args = append(args, f.ActorID)
	}
	if !f.From.IsZero() {
		where += " AND created_at >= ?"
		args = append(args, ms(f.From))
	}
	if !f.Until.IsZero() {
		where += " AND created_at < ?"
		args = append(args, ms(f.Until))
	}
	return where, args
}

func (s *Store) ListAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, p store.Page) ([]*domain.AuditEvent, int, error) {
	where, args := auditWhere(tenantID, f)
	return list(ctx, s, auditCols, "audit_events", where, args, p, scanAudit)
}

func (s *Store) ExportAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, after *store.Cursor, limit int) ([]*domain.AuditEvent, error) {
	if after != nil && after.CreatedAt.After(f.From) {
		// The OR below gives an index no lower bound; this does, so a poll near
		// the end of a large trail does not read it from the start.
		f.From = after.CreatedAt
	}
	where, args := auditWhere(tenantID, f)
	if after != nil {
		at := ms(after.CreatedAt)
		where += " AND (created_at > ? OR (created_at = ? AND id < ?))"
		args = append(args, at, at, after.ID)
	}
	if limit <= 0 {
		limit = 1 << 30
	}
	query := "SELECT " + auditCols + " FROM audit_events WHERE " + where + " ORDER BY created_at ASC, id DESC LIMIT ?"
	rows, err := s.db.QueryContext(ctx, s.q(query), append(args, limit)...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.AuditEvent{}
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	total := int64(0)
	for _, table := range []string{"refresh_tokens", "verification_tokens", "authorization_codes", "sessions"} {
		n, err := s.exec(ctx, "DELETE FROM "+table+" WHERE expires_at < ?", ms(before))
		if err != nil {
			return int(total), err
		}
		total += n
	}
	// Sessions go first, so one call also deletes a shared sign-in whose last
	// session has just expired. One that any session still links to, even a
	// revoked one, is kept: the link is how a session finds that it has
	// ended. A renewal that commits first moves expires_at, and the DELETE
	// checks the row again once the renewal's lock is released.
	n, err := s.exec(ctx, `DELETE FROM sso_sessions WHERE expires_at < ?
		AND NOT EXISTS (SELECT 1 FROM sessions WHERE sessions.sso_session_id = sso_sessions.id)`, ms(before))
	total += n
	if err != nil {
		return int(total), err
	}
	// OPAQUE logins go whether or not they were used.
	n, err = s.exec(ctx, "DELETE FROM opaque_logins WHERE expires_at < ?", ms(before))
	total += n
	if err != nil {
		return int(total), err
	}
	// So do WebAuthn challenges.
	n, err = s.exec(ctx, "DELETE FROM webauthn_challenges WHERE expires_at < ?", ms(before))
	total += n
	if err != nil {
		return int(total), err
	}
	// And social logins, used or not.
	n, err = s.exec(ctx, "DELETE FROM external_logins WHERE expires_at < ?", ms(before))
	total += n
	if err != nil {
		return int(total), err
	}
	// And idempotency records, done or not, the records of DPoP proofs, webhook
	// outbox rows and webhook deliveries.
	for _, table := range []string{"idempotency_keys", "dpop_proofs", "webhook_outbox", "webhook_deliveries"} {
		n, err = s.exec(ctx, "DELETE FROM "+table+" WHERE expires_at < ?", ms(before))
		total += n
		if err != nil {
			return int(total), err
		}
	}
	return int(total), nil
}
