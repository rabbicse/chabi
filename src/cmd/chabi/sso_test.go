package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

func TestSQLiteOldSession(t *testing.T) { checkOldServer(t, sqliteDB(t), sqlstore.DialectSQLite) }

func TestPostgresOldSession(t *testing.T) {
	checkOldServer(t, postgresDB(t), sqlstore.DialectPostgres)
}

func TestMySQLOldSession(t *testing.T) { checkOldServer(t, mysqlDB(t), sqlstore.DialectMySQL) }

// checkOldServer covers an update in progress: a newer server has migrated the
// database, then one on the previous version adds records to it.
func checkOldServer(t *testing.T, db *sql.DB, dialect string) {
	t.Helper()
	st := migrated(t, db, dialect)
	insertOldRecords(t, db)
	checkOldRecords(t, st)
}

// insertOldRecords writes what Chabi wrote before single sign-on.
func insertOldRecords(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, stmt := range []string{
		`INSERT INTO tenants (id, slug, name, status, created_at, updated_at) VALUES ('t1', 'acme', 'Acme', 'active', 1000, 2000)`,
		`INSERT INTO applications (id, tenant_id, name, type, client_id, client_secret_hash, redirect_uris, allowed_origins,
			access_token_ttl, refresh_token_ttl, status, created_at, updated_at)
			VALUES ('a1', 't1', 'Web', 'confidential', 'app_1', 'hash', '["https://a.test/cb"]', '[]', 900, 3600, 'active', 1000, 2000)`,
		`INSERT INTO users (id, tenant_id, email, name, password_hash, status, email_verified, failed_logins, created_at, updated_at)
			VALUES ('u1', 't1', 'ada@example.com', 'Ada', 'hash', 'active', TRUE, 0, 1000, 2000)`,
		`INSERT INTO sessions (id, tenant_id, user_id, application_id, ip, user_agent, created_at, last_used_at, expires_at)
			VALUES ('s1', 't1', 'u1', 'a1', '1.2.3.4', 'ua', 3000, 4000, 5000)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

// checkOldRecords checks that records from insertOldRecords are unchanged, and
// that everything to do with single sign-on is off.
func checkOldRecords(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	tn, err := st.GetTenant(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if tn.Slug != "acme" || tn.Name != "Acme" || tn.Status != domain.StatusActive || tn.SSOApplicationID != "" || tn.MFARememberDays != 0 ||
		tn.CreatedAt.UnixMilli() != 1000 || tn.UpdatedAt.UnixMilli() != 2000 {
		t.Errorf("tenant = %+v", tn)
	}
	a, err := st.GetApplication(ctx, "t1", "a1")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "Web" || a.Type != domain.AppConfidential || a.ClientID != "app_1" || a.ClientSecretHash != "hash" ||
		len(a.RedirectURIs) != 1 || a.RedirectURIs[0] != "https://a.test/cb" || a.AccessTokenTTL != 900 ||
		a.RefreshTokenTTL != 3600 || a.Status != domain.StatusActive || a.SSOEnabled || a.TrackDevices {
		t.Errorf("application = %+v", a)
	}
	u, err := st.GetUser(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "ada@example.com" || u.PasswordHash != "hash" || !u.EmailVerified {
		t.Errorf("user = %+v", u)
	}
	s, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if s.UserID != "u1" || s.ApplicationID != "a1" || s.LastUsedAt.UnixMilli() != 4000 || s.ExpiresAt.UnixMilli() != 5000 ||
		s.RevokedAt != nil || s.SSOSessionID != "" || s.DeviceID != "" || !s.AuthTime.Equal(time.UnixMilli(3000)) {
		t.Errorf("session = %+v, want no link and the creation time as its auth time", s)
	}
}

func TestPostgresCleanupKeepsARenewedSignIn(t *testing.T) {
	checkCleanupKeepsRenewed(t, postgresDB(t), sqlstore.DialectPostgres, `SELECT COUNT(*) FROM pg_stat_activity
		WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'DELETE FROM sso_sessions%'`)
}

func TestMySQLCleanupKeepsARenewedSignIn(t *testing.T) {
	checkCleanupKeepsRenewed(t, mysqlDB(t), sqlstore.DialectMySQL, `SELECT COUNT(*) FROM performance_schema.data_locks
		WHERE OBJECT_SCHEMA = DATABASE() AND OBJECT_NAME = 'sso_sessions' AND LOCK_STATUS = 'WAITING'`)
}

// checkCleanupKeepsRenewed renews a shared sign-in in a transaction that is
// still open when cleanup starts. Cleanup has to wait for it, and must then
// see the new expiry and keep the record. waiting counts statements waiting
// for a lock.
func checkCleanupKeepsRenewed(t *testing.T, db *sql.DB, dialect, waiting string) {
	t.Helper()
	ctx := context.Background()
	st := migrated(t, db, dialect)
	insertOldRecords(t, db)
	x := &domain.SSOSession{ID: "x1", TenantID: "t1", UserID: "u1", ApplicationID: "a1", TokenHash: "h1",
		SecurityStamp: "s", AuthTime: time.UnixMilli(1000), CreatedAt: time.UnixMilli(1000),
		LastUsedAt: time.UnixMilli(1000), ExpiresAt: time.UnixMilli(10_000)}
	if err := st.CreateSSOSession(ctx, x); err != nil {
		t.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sso_sessions SET token_hash = 'h2', expires_at = 100000 WHERE id = 'x1'`); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := st.DeleteExpired(ctx, time.UnixMilli(50_000))
		done <- result{n, err}
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var n int
		if err := db.QueryRow(waiting).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("cleanup finished without waiting for the renewal: %d, %v", r.n, r.err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("cleanup never waited for the renewal")
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	got, err := st.GetSSOSession(ctx, "t1", "x1")
	if err != nil {
		t.Fatalf("cleanup deleted the renewed shared sign-in: %v", err)
	}
	if got.TokenHash != "h2" || got.ExpiresAt.UnixMilli() != 100_000 {
		t.Fatalf("shared sign-in = %+v", got)
	}
	if r.n != 1 { // only the old session from insertOldRecords
		t.Errorf("cleanup deleted %d records, want 1", r.n)
	}
}

// undoSSO takes a migrated database back to the schema from before single
// sign-on, as an older server left it.
var undoSSO = map[string][]string{
	sqlstore.DialectMySQL: {"DROP TABLE sso_sessions", "ALTER TABLE sessions DROP INDEX idx_sessions_sso",
		"ALTER TABLE sessions DROP COLUMN auth_time", "ALTER TABLE sessions DROP COLUMN sso_session_id",
		"ALTER TABLE applications DROP COLUMN sso_enabled", "ALTER TABLE tenants DROP COLUMN sso_application_id",
		"DELETE FROM schema_migrations WHERE version = '0003_sso'"},
	sqlstore.DialectPostgres: {"DROP TABLE sso_sessions", "DROP INDEX idx_sessions_sso",
		"ALTER TABLE sessions DROP COLUMN auth_time", "ALTER TABLE sessions DROP COLUMN sso_session_id",
		"ALTER TABLE applications DROP COLUMN sso_enabled", "ALTER TABLE tenants DROP COLUMN sso_application_id",
		"DELETE FROM schema_migrations WHERE version = '0006_sso'"},
}

func init() { undoSSO[sqlstore.DialectSQLite] = undoSSO[sqlstore.DialectPostgres] }

// beforeSSO returns a database with the schema from before single sign-on.
func beforeSSO(t *testing.T, db *sql.DB, dialect string) {
	t.Helper()
	migrated(t, db, dialect)
	for _, stmt := range undoSSO[dialect] {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

func TestSQLiteSSOMigrationKeepsData(t *testing.T) {
	checkMigrationKeepsData(t, sqliteDB(t), sqlstore.DialectSQLite)
}

func TestPostgresSSOMigrationKeepsData(t *testing.T) {
	checkMigrationKeepsData(t, postgresDB(t), sqlstore.DialectPostgres)
}

func TestMySQLSSOMigrationKeepsData(t *testing.T) {
	checkMigrationKeepsData(t, mysqlDB(t), sqlstore.DialectMySQL)
}

func checkMigrationKeepsData(t *testing.T, db *sql.DB, dialect string) {
	t.Helper()
	beforeSSO(t, db, dialect)
	insertOldRecords(t, db)
	st, err := sqlstore.New(db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.Migrate(context.Background())
	if err != nil || len(applied) != 1 {
		t.Fatalf("migrate: applied %v, %v; want only the single sign-on migration", applied, err)
	}
	checkOldRecords(t, st)
}

// TestMySQLSSOMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLSSOMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0003_sso.sql")
	if err != nil {
		t.Fatal(err)
	}
	var stmts []string
	var code strings.Builder
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			code.WriteString(line + "\n")
		}
	}
	for _, stmt := range strings.Split(code.String(), ";") {
		if strings.TrimSpace(stmt) != "" {
			stmts = append(stmts, stmt)
		}
	}
	if len(stmts) != 6 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			beforeSSO(t, db, sqlstore.DialectMySQL)
			for _, stmt := range stmts[:done] {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				t.Fatal(err)
			}
			applied, err := st.Migrate(context.Background())
			if err != nil || len(applied) != 1 || applied[0] != "0003_sso" {
				t.Fatalf("first run: applied %v, %v; want [0003_sso]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkMySQLSSOSchema(t, db)
		})
	}

	// Any other error still stops the migration, and its version is not
	// recorded.
	db := mysqlDB(t)
	beforeSSO(t, db, sqlstore.DialectMySQL)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"SET FOREIGN_KEY_CHECKS = 0", "DROP TABLE sessions", "SET FOREIGN_KEY_CHECKS = 1"} {
		if _, err := conn.ExecContext(context.Background(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close()
	st, err := sqlstore.New(db, sqlstore.DialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := st.Migrate(context.Background()); err == nil {
		t.Fatalf("a missing table was ignored: applied %v", applied)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = '0003_sso'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the failed migration was recorded: %d, %v", n, err)
	}
}

// checkMySQLSSOSchema checks every column, index and foreign key that the
// single sign-on migration adds.
func checkMySQLSSOSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	query := func(q string) []string {
		t.Helper()
		rows, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	want := func(what string, got []string, want ...string) {
		t.Helper()
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	want("new columns", query(`SELECT CONCAT_WS(' ', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE,
		COALESCE(COLUMN_DEFAULT, 'no-default')) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
		AND (TABLE_NAME, COLUMN_NAME) IN (('tenants', 'sso_application_id'), ('applications', 'sso_enabled'),
		('sessions', 'sso_session_id'), ('sessions', 'auth_time')) ORDER BY TABLE_NAME, COLUMN_NAME`),
		"applications sso_enabled tinyint(1) NO 0", "sessions auth_time bigint YES no-default",
		"sessions sso_session_id varchar(255) NO ", "tenants sso_application_id varchar(255) NO ")
	want("shared sign-in columns", query(`SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE)
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sso_sessions'
		ORDER BY ORDINAL_POSITION`),
		"id varchar(255) NO", "tenant_id varchar(255) NO", "user_id varchar(255) NO", "application_id varchar(255) NO",
		"token_hash varchar(255) NO", "security_stamp varchar(255) NO", "auth_time bigint NO", "created_at bigint NO",
		"last_used_at bigint NO", "expires_at bigint NO", "ended_at bigint YES")
	want("indexes", query(`SELECT CONCAT_WS(' ', TABLE_NAME, INDEX_NAME, NON_UNIQUE,
		GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX)) FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND (TABLE_NAME = 'sso_sessions' OR INDEX_NAME = 'idx_sessions_sso')
		GROUP BY TABLE_NAME, INDEX_NAME, NON_UNIQUE ORDER BY TABLE_NAME, INDEX_NAME`),
		"sessions idx_sessions_sso 1 sso_session_id",
		"sso_sessions idx_sso_sessions_application 1 application_id",
		"sso_sessions idx_sso_sessions_expires 1 expires_at", "sso_sessions idx_sso_sessions_user 1 tenant_id,user_id",
		"sso_sessions PRIMARY 0 id", "sso_sessions token_hash 0 token_hash",
		// MySQL adds this one for the user_id foreign key.
		"sso_sessions user_id 1 user_id")
	want("foreign keys", query(`SELECT CONCAT_WS(' ', k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE)
		FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
		ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME = 'sso_sessions' ORDER BY k.COLUMN_NAME`),
		"application_id applications CASCADE", "tenant_id tenants CASCADE", "user_id users CASCADE")
}
