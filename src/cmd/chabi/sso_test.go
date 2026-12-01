package main

import (
	"context"
	"database/sql"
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
	if tn.Slug != "acme" || tn.Name != "Acme" || tn.Status != domain.StatusActive || tn.SSOApplicationID != "" ||
		tn.CreatedAt.UnixMilli() != 1000 || tn.UpdatedAt.UnixMilli() != 2000 {
		t.Errorf("tenant = %+v", tn)
	}
	a, err := st.GetApplication(ctx, "t1", "a1")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "Web" || a.Type != domain.AppConfidential || a.ClientID != "app_1" || a.ClientSecretHash != "hash" ||
		len(a.RedirectURIs) != 1 || a.RedirectURIs[0] != "https://a.test/cb" || a.AccessTokenTTL != 900 ||
		a.RefreshTokenTTL != 3600 || a.Status != domain.StatusActive || a.SSOEnabled {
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
		s.RevokedAt != nil || s.SSOSessionID != "" || !s.AuthTime.Equal(time.UnixMilli(3000)) {
		t.Errorf("session = %+v, want no link and the creation time as its auth time", s)
	}
}
