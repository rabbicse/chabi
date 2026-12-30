package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLSocialMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLSocialMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0007_social.sql")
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
	if len(stmts) != 3 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range []string{"DROP TABLE external_logins", "DROP TABLE external_identities",
				"DROP TABLE identity_providers",
				"DELETE FROM schema_migrations WHERE version = '0007_social'"} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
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
			if err != nil || len(applied) != 1 || applied[0] != "0007_social" {
				t.Fatalf("first run: applied %v, %v; want [0007_social]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			for _, table := range []string{"identity_providers", "external_identities", "external_logins"} {
				var n int
				if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
					t.Fatalf("%s: %v", table, err)
				}
			}
			var fks int
			if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.REFERENTIAL_CONSTRAINTS
				WHERE CONSTRAINT_SCHEMA = DATABASE() AND DELETE_RULE = 'CASCADE'
				AND TABLE_NAME IN ('identity_providers', 'external_identities', 'external_logins')`).Scan(&fks); err != nil {
				t.Fatal(err)
			}
			if fks != 4 {
				t.Fatalf("%d cascading foreign keys on the social tables, want 4", fks)
			}
		})
	}
}

// dropOIDCProviders takes the columns of generic providers away again, as an
// older server left the schema.
var dropOIDCProviders = []string{
	"ALTER TABLE identity_providers DROP COLUMN issuer",
	"ALTER TABLE identity_providers DROP COLUMN scopes",
	"ALTER TABLE identity_providers DROP COLUMN claim_mapping",
	"ALTER TABLE identity_providers DROP COLUMN trust_email_verified",
	"ALTER TABLE identity_providers DROP COLUMN display_name",
	"ALTER TABLE external_identities DROP COLUMN issuer",
}

// TestMySQLOIDCProvidersMigrationResumes stops the migration that adds the
// generic provider columns after each of its statements, as a crash would.
func TestMySQLOIDCProvidersMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0013_oidc_providers.sql")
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
	drops := append(slices.Clone(dropOIDCProviders), "DELETE FROM schema_migrations WHERE version = '0013_oidc_providers'")
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range drops {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			for _, stmt := range stmts[:done] {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			applied, err := st.Migrate(ctx)
			if err != nil || len(applied) != 1 || applied[0] != "0013_oidc_providers" {
				t.Fatalf("first run: applied %v, %v; want [0013_oidc_providers]", applied, err)
			}
			if applied, err := st.Migrate(ctx); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}

			// Every new column is there and holds its value.
			now := time.Now().UTC().Truncate(time.Millisecond)
			if err := st.CreateTenant(ctx, &domain.Tenant{ID: "t", Slug: "acme", Name: "Acme", Status: domain.StatusActive,
				CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			if err := st.CreateUser(ctx, &domain.User{ID: "u", TenantID: "t", Email: "ada@example.com", PasswordHash: "h",
				Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			p := &domain.IdentityProvider{TenantID: "t", Provider: "acme-sso", ClientID: "id", ClientSecret: "sealed",
				AllowedDomains: []string{}, CreatedAt: now, UpdatedAt: now, Issuer: "https://login.example.com",
				Scopes: []string{"openid", "email"}, ClaimMapping: domain.ClaimMapping{Email: "upn", EmailVerified: "ev", Name: "n"},
				TrustEmailVerified: true, DisplayName: "Acme SSO"}
			if err := st.PutIdentityProvider(ctx, p, store.PutCondition{}); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetIdentityProvider(ctx, "t", "acme-sso")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, p) {
				t.Fatalf("provider reads back %+v, want %+v", got, p)
			}
			if err := st.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: "e", TenantID: "t", UserID: "u",
				Provider: "acme-sso", Subject: "1", Issuer: p.Issuer, CreatedAt: now}); err != nil {
				t.Fatal(err)
			}
			e, err := st.GetExternalIdentity(ctx, "t", "acme-sso", "1")
			if err != nil || e.Issuer != p.Issuer {
				t.Fatalf("identity reads back %+v, %v; want issuer %s", e, err, p.Issuer)
			}
		})
	}
}

func TestSQLiteOIDCProvidersMigrationKeepsData(t *testing.T) {
	checkOIDCProvidersMigrationKeepsData(t, sqliteDB(t), sqlstore.DialectSQLite, "0016_oidc_providers")
}

func TestPostgresOIDCProvidersMigrationKeepsData(t *testing.T) {
	checkOIDCProvidersMigrationKeepsData(t, postgresDB(t), sqlstore.DialectPostgres, "0016_oidc_providers")
}

func TestMySQLOIDCProvidersMigrationKeepsData(t *testing.T) {
	checkOIDCProvidersMigrationKeepsData(t, mysqlDB(t), sqlstore.DialectMySQL, "0013_oidc_providers")
}

// checkOIDCProvidersMigrationKeepsData checks that a server on the previous
// version and this one can share a database: rows written with the old columns
// only, before or after the migration, read back with the new fields empty, and
// an update by the old server leaves the new fields as they are.
func checkOIDCProvidersMigrationKeepsData(t *testing.T, db *sql.DB, dialect, version string) {
	t.Helper()
	ctx := context.Background()
	exec := func(stmt string) {
		t.Helper()
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	insertOld := func(provider string) {
		t.Helper()
		exec(`INSERT INTO identity_providers (tenant_id, provider, client_id, client_secret, allowed_domains, enabled,
			allow_sign_up, created_at, updated_at)
			VALUES ('t1', '` + provider + `', 'cid', 'sealed', '["example.com"]', TRUE, TRUE, 1000, 2000)`)
		exec(`INSERT INTO external_identities (id, tenant_id, user_id, provider, subject, email, created_at, last_used_at)
			VALUES ('x-` + provider + `', 't1', 'u1', '` + provider + `', 'sub-1', 'ada@example.com', 1000, 2000)`)
	}
	migrated(t, db, dialect)
	for _, stmt := range dropOIDCProviders {
		exec(stmt)
	}
	exec("DELETE FROM schema_migrations WHERE version = '" + version + "'")
	insertOldRecords(t, db)
	insertOld("google")

	st, err := sqlstore.New(db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.Migrate(ctx)
	if err != nil || len(applied) != 1 || applied[0] != version {
		t.Fatalf("migrate: applied %v, %v; want [%s]", applied, err, version)
	}
	checkOldRecords(t, st)
	insertOld("github")
	at := time.UnixMilli(2000).UTC()
	for _, provider := range []string{"google", "github"} {
		got, err := st.GetIdentityProvider(ctx, "t1", provider)
		if err != nil {
			t.Fatal(err)
		}
		want := &domain.IdentityProvider{TenantID: "t1", Provider: provider, ClientID: "cid", ClientSecret: "sealed",
			Enabled: true, AllowSignUp: true, AllowedDomains: []string{"example.com"},
			CreatedAt: time.UnixMilli(1000).UTC(), UpdatedAt: at, Scopes: []string{}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("old provider reads back %+v, want %+v", got, want)
		}
		x, err := st.GetExternalIdentity(ctx, "t1", provider, "sub-1")
		if err != nil {
			t.Fatal(err)
		}
		if x.Issuer != "" || x.ID != "x-"+provider || x.UserID != "u1" || x.Email != "ada@example.com" ||
			x.LastUsedAt == nil || !x.LastUsedAt.Equal(at) {
			t.Errorf("old identity reads back %+v", x)
		}
	}

	// A generic provider that the previous version then updates.
	p := &domain.IdentityProvider{TenantID: "t1", Provider: "acme-sso", ClientID: "cid", ClientSecret: "sealed", Enabled: true,
		AllowedDomains: []string{}, CreatedAt: at, UpdatedAt: at, Issuer: "https://login.example.com",
		Scopes: []string{"openid", "email"}, ClaimMapping: domain.ClaimMapping{Email: "upn", EmailVerified: "ev", Name: "n"},
		TrustEmailVerified: true, DisplayName: "Acme SSO"}
	if err := st.PutIdentityProvider(ctx, p, store.PutCondition{MustNotExist: true}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE identity_providers SET client_id = 'new-cid', client_secret = 'new-sealed', allowed_domains = '[]',
		enabled = FALSE, allow_sign_up = TRUE, updated_at = 3000
		WHERE tenant_id = 't1' AND provider = 'acme-sso' AND updated_at = 2000`)
	p.ClientID, p.ClientSecret, p.Enabled, p.AllowSignUp, p.UpdatedAt = "new-cid", "new-sealed", false, true, time.UnixMilli(3000).UTC()
	got, err := st.GetIdentityProvider(ctx, "t1", "acme-sso")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Errorf("after an update by the previous version: %+v, want %+v", got, p)
	}
}
