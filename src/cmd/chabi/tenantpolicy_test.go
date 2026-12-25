package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

// TestMySQLTenantPolicyMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLTenantPolicyMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0011_tenant_policy.sql")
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
	drops := []string{
		"ALTER TABLE tenants DROP COLUMN mfa_required",
		"ALTER TABLE tenants DROP COLUMN password_min_length",
		"ALTER TABLE tenants DROP COLUMN max_failed_logins",
		"ALTER TABLE tenants DROP COLUMN lockout_seconds",
		"ALTER TABLE sessions DROP COLUMN auth_methods",
		"ALTER TABLE sso_sessions DROP COLUMN auth_methods",
		"DELETE FROM schema_migrations WHERE version = '0011_tenant_policy'",
	}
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
			applied, err := st.Migrate(context.Background())
			if err != nil || len(applied) != 1 || applied[0] != "0011_tenant_policy" {
				t.Fatalf("first run: applied %v, %v; want [0011_tenant_policy]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			storetest.TenantPolicy(t, st)
			storetest.SessionAuthMethods(t, st)
			storetest.SSOSessionAuthMethods(t, st)
		})
	}
}
