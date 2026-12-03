package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLSocialMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLSocialMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0006_social.sql")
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
				"DELETE FROM schema_migrations WHERE version = '0006_social'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0006_social" {
				t.Fatalf("first run: applied %v, %v; want [0006_social]", applied, err)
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
