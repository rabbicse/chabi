package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLDPoPMigrationResumes stops the migration after each of its
// statements but the last, as a crash would. The next run must finish it.
func TestMySQLDPoPMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0015_dpop.sql")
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
	for done := range len(stmts) {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range []string{"ALTER TABLE applications DROP COLUMN require_dpop",
				"ALTER TABLE refresh_tokens DROP COLUMN dpop_jkt", "DROP TABLE dpop_proofs",
				"DELETE FROM schema_migrations WHERE version = '0015_dpop'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0015_dpop" {
				t.Fatalf("first run: applied %v, %v; want [0015_dpop]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			for _, query := range []string{"SELECT require_dpop FROM applications", "SELECT dpop_jkt FROM refresh_tokens",
				"SELECT id, expires_at FROM dpop_proofs"} {
				rows, err := db.Query(query)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				rows.Close()
			}
			var index string
			if err := db.QueryRow(`SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE()
				AND TABLE_NAME = 'dpop_proofs' AND COLUMN_NAME = 'expires_at'`).Scan(&index); err != nil {
				t.Fatalf("expires_at index: %v", err)
			}
		})
	}
}
