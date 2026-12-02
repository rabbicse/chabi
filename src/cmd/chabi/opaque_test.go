package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLOPAQUEMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLOPAQUEMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0004_opaque.sql")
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
	if len(stmts) != 2 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range []string{"DROP TABLE opaque_logins", "DROP TABLE opaque_records",
				"DELETE FROM schema_migrations WHERE version = '0004_opaque'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0004_opaque" {
				t.Fatalf("first run: applied %v, %v; want [0004_opaque]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkMySQLOPAQUESchema(t, db)
		})
	}
}

// checkMySQLOPAQUESchema checks every column, index and foreign key that the
// OPAQUE migration adds.
func checkMySQLOPAQUESchema(t *testing.T, db *sql.DB) {
	t.Helper()
	query := func(q string) string {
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
		return strings.Join(out, "; ")
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	cols := func(table string) string {
		return query(`SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE) FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '` + table + `' ORDER BY ORDINAL_POSITION`)
	}
	want("record columns", cols("opaque_records"), "user_id varchar(255) NO; tenant_id varchar(255) NO; id varchar(255) NO; "+
		"suite int NO; record mediumtext NO; created_at bigint NO")
	want("login columns", cols("opaque_logins"), "id varchar(255) NO; tenant_id varchar(255) NO; user_id varchar(255) NO; "+
		"application_id varchar(255) NO; record_id varchar(255) NO; state mediumtext NO; expires_at bigint NO; used_at bigint YES")
	want("login indexes", query(`SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX))
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'opaque_logins'
		GROUP BY INDEX_NAME, NON_UNIQUE ORDER BY INDEX_NAME`),
		"idx_opaque_logins_expires 1 expires_at; PRIMARY 0 id; tenant_id 1 tenant_id")
	want("foreign keys", query(`SELECT CONCAT_WS(' ', k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE)
		FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
		ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME IN ('opaque_records', 'opaque_logins')
		ORDER BY k.TABLE_NAME, k.COLUMN_NAME`),
		"opaque_logins tenant_id tenants CASCADE; opaque_records tenant_id tenants CASCADE; opaque_records user_id users CASCADE")
}
