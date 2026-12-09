package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

// TestMySQLPasskeyMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLPasskeyMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0009_passkeys.sql")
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
			for _, stmt := range []string{"DROP TABLE passkeys",
				"ALTER TABLE webauthn_challenges DROP COLUMN user_handle",
				"DELETE FROM schema_migrations WHERE version = '0009_passkeys'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0009_passkeys" {
				t.Fatalf("first run: applied %v, %v; want [0009_passkeys]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkMySQLPasskeySchema(t, db)
			storetest.Passkeys(t, st)
			// Each check needs an empty store. Everything cascades from tenants.
			if _, err := db.Exec("DELETE FROM tenants"); err != nil {
				t.Fatal(err)
			}
			storetest.PasskeyChallenges(t, st)
		})
	}
}

// checkMySQLPasskeySchema checks the columns, indexes and foreign keys that
// the passkey migration adds.
func checkMySQLPasskeySchema(t *testing.T, db *sql.DB) {
	t.Helper()
	want := func(what, query, want string) {
		t.Helper()
		rows, err := db.Query(query)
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
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(out, "; "); got != want {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	want("passkey columns", `SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'passkeys' ORDER BY ORDINAL_POSITION`,
		"id varchar(255) NO; tenant_id varchar(255) NO; user_id varchar(255) NO; rp_id varchar(255) NO; "+
			"credential_id varchar(1364) NO; public_key mediumtext NO; aaguid mediumtext NO; user_handle mediumtext NO; "+
			"sign_count bigint NO; transports mediumtext NO; backup_eligible tinyint(1) NO; backup_state tinyint(1) NO; "+
			"name mediumtext NO; created_at bigint NO; last_used_at bigint YES")
	want("ASCII columns", `SELECT CONCAT_WS(' ', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, COLLATION_NAME) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND (TABLE_NAME = 'passkeys' AND COLUMN_NAME IN ('rp_id', 'credential_id')
		OR TABLE_NAME = 'webauthn_challenges' AND COLUMN_NAME = 'user_handle') ORDER BY TABLE_NAME, ORDINAL_POSITION`,
		"passkeys rp_id varchar(255) ascii_bin; passkeys credential_id varchar(1364) ascii_bin; "+
			"webauthn_challenges user_handle varchar(64) ascii_bin")
	want("passkey indexes", `SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX))
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'passkeys'
		GROUP BY INDEX_NAME, NON_UNIQUE ORDER BY BINARY INDEX_NAME`,
		"PRIMARY 0 id; idx_passkeys_rp_credential 0 rp_id,credential_id; idx_passkeys_user 1 tenant_id,user_id; user_id 1 user_id")
	want("passkey foreign keys", `SELECT CONCAT_WS(' ', k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE)
		FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
		ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME = 'passkeys' ORDER BY k.COLUMN_NAME`,
		"tenant_id tenants CASCADE; user_id users CASCADE")
}
