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

// TestMySQLWebAuthnMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLWebAuthnMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0005_webauthn.sql")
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
	if len(stmts) != 5 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range []string{"DROP TABLE webauthn_challenges", "DROP TABLE webauthn_credentials",
				"DROP INDEX idx_user_mfa_id ON user_mfa",
				"ALTER TABLE applications DROP COLUMN webauthn_origins",
				"ALTER TABLE applications DROP COLUMN webauthn_rp_id",
				"DELETE FROM schema_migrations WHERE version = '0005_webauthn'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0005_webauthn" {
				t.Fatalf("first run: applied %v, %v; want [0005_webauthn]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkMySQLWebAuthnSchema(t, db)
		})
	}
}

// checkMySQLWebAuthnSchema checks every column, index and foreign key that
// the WebAuthn migration adds.
func checkMySQLWebAuthnSchema(t *testing.T, db *sql.DB) {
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
	want("application columns", query(`SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'applications' AND COLUMN_NAME LIKE 'webauthn!_%' ESCAPE '!'
		ORDER BY ORDINAL_POSITION`), "webauthn_rp_id varchar(255) NO; webauthn_origins mediumtext YES")
	want("credential columns", cols("webauthn_credentials"), "id varchar(255) NO; tenant_id varchar(255) NO; "+
		"user_id varchar(255) NO; mfa_id varchar(255) NO; rp_id varchar(255) NO; credential_id varchar(1364) NO; "+
		"public_key mediumtext NO; aaguid mediumtext NO; sign_count bigint NO; transports mediumtext NO; "+
		"backup_eligible tinyint(1) NO; backup_state tinyint(1) NO; name mediumtext NO; created_at bigint NO; last_used_at bigint YES")
	want("challenge columns", cols("webauthn_challenges"), "id varchar(255) NO; tenant_id varchar(255) NO; "+
		"user_id varchar(255) NO; application_id varchar(255) NO; mfa_id varchar(255) NO; kind varchar(255) NO; "+
		"challenge mediumtext NO; expires_at bigint NO; used_at bigint YES")
	indexes := func(table string) string {
		return query(`SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX))
			FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '` + table + `'
			GROUP BY INDEX_NAME, NON_UNIQUE ORDER BY BINARY INDEX_NAME`)
	}
	want("credential indexes", indexes("webauthn_credentials"),
		"PRIMARY 0 id; idx_webauthn_credentials_rp_credential 0 rp_id,credential_id; idx_webauthn_credentials_user 1 tenant_id,user_id; "+
			"mfa_id 1 mfa_id; user_id 1 user_id")
	want("challenge indexes", indexes("webauthn_challenges"),
		"PRIMARY 0 id; idx_webauthn_challenges_expires 1 expires_at; tenant_id 1 tenant_id")
	want("user_mfa id index", query(`SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, COLUMN_NAME) FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user_mfa' AND INDEX_NAME = 'idx_user_mfa_id'`),
		"idx_user_mfa_id 0 id")
	want("foreign keys", query(`SELECT CONCAT_WS(' ', k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE)
		FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
		ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME IN ('webauthn_credentials', 'webauthn_challenges')
		ORDER BY k.TABLE_NAME, k.COLUMN_NAME`),
		"webauthn_challenges tenant_id tenants CASCADE; webauthn_credentials mfa_id user_mfa CASCADE; "+
			"webauthn_credentials tenant_id tenants CASCADE; webauthn_credentials user_id users CASCADE")
}
