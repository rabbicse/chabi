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

// undoDevices takes a migrated database back to the schema from before known
// devices, as an older server left it.
var undoDevices = map[string][]string{
	sqlstore.DialectMySQL: {"DROP TABLE devices", "ALTER TABLE sessions DROP INDEX idx_sessions_device",
		"ALTER TABLE sessions DROP COLUMN device_id", "ALTER TABLE tenants DROP COLUMN mfa_remember_days",
		"ALTER TABLE applications DROP COLUMN track_devices",
		"DELETE FROM schema_migrations WHERE version = '0006_devices'"},
	sqlstore.DialectPostgres: {"DROP TABLE devices", "DROP INDEX idx_sessions_device",
		"ALTER TABLE sessions DROP COLUMN device_id", "ALTER TABLE tenants DROP COLUMN mfa_remember_days",
		"ALTER TABLE applications DROP COLUMN track_devices",
		"DELETE FROM schema_migrations WHERE version = '0009_devices'"},
}

func init() { undoDevices[sqlstore.DialectSQLite] = undoDevices[sqlstore.DialectPostgres] }

func beforeDevices(t *testing.T, db *sql.DB, dialect string) {
	t.Helper()
	migrated(t, db, dialect)
	for _, stmt := range undoDevices[dialect] {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

func TestSQLiteDevicesMigrationKeepsData(t *testing.T) {
	checkDevicesMigrationKeepsData(t, sqliteDB(t), sqlstore.DialectSQLite, "0009_devices")
}

func TestPostgresDevicesMigrationKeepsData(t *testing.T) {
	checkDevicesMigrationKeepsData(t, postgresDB(t), sqlstore.DialectPostgres, "0009_devices")
}

func TestMySQLDevicesMigrationKeepsData(t *testing.T) {
	checkDevicesMigrationKeepsData(t, mysqlDB(t), sqlstore.DialectMySQL, "0006_devices")
}

// checkDevicesMigrationKeepsData migrates records written before known devices:
// they keep their values, sessions have no device and tenants remember none.
func checkDevicesMigrationKeepsData(t *testing.T, db *sql.DB, dialect, version string) {
	t.Helper()
	beforeDevices(t, db, dialect)
	insertOldRecords(t, db)
	st, err := sqlstore.New(db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.Migrate(context.Background())
	if err != nil || len(applied) != 1 || applied[0] != version {
		t.Fatalf("migrate: applied %v, %v; want [%s]", applied, err, version)
	}
	checkOldRecords(t, st)
}

// TestMySQLDevicesMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLDevicesMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0006_devices.sql")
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
			beforeDevices(t, db, sqlstore.DialectMySQL)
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
			if err != nil || len(applied) != 1 || applied[0] != "0006_devices" {
				t.Fatalf("first run: applied %v, %v; want [0006_devices]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkMySQLDevicesSchema(t, db)
		})
	}
}

// checkMySQLDevicesSchema checks every column, index and foreign key that the
// devices migration adds.
func checkMySQLDevicesSchema(t *testing.T, db *sql.DB) {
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
	column := func(table, name string) string {
		return query(`SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT) FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '` + table + `' AND COLUMN_NAME = '` + name + `'`)
	}
	want("application column", column("applications", "track_devices"), "track_devices tinyint(1) NO 0")
	want("tenant column", column("tenants", "mfa_remember_days"), "mfa_remember_days int NO 0")
	want("session column", column("sessions", "device_id"), "device_id varchar(255) NO ")
	want("session index", query(`SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, COLUMN_NAME) FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sessions' AND INDEX_NAME = 'idx_sessions_device'`),
		"idx_sessions_device 1 device_id")
	want("device columns", query(`SELECT CONCAT_WS(' ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'devices' ORDER BY ORDINAL_POSITION`),
		"id varchar(255) NO; tenant_id varchar(255) NO; user_id varchar(255) NO; name mediumtext NO; "+
			"token_hash varchar(255) NO; created_at bigint NO; last_seen_at bigint NO; last_ip mediumtext NO; "+
			"user_agent mediumtext NO; trusted_until bigint YES; trust_stamp varchar(255) NO")
	want("device indexes", query(`SELECT CONCAT_WS(' ', INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX))
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'devices'
		GROUP BY INDEX_NAME, NON_UNIQUE ORDER BY INDEX_NAME`),
		"idx_devices_user 1 tenant_id,user_id; PRIMARY 0 id; token_hash 0 token_hash; user_id 1 user_id")
	want("foreign keys", query(`SELECT CONCAT_WS(' ', k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE)
		FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
		ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME
		WHERE k.TABLE_SCHEMA = DATABASE() AND k.TABLE_NAME = 'devices' ORDER BY k.COLUMN_NAME`),
		"tenant_id tenants CASCADE; user_id users CASCADE")
}
