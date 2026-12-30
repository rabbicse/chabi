package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

// mysqlDB opens an empty database of its own: see mysqlDatabase. It opens it
// the way the server does, from a DSN without Chabi's required settings.
func mysqlDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("mysql", server.MySQLDSN(mysqlDatabase(t)))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(20)
	t.Cleanup(func() { db.Close() })
	return db
}

// mysqlDatabase creates an empty database on the server named by
// CHABI_TEST_MYSQL_DSN, drops it when the test ends, and returns its DSN.
func mysqlDatabase(t *testing.T) string {
	t.Helper()
	cfg, err := mysql.ParseDSN(serviceDSN(t, "CHABI_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("chabi_test_%d_%d", os.Getpid(), schemaSeq.Add(1))
	// A case-insensitive default proves the tables choose their own collation.
	if _, err := admin.Exec("CREATE DATABASE " + name + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Errorf("drop test database: %v", err)
		}
		admin.Close()
	})
	cfg.DBName = name
	return cfg.FormatDSN()
}

// TestMySQLConformance runs the storage suite against MySQL when
// CHABI_TEST_MYSQL_DSN is set; each subtest gets its own database.
func TestMySQLConformance(t *testing.T) {
	serviceDSN(t, "CHABI_TEST_MYSQL_DSN")
	storetest.Run(t, func(t *testing.T) store.Store { return migrated(t, mysqlDB(t), sqlstore.DialectMySQL) })
}

func TestMySQLConcurrentMigration(t *testing.T) {
	db := mysqlDB(t)
	const instances = 5
	type result struct {
		applied []string
		err     error
	}
	results := make(chan result, instances)
	for range instances {
		go func() {
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				results <- result{err: err}
				return
			}
			applied, err := st.Migrate(context.Background())
			results <- result{applied, err}
		}()
	}
	migratedBy := 0
	for range instances {
		r := <-results
		if r.err != nil {
			t.Errorf("concurrent migration: %v", r.err)
		}
		if len(r.applied) > 0 {
			migratedBy++
		}
	}
	if migratedBy != 1 {
		t.Errorf("%d instances applied migrations, want 1", migratedBy)
	}
}

// TestMySQLMigrationResumes covers a migration that stopped partway. MySQL
// commits each CREATE TABLE on its own, so some tables may already exist.
func TestMySQLMigrationResumes(t *testing.T) {
	db := mysqlDB(t)
	migrated(t, db, sqlstore.DialectMySQL)
	for _, stmt := range []string{
		"DROP TABLE legacy_credentials", "DROP TABLE authorization_codes", "DELETE FROM schema_migrations",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	st := migrated(t, db, sqlstore.DialectMySQL)
	if _, err := st.GetLegacyCredential(context.Background(), "t", "u"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("the missing tables were not created: %v", err)
	}
}

// TestMySQLSchema checks what MySQL can silently get wrong: it ignores inline
// REFERENCES clauses before version 9, and tables can inherit a collation that
// does not tell similar values apart.
func TestMySQLSchema(t *testing.T) {
	db := mysqlDB(t)
	migrated(t, db, sqlstore.DialectMySQL)
	var fks, cascades int
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(DELETE_RULE = 'CASCADE'), 0)
		FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE()`).Scan(&fks, &cascades); err != nil {
		t.Fatal(err)
	}
	if fks != 50 || cascades != fks {
		t.Errorf("%d foreign keys, %d with ON DELETE CASCADE; want 50 of each", fks, cascades)
	}
	// A few columns are ASCII by design: rp_id and credential_id so that their
	// unique key fits.
	const asciiColumns = `((TABLE_NAME IN ('webauthn_credentials', 'passkeys') AND COLUMN_NAME IN ('rp_id', 'credential_id'))
		OR (TABLE_NAME = 'webauthn_challenges' AND COLUMN_NAME = 'user_handle'))`
	var wrong int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND COLLATION_NAME IS NOT NULL AND COLLATION_NAME <> 'utf8mb4_0900_bin'
		AND NOT (` + asciiColumns + ` AND COLLATION_NAME = 'ascii_bin')`).Scan(&wrong); err != nil {
		t.Fatal(err)
	}
	if wrong != 0 {
		t.Errorf("%d text columns do not use utf8mb4_0900_bin", wrong)
	}
	var ascii int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND ` + asciiColumns + ` AND COLLATION_NAME = 'ascii_bin'`).Scan(&ascii); err != nil {
		t.Fatal(err)
	}
	if ascii != 5 {
		t.Errorf("%d of the ASCII columns use ascii_bin; want 5", ascii)
	}
}

func TestMySQLRejectsTextItCannotStore(t *testing.T) {
	st := migrated(t, mysqlDB(t), sqlstore.DialectMySQL)
	now := time.Now()
	err := st.CreateTenant(context.Background(), &domain.Tenant{ID: "t1", Slug: "acme", Name: "bad \xff byte",
		Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now})
	if !errors.Is(err, domain.ErrUnstorable) {
		t.Errorf("storing invalid UTF-8: got %v, want ErrUnstorable", err)
	}
	// Too long must be an error, never a silently shortened value.
	long := &domain.Tenant{ID: "t2", Slug: strings.Repeat("a", 300), Name: "n", Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateTenant(context.Background(), long); err == nil {
		t.Error("a value that is too long was accepted")
	}
}

// TestMySQLDSN checks that the settings Chabi depends on always win, whatever
// the operator's DSN says, and that the rest of the DSN is kept.
func TestMySQLDSN(t *testing.T) {
	for _, dsn := range []string{
		"u:p@tcp(db:3306)/chabi",
		"u:p@tcp(db:3306)/chabi?tls=true",
		"u:p?w/d@tcp(db:3306)/chabi",
		"u:p?w/d@tcp(db:3306)/chabi?tls=true",
		"u:p@tcp(db:3306)/chabi?clientFoundRows=false&interpolateParams=true&multiStatements=true&sql_mode=%27%27",
	} {
		cfg, err := mysql.ParseDSN(server.MySQLDSN(dsn))
		if err != nil {
			t.Errorf("%s: %v", dsn, err)
			continue
		}
		in, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.ClientFoundRows || cfg.InterpolateParams || cfg.MultiStatements || cfg.Params["sql_mode"] != "'TRADITIONAL'" {
			t.Errorf("%s: required settings missing: %+v", dsn, cfg)
		}
		if cfg.User != in.User || cfg.Passwd != in.Passwd || cfg.Addr != in.Addr || cfg.DBName != "chabi" || cfg.TLSConfig != in.TLSConfig {
			t.Errorf("%s: connection details changed", dsn)
		}
	}
}

// TestMySQLRetriesDeadlocks replaces one role's permissions from many
// goroutines at once. InnoDB breaks the resulting deadlocks by rolling back
// one transaction, which must not reach the caller as an error.
func TestMySQLRetriesDeadlocks(t *testing.T) {
	ctx := context.Background()
	st := migrated(t, mysqlDB(t), sqlstore.DialectMySQL)
	now := time.Now()
	if err := st.CreateTenant(ctx, &domain.Tenant{ID: "t1", Slug: "acme", Name: "Acme", Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := range 6 {
		name := fmt.Sprintf("orders:%d", i)
		names = append(names, name)
		if err := st.CreatePermission(ctx, &domain.Permission{ID: fmt.Sprintf("p%d", i), TenantID: "t1", Name: name, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateRole(ctx, &domain.Role{ID: "r1", TenantID: "t1", Name: "editor", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 4, 25
	errs := make(chan error, workers*rounds)
	for w := range workers {
		go func() {
			for i := range rounds {
				errs <- st.SetRolePermissions(ctx, "t1", "r1", names[(w+i)%3:(w+i)%3+3], time.UnixMilli(1), time.Time{})
			}
		}()
	}
	failed := 0
	var last error
	for range workers * rounds {
		if err := <-errs; err != nil {
			failed, last = failed+1, err
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d concurrent updates failed; last error: %v", failed, workers*rounds, last)
	}
	role, err := st.GetRole(ctx, "t1", "r1")
	if err != nil || len(role.Permissions) != 3 {
		t.Errorf("role after concurrent updates: %+v, %v; want exactly one caller's 3 permissions", role, err)
	}
}
