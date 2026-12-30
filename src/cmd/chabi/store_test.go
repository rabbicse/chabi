package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

// TestSQLiteConformance runs the storage suite against a real SQLite file.
func TestSQLiteConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return migrated(t, sqliteDB(t), sqlstore.DialectSQLite) })
}

// sqliteDB creates an empty database file.
func sqliteDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "chabi.db") +
		"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

var schemaSeq atomic.Int64

// serviceDSN returns the DSN in environment variable name. When it is unset the
// test fails if CHABI_TEST_REQUIRE_SERVICES=1 (as in CI) and is skipped otherwise.
func serviceDSN(t *testing.T, name string) string {
	t.Helper()
	if dsn := os.Getenv(name); dsn != "" {
		return dsn
	}
	if os.Getenv("CHABI_TEST_REQUIRE_SERVICES") == "1" {
		t.Fatalf("%s is not set, but CHABI_TEST_REQUIRE_SERVICES=1 requires this service", name)
	}
	t.Skipf("set %s to run this test", name)
	return ""
}

// TestPostgresConformance runs the same suite against PostgreSQL when
// CHABI_TEST_POSTGRES_DSN is set; each subtest gets its own schema.
func TestPostgresConformance(t *testing.T) {
	serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")
	storetest.Run(t, func(t *testing.T) store.Store { return migrated(t, postgresDB(t), sqlstore.DialectPostgres) })
}

// postgresDB opens an empty schema of its own: see postgresSchema.
func postgresDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", postgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// postgresSchema creates an empty schema on the server named by
// CHABI_TEST_POSTGRES_DSN, drops it when the test ends, and returns its DSN.
func postgresSchema(t *testing.T) string {
	t.Helper()
	dsn := serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("chabi_test_%d_%d", os.Getpid(), schemaSeq.Add(1))
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		admin.Close()
	})
	sep := "?"
	if contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema
}

func migrated(t *testing.T, db *sql.DB, dialect string) store.Store {
	t.Helper()
	st, err := sqlstore.New(db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.Migrate(context.Background())
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(applied) == 0 {
		t.Fatal("no migrations were applied to an empty database")
	}
	again, err := st.Migrate(context.Background())
	if err != nil || len(again) != 0 {
		t.Fatalf("migrations are not idempotent: applied=%v err=%v", again, err)
	}
	return st
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestPgBouncerConformance runs the storage suite through PgBouncer in
// transaction pooling mode when CHABI_TEST_PGBOUNCER_DSN is set. In that mode
// consecutive statements may land on different server connections, so this
// proves the store needs no session state: no named prepared statements, no
// session advisory locks, no SET.
func TestPgBouncerConformance(t *testing.T) {
	storetest.Run(t, pgBouncerStores(t))
}

// pgBouncerStores connects through PgBouncer, migrates, and returns the
// function that hands a suite its stores: one shared schema, emptied each
// time a store is asked for.
func pgBouncerStores(t *testing.T) func(t *testing.T) store.Store {
	t.Helper()
	dsn := serviceDSN(t, "CHABI_TEST_PGBOUNCER_DSN")
	db, err := sql.Open("pgx", server.PgBouncerDSN(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(20) // more client connections than the pooler has server connections
	st, err := sqlstore.New(db, sqlstore.DialectPostgres)
	if err != nil {
		t.Fatal(err)
	}
	// Several instances migrating at once must not collide.
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { _, err := st.Migrate(context.Background()); errs <- err }()
	}
	for i := 0; i < 4; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent migration through the pooler: %v", err)
		}
	}
	return func(t *testing.T) store.Store {
		// One shared schema: empty it between subtests. tenants cascades to
		// every table that hangs off it; idempotency_keys, dpop_proofs and
		// webhook_outbox have no foreign key, so they are named.
		if _, err := db.Exec("TRUNCATE tenants, idempotency_keys, dpop_proofs, webhook_outbox CASCADE"); err != nil {
			t.Fatal(err)
		}
		return noClose{st}
	}
}

// noClose keeps the shared pool open across subtests. It embeds the concrete
// type, so that an interface which is not part of store.Store is not hidden.
type noClose struct{ *sqlstore.Store }

func (noClose) Close() error { return nil }

// TestAdminRenameMigration checks migration 0004 on a database written by
// Keyora: the built-in admin permission and role get their Chabi names, and a
// tenant's own permission that was already called chabi:admin is moved out of
// the way so it cannot start granting administrator access.
func TestAdminRenameMigration(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "chabi.db")+"?_pragma=foreign_keys(1)")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		checkAdminRename(t, db, sqlstore.DialectSQLite)
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")
		admin, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		schema := fmt.Sprintf("chabi_rename_%d_%d", os.Getpid(), schemaSeq.Add(1))
		if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
			t.Fatal(err)
		}
		sep := "?"
		if contains(dsn, "?") {
			sep = "&"
		}
		db, err := sql.Open("pgx", dsn+sep+"search_path="+schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			db.Close()
			admin.Exec("DROP SCHEMA " + schema + " CASCADE")
			admin.Close()
		})
		checkAdminRename(t, db, sqlstore.DialectPostgres)
	})
	// PgBouncer exposes one shared schema, so this subtest empties and
	// re-migrates it, and must not run in parallel with other tests.
	t.Run("pgbouncer", func(t *testing.T) {
		db, err := sql.Open("pgx", server.PgBouncerDSN(serviceDSN(t, "CHABI_TEST_PGBOUNCER_DSN")))
		if err != nil {
			t.Fatal(err)
		}
		// Registered before anything changes data, so it runs however the test
		// ends: leave the shared schema fully migrated and empty. Each step is
		// attempted even if an earlier one failed.
		t.Cleanup(func() {
			if _, err := db.Exec("TRUNCATE tenants CASCADE"); err != nil {
				t.Errorf("cleanup: truncate: %v", err)
			}
			if st, err := sqlstore.New(db, sqlstore.DialectPostgres); err != nil {
				t.Errorf("cleanup: open store: %v", err)
			} else if _, err := st.Migrate(context.Background()); err != nil {
				t.Errorf("cleanup: migrate: %v", err)
			}
			if err := db.Close(); err != nil {
				t.Errorf("cleanup: close: %v", err)
			}
		})
		st, err := sqlstore.New(db, sqlstore.DialectPostgres)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Migrate(context.Background()); err != nil {
			t.Fatalf("migrate the shared schema: %v", err)
		}
		// Start from empty data; truncating first also lets 0004 run again
		// even if leftover rows made an earlier run fail.
		if _, err := db.Exec("TRUNCATE tenants CASCADE"); err != nil {
			t.Fatal(err)
		}
		checkAdminRename(t, db, sqlstore.DialectPostgres)
	})
}

func checkAdminRename(t *testing.T, db *sql.DB, dialect string) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlstore.New(db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Roll the schema back to "before 0004" and write what Keyora would have.
	for _, stmt := range []string{
		`DELETE FROM schema_migrations WHERE version = '0004_rename_admin_to_chabi'`,
		`INSERT INTO tenants (id, slug, name, status, created_at, updated_at) VALUES ('t1', 'acme', 'Acme', 'active', 0, 0)`,
		`INSERT INTO permissions (id, tenant_id, name, description, created_at) VALUES ('p-admin', 't1', 'keyora:admin', 'built in', 0)`,
		`INSERT INTO permissions (id, tenant_id, name, description, created_at) VALUES ('p-fake', 't1', 'chabi:admin', 'made by the tenant', 0)`,
		`INSERT INTO permissions (id, tenant_id, name, description, created_at) VALUES ('p-upper', 't1', 'CHABI:Reports', 'made by the tenant', 0)`,
		`INSERT INTO permissions (id, tenant_id, name, description, created_at) VALUES ('p-notes', 't1', 'notes:read', 'made by the tenant', 0)`,
		`INSERT INTO roles (id, tenant_id, name, description, created_at, updated_at) VALUES ('r-admin', 't1', 'keyora-admin', 'built in', 0, 0)`,
		`INSERT INTO roles (id, tenant_id, name, description, created_at, updated_at) VALUES ('r-fake', 't1', 'chabi-admin', 'made by the tenant', 0, 0)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	applied, err := st.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0] != "0004_rename_admin_to_chabi" {
		t.Fatalf("applied = %v", applied)
	}
	want := map[string]string{
		"SELECT name FROM permissions WHERE id = 'p-admin'": "chabi:admin",
		"SELECT name FROM permissions WHERE id = 'p-fake'":  "custom-chabi:admin",
		"SELECT name FROM permissions WHERE id = 'p-upper'": "custom-CHABI:Reports",
		"SELECT name FROM permissions WHERE id = 'p-notes'": "notes:read",
		"SELECT name FROM roles WHERE id = 'r-admin'":       "chabi-admin",
		"SELECT name FROM roles WHERE id = 'r-fake'":        "custom-chabi-admin",
	}
	for q, w := range want {
		var got string
		if err := db.QueryRowContext(ctx, q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got != w {
			t.Errorf("%s = %q, want %q", q, got, w)
		}
	}
}
