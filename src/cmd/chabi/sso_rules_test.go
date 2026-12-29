package main

import (
	"testing"

	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// The single sign-on suite of the service (internal/service/ssotest) on the
// SQL backends: the same rules and timing cases that the memory store passes,
// on SQLite, PostgreSQL, PostgreSQL through PgBouncer, and MySQL. Each runner
// opens its stores the way the matching storage conformance runner does.
//
// Single sign-on is not ready to use and has not been independently reviewed.
// Passing these tests does not change that.

// TestSQLiteSSORules runs the suite against a real SQLite file for each world.
func TestSQLiteSSORules(t *testing.T) {
	ssotest.Run(t, func(t *testing.T) store.Store { return migrated(t, sqliteDB(t), sqlstore.DialectSQLite) })
}

// TestPostgresSSORules runs the suite against PostgreSQL when
// CHABI_TEST_POSTGRES_DSN is set; each world gets its own schema.
func TestPostgresSSORules(t *testing.T) {
	serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")
	ssotest.Run(t, func(t *testing.T) store.Store { return migrated(t, postgresDB(t), sqlstore.DialectPostgres) })
}

// TestPgBouncerSSORules runs the suite through PgBouncer in transaction
// pooling mode when CHABI_TEST_PGBOUNCER_DSN is set. The pooler has fewer
// server connections than the test has clients, so a request that held a
// connection while another request of the suite ran at one of its steps
// would stop here.
func TestPgBouncerSSORules(t *testing.T) {
	ssotest.Run(t, pgBouncerStores(t))
}

// TestMySQLSSORules runs the suite against MySQL when CHABI_TEST_MYSQL_DSN is
// set; each world gets its own database.
func TestMySQLSSORules(t *testing.T) {
	serviceDSN(t, "CHABI_TEST_MYSQL_DSN")
	ssotest.Run(t, func(t *testing.T) store.Store { return migrated(t, mysqlDB(t), sqlstore.DialectMySQL) })
}
