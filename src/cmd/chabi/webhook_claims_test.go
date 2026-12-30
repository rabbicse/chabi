package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// The tests in this file count the rows that a claim reads, as the database
// counts them. However long the backlog of one tenant is, a claim that leaves
// it out must not walk through it.

const (
	claimBacklog = 5000
	// claimMaxReads is far above what a claim needs and far below the backlog.
	claimMaxReads = 2500
)

func TestPostgresWebhookClaimReadsAreBounded(t *testing.T) {
	db := postgresDB(t)
	st := migrated(t, db, sqlstore.DialectPostgres)
	seedClaimBacklog(t, db, st)
	if _, err := db.Exec("ANALYZE webhook_deliveries, webhook_endpoints"); err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1) // the counts of a connection are flushed by itself
	total := func() (n int) {
		if _, err := db.Exec("SELECT pg_stat_force_next_flush()"); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT COALESCE(SUM(seq_tup_read + COALESCE(idx_tup_fetch, 0)), 0)
			FROM pg_stat_user_tables WHERE schemaname = current_schema()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	checkClaimReads(t, st, func(claim func()) int {
		before := total()
		claim()
		return total() - before
	})
}

func TestMySQLWebhookClaimReadsAreBounded(t *testing.T) {
	db := mysqlDB(t)
	st := migrated(t, db, sqlstore.DialectMySQL)
	seedClaimBacklog(t, db, st)
	db.SetMaxOpenConns(1) // the counts are those of one session
	// InnoDB can check a condition on an index entry by itself, and MySQL counts
	// only the entries that pass. Without that, it counts every one.
	if _, err := db.Exec("SET SESSION optimizer_switch = 'index_condition_pushdown=off'"); err != nil {
		t.Fatal(err)
	}
	total := func() (n int) {
		rows, err := db.Query("SHOW SESSION STATUS LIKE 'Handler_read%'")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var v int
			if err := rows.Scan(&name, &v); err != nil {
				t.Fatal(err)
			}
			n += v
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	checkClaimReads(t, st, func(claim func()) int {
		first := total()
		before := total()
		claim()
		return total() - before - (before - first) // reading the counts counts too
	})
	var switches string
	if err := db.QueryRow("SELECT @@SESSION.optimizer_switch").Scan(&switches); err != nil ||
		!strings.Contains(switches, "index_condition_pushdown=off") {
		t.Fatalf("the counts were not those of the session that was set up: %s, %v", switches, err)
	}
}

// TestMySQLWebhookClaimPlans has MySQL run the queries of a claim again and say
// what each step read. The plans are in the output of go test -v.
func TestMySQLWebhookClaimPlans(t *testing.T) {
	dsn := server.MySQLDSN(mysqlDatabase(t))
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	seedClaimBacklog(t, db, migrated(t, db, sqlstore.DialectMySQL))
	for _, query := range claimQueries(t, db, dsn, sqlstore.DialectMySQL) {
		var plan string
		if err := db.QueryRow("EXPLAIN ANALYZE " + query).Scan(&plan); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		t.Logf("%s\n%s", query, plan)
		if !strings.Contains(plan, "idx_webhook_deliveries_") || strings.Contains(plan, "Table scan on d") || strings.Contains(plan, "Sort: d.") {
			t.Errorf("a claim sorts or scans deliveries: %s", query)
		}
	}
}

// Every query of a claim reads the deliveries through the index made for it.
func TestSQLiteWebhookClaimPlans(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "chabi.db") + "?_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	seedClaimBacklog(t, db, migrated(t, db, sqlstore.DialectSQLite))
	byDue, byEndpoint := 0, 0
	for _, query := range claimQueries(t, db, dsn, sqlstore.DialectSQLite) {
		rows, err := db.Query("EXPLAIN QUERY PLAN " + query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, parent, unused int
			var step string
			if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.HasPrefix(step, "SEARCH d USING INDEX idx_webhook_deliveries_due (state=?"):
				byDue++
			case strings.HasPrefix(step, "SEARCH d USING INDEX idx_webhook_deliveries_endpoint_due (endpoint_id=? AND state=?"):
				byEndpoint++
			case strings.HasPrefix(step, "SEARCH d"), strings.HasPrefix(step, "SCAN d"):
				t.Errorf("%s\nreads the deliveries by %q", query, step)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	if byDue == 0 || byEndpoint == 0 {
		t.Errorf("%d reads by due time and %d by endpoint, want both", byDue, byEndpoint)
	}
}

// claimQueries returns the queries that a claim behind a backlog sent to find
// its candidates.
func claimQueries(t *testing.T, db *sql.DB, dsn, dialect string) []string {
	t.Helper()
	spied, spy := spyOn(t, db, dsn)
	st, err := sqlstore.New(spied, dialect)
	if err != nil {
		t.Fatal(err)
	}
	_, ids := claimFrom(t, st, func(claim func()) int { claim(); return 1 }, "long")
	if len(ids) != 5 {
		t.Fatalf("claimed %v, want 5", ids)
	}
	var found []string
	for _, query := range spy.take() {
		if strings.Contains(query, "ORDER BY") {
			found = append(found, query)
		}
	}
	if len(found) < 4 {
		t.Fatalf("saw %d queries, want the two windows, the endpoints and their deliveries", len(found))
	}
	return found
}

var sqliteRowsRead atomic.Int64

func init() {
	sqlite.MustRegisterScalarFunction("test_counted", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		sqliteRowsRead.Add(1)
		return args[0], nil
	})
}

// SQLite does not count rows. The test puts a view in place of the table, whose
// lease and tenant pass through a function that counts. A claim cannot update
// the view, so only the one that finds nothing is counted. It cannot count what
// another index would pass over: TestSQLiteWebhookClaimPlans fails without the
// index of the endpoints.
func TestSQLiteWebhookClaimReadsAreBounded(t *testing.T) {
	db := sqliteDB(t)
	st := migrated(t, db, sqlstore.DialectSQLite)
	seedClaimBacklog(t, db, st)
	checkClaimReads(t, st, func(claim func()) int {
		claim()
		return 1 // not counted
	})
	for _, stmt := range []string{
		"ALTER TABLE webhook_deliveries RENAME TO real_deliveries",
		`CREATE VIEW webhook_deliveries AS SELECT id, endpoint_id, test_counted(tenant_id) AS tenant_id, state,
			next_attempt_at, test_counted(lease_until) AS lease_until FROM real_deliveries`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	checkIdleClaimReads(t, st, func(claim func()) int {
		before := sqliteRowsRead.Load()
		claim()
		return int(sqliteRowsRead.Load() - before)
	})
}

// seedClaimBacklog gives the tenant "long" a backlog that is due first. "old"
// has a long history, as many deliveries that wait for another attempt, and two
// that are due. "own" has a backlog that is due last. "later" has only deliveries
// that wait, at first for less long than those of "old".
func seedClaimBacklog(t *testing.T, db *sql.DB, st store.Store) {
	t.Helper()
	ctx, at := context.Background(), time.UnixMilli(1000).UTC()
	for _, id := range []string{"long", "old", "own", "later"} {
		if err := st.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: id, Name: id, Status: domain.StatusActive,
			CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateWebhookEndpoint(ctx, &domain.WebhookEndpoint{ID: id, TenantID: id, URL: "https://hooks.example/",
			EventTypes: []string{"*"}, Status: domain.WebhookActive, CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(tenant, kind, state string, n, due int) {
		t.Helper()
		for from := 0; from < n; from += 500 {
			var rows []string
			for i := from; i < min(n, from+500); i++ {
				rows = append(rows, fmt.Sprintf("('%s-%s-%04d', '%s', '%s', 'e', 'a.b', '{}', '%s', 0, %d, '', 0, 0, '', 1000, NULL, 9000000000)",
					tenant, kind, i, tenant, tenant, state, due+i))
			}
			if _, err := db.Exec("INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id, event_type, payload, " +
				"state, attempts, next_attempt_at, lease_token, lease_until, last_status, last_error, created_at, finished_at, " +
				"expires_at) VALUES " + strings.Join(rows, ", ")); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("long", "due", domain.DeliveryPending, claimBacklog, 1000)
	add("old", "sent", domain.DeliveryDelivered, claimBacklog, 1000)
	add("old", "waits", domain.DeliveryPending, claimBacklog, 1_000_000)
	add("old", "due", domain.DeliveryPending, 2, 10_000)
	add("own", "due", domain.DeliveryPending, claimBacklog, 11_000)
	add("later", "waits", domain.DeliveryPending, claimBacklog, 900_000)
}

// checkClaimReads claims for the tenants other than "long". reads runs a claim
// and returns how many rows it read.
func checkClaimReads(t *testing.T, st store.Store, reads func(claim func()) int) {
	t.Helper()
	n, ids := claimFrom(t, st, reads, "long")
	if want := []string{"old-due-0000", "old-due-0001", "own-due-0000", "own-due-0001", "own-due-0002"}; !slices.Equal(ids, want) {
		t.Errorf("claimed %v, want %v", ids, want)
	}
	if n < 1 || n > claimMaxReads {
		t.Errorf("a claim behind a backlog of %d read %d rows, want at most %d", claimBacklog, n, claimMaxReads)
	}
	checkIdleClaimReads(t, st, reads)
}

// checkIdleClaimReads makes claims that find nothing: only the tenants that are
// left out have something due, and then, at an earlier time, nobody has.
func checkIdleClaimReads(t *testing.T, st store.Store, reads func(claim func()) int) {
	t.Helper()
	for _, c := range []struct {
		at   int64
		skip []string
	}{{claimTime, []string{"long", "own"}}, {500, []string{"long"}}, {500, nil}} {
		n, ids := claimAt(t, st, reads, c.at, c.skip...)
		if len(ids) != 0 {
			t.Errorf("claimed %v, want nothing", ids)
		}
		if n < 1 || n > claimMaxReads {
			t.Errorf("a claim that finds nothing read %d rows, want at most %d", n, claimMaxReads)
		}
	}
}

// claimTime is when the backlogs are due, and what waits is not.
const claimTime = 100_000

func claimFrom(t *testing.T, st store.Store, reads func(claim func()) int, skip ...string) (int, []string) {
	t.Helper()
	return claimAt(t, st, reads, claimTime, skip...)
}

func claimAt(t *testing.T, st store.Store, reads func(claim func()) int, at int64, skip ...string) (int, []string) {
	t.Helper()
	now := time.UnixMilli(at).UTC()
	ids := []string{}
	n := reads(func() {
		got, err := st.ClaimWebhookDeliveries(context.Background(), now, now.Add(time.Minute), "c", 5, skip)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got {
			ids = append(ids, d.ID)
		}
	})
	t.Logf("skipping %v at %d: %d rows read, %d claimed", skip, at, n, len(ids))
	return n, ids
}

// A crash can leave the index without the record of its migration. The next run
// must accept that.
func TestMySQLWebhookClaimsMigrationResumes(t *testing.T) {
	db := mysqlDB(t)
	st := migrated(t, db, sqlstore.DialectMySQL)
	if _, err := db.Exec("DELETE FROM schema_migrations WHERE version = '0020_webhook_claims'"); err != nil {
		t.Fatal(err)
	}
	applied, err := st.(*sqlstore.Store).Migrate(context.Background())
	if err != nil || !slices.Equal(applied, []string{"0020_webhook_claims"}) {
		t.Fatalf("applied %v, %v; want [0020_webhook_claims]", applied, err)
	}
	var columns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE()
		AND INDEX_NAME = 'idx_webhook_deliveries_endpoint_due'`).Scan(&columns); err != nil || columns != 4 {
		t.Fatalf("the index has %d columns, %v; want 4", columns, err)
	}
}
