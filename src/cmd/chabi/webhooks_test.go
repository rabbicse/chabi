package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLWebhooksMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLWebhooksMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0014_webhooks.sql")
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
			for _, stmt := range []string{"DROP TABLE webhook_deliveries", "DROP TABLE webhook_outbox",
				"DROP TABLE webhook_endpoints", "DELETE FROM schema_migrations WHERE version = '0014_webhooks'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0014_webhooks" {
				t.Fatalf("first run: applied %v, %v; want [0014_webhooks]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			var tables int
			if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()
				AND TABLE_NAME IN ('webhook_endpoints', 'webhook_outbox', 'webhook_deliveries')`).Scan(&tables); err != nil {
				t.Fatal(err)
			}
			if tables != 3 {
				t.Fatalf("%d webhook tables, want 3", tables)
			}
		})
	}
}

// TestSQLWebhookAuditIsAtomic: the audit event and its outbox row are written
// together or not at all, whichever of the two is refused.
func TestSQLWebhookAuditIsAtomic(t *testing.T) {
	ctx := context.Background()
	st := migrated(t, sqliteDB(t), sqlstore.DialectSQLite)
	w, ok := st.(store.Webhooks)
	if !ok {
		t.Fatalf("%T does not implement store.Webhooks", st)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := time.UnixMilli(1000).UTC()
	must(st.CreateTenant(ctx, &domain.Tenant{ID: "t1", Slug: "acme", Name: "Acme", Status: domain.StatusActive,
		CreatedAt: at, UpdatedAt: at}))
	event := func(id string) *domain.AuditEvent {
		return &domain.AuditEvent{ID: id, TenantID: "t1", Type: "a.b", CreatedAt: at}
	}
	row := func(id string) *domain.WebhookEvent {
		return &domain.WebhookEvent{ID: id, TenantID: "t1", Type: "a.b", Payload: "{}", CreatedAt: at,
			ExpiresAt: at.Add(time.Hour)}
	}
	must(w.AppendAuditEventWithOutbox(ctx, event("e1"), row("e1")))
	// The outbox row is refused: the event must not stay.
	if err := w.AppendAuditEventWithOutbox(ctx, event("e2"), row("e1")); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("a second outbox row of one ID: %v, want ErrConflict", err)
	}
	// The event is refused: the row must not stay.
	must(st.AppendAuditEvent(ctx, event("e3")))
	if err := w.AppendAuditEventWithOutbox(ctx, event("e3"), row("e3")); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("a second event of one ID: %v, want ErrConflict", err)
	}

	events, _, err := st.ListAuditEvents(ctx, "t1", store.AuditFilter{}, store.Page{Limit: 10})
	must(err)
	var ids []string
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"e1", "e3"}) {
		t.Fatalf("audit events = %v, want e1 and e3", ids)
	}
	rows, err := w.ClaimWebhookEvents(ctx, at, at.Add(time.Minute), "c", 10)
	must(err)
	if len(rows) != 1 || rows[0].ID != "e1" {
		t.Fatalf("outbox rows = %d, want the one of e1", len(rows))
	}
}
