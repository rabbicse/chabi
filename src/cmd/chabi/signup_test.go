package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLSignUpMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it, and tenants from
// before it must read as open.
func TestMySQLSignUpMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0019_sign_up.sql")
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
	if len(stmts) != 1 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			ctx := context.Background()
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			at := time.UnixMilli(1_700_000_000_000)
			tenant := func(slug, signUp string) *domain.Tenant {
				return &domain.Tenant{ID: security.NewID(), Slug: slug, Name: slug, Status: domain.StatusActive,
					CreatedAt: at, UpdatedAt: at, SignUp: signUp}
			}
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				t.Fatal(err)
			}
			old := tenant(fmt.Sprintf("old%d", done), domain.SignUpInvited)
			if err := st.CreateTenant(ctx, old); err != nil {
				t.Fatal(err)
			}
			for _, stmt := range append([]string{"ALTER TABLE tenants DROP COLUMN sign_up",
				"DELETE FROM schema_migrations WHERE version = '0019_sign_up'"}, stmts[:done]...) {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			applied, err := st.Migrate(ctx)
			if err != nil || len(applied) != 1 || applied[0] != "0019_sign_up" {
				t.Fatalf("first run: applied %v, %v; want [0019_sign_up]", applied, err)
			}
			if applied, err := st.Migrate(ctx); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			if got, err := st.GetTenant(ctx, old.ID); err != nil || got.SignUp != domain.SignUpOpen {
				t.Fatalf("a tenant from before the migration = %+v, %v; want sign_up open", got, err)
			}
			closed := tenant(fmt.Sprintf("new%d", done), domain.SignUpInvited)
			if err := st.CreateTenant(ctx, closed); err != nil {
				t.Fatal(err)
			}
			if got, err := st.GetTenant(ctx, closed.ID); err != nil || got.SignUp != domain.SignUpInvited {
				t.Fatalf("a tenant with sign_up invited = %+v, %v", got, err)
			}
		})
	}
}
