package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLGroupsMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLGroupsMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0016_groups.sql")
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
			for _, stmt := range []string{"DROP TABLE user_group_members", "DROP TABLE user_group_roles",
				"DROP TABLE user_groups", "DELETE FROM schema_migrations WHERE version = '0016_groups'"} {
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
			if err != nil || len(applied) != 1 || applied[0] != "0016_groups" {
				t.Fatalf("first run: applied %v, %v; want [0016_groups]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			var tables int
			if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()
				AND TABLE_NAME IN ('user_groups', 'user_group_roles', 'user_group_members')`).Scan(&tables); err != nil {
				t.Fatal(err)
			}
			if tables != 3 {
				t.Fatalf("%d group tables, want 3", tables)
			}
		})
	}
}

// TestSQLGroupsIgnoreCrossTenantRows stores rows that join two tenants, which
// the store never writes, straight into the tables. Each read must filter the
// group and the role (or user) by tenant on its own, so such a row gives
// nothing.
func TestSQLGroupsIgnoreCrossTenantRows(t *testing.T) {
	ctx := context.Background()
	db := sqliteDB(t)
	st := migrated(t, db, sqlstore.DialectSQLite)
	gs, ok := st.(store.Groups)
	if !ok {
		t.Fatalf("%T does not implement store.Groups", st)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := time.UnixMilli(1000).UTC()
	for _, n := range []string{"1", "2"} {
		tenant := "t" + n
		must(st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: tenant, Name: tenant, Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}))
		must(st.CreateUser(ctx, &domain.User{ID: "u" + n, TenantID: tenant, Email: "a@example.com", Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}))
		must(st.CreateRole(ctx, &domain.Role{ID: "r" + n, TenantID: tenant, Name: "role" + n, CreatedAt: at, UpdatedAt: at}))
		for _, id := range []string{"g", "h"} {
			must(gs.CreateGroup(ctx, &domain.Group{ID: id + n, TenantID: tenant, Name: id + n, CreatedAt: at, UpdatedAt: at}))
		}
	}
	insert := func(stmt string) {
		t.Helper()
		_, err := db.Exec(stmt)
		must(err)
	}
	// u1 is in its own g1, which has the role of tenant 2, and in h2 of
	// tenant 2, which has the role of tenant 1.
	insert("INSERT INTO user_group_members (group_id, user_id, created_at) VALUES ('g1', 'u1', 1), ('h2', 'u1', 1)")
	insert("INSERT INTO user_group_roles (group_id, role_id, created_at) VALUES ('g1', 'r2', 1), ('h2', 'r1', 1)")

	noRoles := func(what, tenant string) {
		t.Helper()
		roles, err := gs.ListEffectiveUserRoles(ctx, tenant, "u1")
		must(err)
		for _, r := range roles {
			t.Errorf("%s: in %s u1 has the role %s: direct %v, groups %v", what, tenant, r.Role.ID, r.Direct, r.Groups)
		}
	}
	for _, tenant := range []string{"t1", "t2"} {
		noRoles("crossed groups", tenant)
		for _, g := range []string{"g1", "h2"} {
			roles, err := gs.ListGroupRoles(ctx, tenant, g)
			must(err)
			if len(roles) != 0 {
				t.Errorf("%s: the group %s lists the role %s", tenant, g, roles[0].ID)
			}
		}
		users, total, err := gs.ListGroupMembers(ctx, tenant, "h2", store.Page{Limit: 10})
		must(err)
		if total != 0 || len(users) != 0 {
			t.Errorf("%s: the group h2 has %d members, want none", tenant, total)
		}
	}
	groups, err := gs.ListUserGroups(ctx, "t1", "u1")
	must(err)
	if len(groups) != 1 || groups[0].ID != "g1" {
		t.Errorf("t1: %d groups of u1, want g1 only", len(groups))
	}
	// Nor can one tenant remove the other's rows.
	if err := gs.UnassignGroupRole(ctx, "t1", "h2", "r1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("UnassignGroupRole: %v, want ErrNotFound", err)
	}
	if err := gs.RemoveGroupMember(ctx, "t1", "h2", "u1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("RemoveGroupMember: %v, want ErrNotFound", err)
	}

	insert("INSERT INTO user_roles (user_id, role_id, created_at) VALUES ('u1', 'r2', 1)")
	noRoles("a crossed direct role", "t1")
}
