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

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

func testInvitation(id string) *domain.Invitation {
	at := time.UnixMilli(1_700_000_000_000).UTC()
	return &domain.Invitation{ID: id, TenantID: "t1", Email: "ada@example.com", TokenHash: "hash-" + id, InvitedByType: "root",
		ExpiresAt: at.Add(time.Hour), CreatedAt: at, UpdatedAt: at}
}

// TestMySQLInvitationsMigrationResumes stops the migration before and after its
// one statement, as a crash would. The next run must finish it.
func TestMySQLInvitationsMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0018_invitations.sql")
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
			for _, stmt := range append([]string{"DROP TABLE invitations",
				"DELETE FROM schema_migrations WHERE version = '0018_invitations'"}, stmts[:done]...) {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				t.Fatal(err)
			}
			applied, err := st.Migrate(ctx)
			if err != nil || len(applied) != 1 || applied[0] != "0018_invitations" {
				t.Fatalf("first run: applied %v, %v; want [0018_invitations]", applied, err)
			}
			if applied, err := st.Migrate(ctx); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			checkInvitationsGoWithTenant(t, db, st)
		})
	}
}

func TestSQLiteInvitationsGoWithTheirTenant(t *testing.T) {
	db := sqliteDB(t)
	checkInvitationsGoWithTenant(t, db, migrated(t, db, sqlstore.DialectSQLite))
}

// checkInvitationsGoWithTenant: Chabi has no call that deletes a tenant, but an
// operator can do it in the database.
func checkInvitationsGoWithTenant(t *testing.T, db *sql.DB, st store.Store) {
	t.Helper()
	ctx := context.Background()
	inv := testInvitation("i1")
	if err := st.CreateTenant(ctx, &domain.Tenant{ID: "t1", Slug: "acme", Name: "Acme", Status: domain.StatusActive,
		CreatedAt: inv.CreatedAt, UpdatedAt: inv.CreatedAt}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInvitation(ctx, inv); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetInvitation(ctx, "t1", "i1", inv.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM tenants"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetInvitation(ctx, "t1", "i1", inv.CreatedAt); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("an invitation of a deleted tenant: %v, want ErrNotFound", err)
	}
}

// TestSQLiteInvitationRightsDeletedDuringAccept deletes a role or a group just
// before its link to the new user is written, each time that is tried. The
// acceptance must fail, but not as a bad token does, and change nothing.
func TestSQLiteInvitationRightsDeletedDuringAccept(t *testing.T) {
	for links, trigger := range map[string]string{
		"user_roles":         "DELETE FROM roles WHERE id = NEW.role_id",
		"user_group_members": "DELETE FROM user_groups WHERE id = NEW.group_id",
	} {
		t.Run(links, func(t *testing.T) {
			ctx := context.Background()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			db := sqliteDB(t)
			st := migrated(t, db, sqlstore.DialectSQLite)
			inv := testInvitation("i1")
			at := inv.CreatedAt
			must(st.CreateTenant(ctx, &domain.Tenant{ID: "t1", Slug: "acme", Name: "Acme", Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}))
			must(st.CreateRole(ctx, &domain.Role{ID: "r1", TenantID: "t1", Name: "editor", CreatedAt: at, UpdatedAt: at}))
			must(st.CreateGroup(ctx, &domain.Group{ID: "g1", TenantID: "t1", Name: "staff", CreatedAt: at, UpdatedAt: at}))
			_, err := st.CreateInvitation(ctx, inv)
			must(err)
			_, err = db.Exec("CREATE TRIGGER gone BEFORE INSERT ON " + links + " BEGIN " + trigger + "; END")
			must(err)
			a := store.InvitationAcceptance{InvitationID: inv.ID, TokenHash: inv.TokenHash, RoleIDs: []string{"r1"}, GroupIDs: []string{"g1"}, At: at,
				User: &domain.User{ID: "u1", TenantID: "t1", Email: inv.Email, PasswordHash: "h", Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}}
			_, err = st.AcceptInvitation(ctx, a)
			var known *domain.Error
			if err == nil || errors.As(err, &known) {
				t.Fatalf("got %v, want an error that is no domain error", err)
			}
			if _, err := st.GetUser(ctx, "t1", "u1"); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("the user of a failed acceptance: %v, want ErrNotFound", err)
			}
			if got, err := st.GetInvitationByTokenHash(ctx, inv.TokenHash, at); err != nil || got.UserID != "" {
				t.Fatalf("the invitation after a failed acceptance: %+v, %v", got, err)
			}
			_, err = db.Exec("DROP TRIGGER gone")
			must(err)
			out, err := st.AcceptInvitation(ctx, a)
			if err != nil || len(out.SkippedRoles)+len(out.SkippedGroups) != 0 {
				t.Fatalf("the next acceptance: %+v, %v", out, err)
			}
		})
	}
}
