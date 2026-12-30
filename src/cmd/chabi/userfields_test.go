package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// undoUserFields puts a migrated database back to before the migration, with
// all the others still applied, those with a higher number too.
func undoUserFields(t *testing.T, db *sql.DB, version string) {
	t.Helper()
	for _, stmt := range []string{"ALTER TABLE applications DROP COLUMN token_fields", "ALTER TABLE users DROP COLUMN fields",
		"DROP TABLE user_fields", "DELETE FROM schema_migrations WHERE version = '" + version + "'"} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

// TestMySQLUserFieldsMigrationResumes stops the migration after each of its
// statements but the last, as a crash would. The next run must finish it.
func TestMySQLUserFieldsMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0017_user_fields.sql")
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
	for done := range len(stmts) {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			undoUserFields(t, db, "0017_user_fields")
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
			if err != nil || len(applied) != 1 || applied[0] != "0017_user_fields" {
				t.Fatalf("first run: applied %v, %v; want [0017_user_fields]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			for _, query := range []string{"SELECT fields FROM users", "SELECT token_fields FROM applications",
				"SELECT id, tenant_id, name, label, type, options, max_length, edit, visible_to_user, required_at_sign_up, created_at, updated_at FROM user_fields"} {
				rows, err := db.Query(query)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				rows.Close()
			}
		})
	}
}

func TestMySQLUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, mysqlDB(t), sqlstore.DialectMySQL, "0017_user_fields")
}

func TestPostgresUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, postgresDB(t), sqlstore.DialectPostgres, "0020_user_fields")
}

func TestSQLiteUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, sqliteDB(t), sqlstore.DialectSQLite, "0020_user_fields")
}

// checkUserFieldsMigration migrates a database that has a user and an
// application. They must read back as they were, without values and token
// fields, and take both in an update.
func checkUserFieldsMigration(t *testing.T, db *sql.DB, dialect, version string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st := migrated(t, db, dialect)
	undoUserFields(t, db, version)
	insertOldRecords(t, db)
	applied, err := st.(*sqlstore.Store).Migrate(ctx)
	if err != nil || len(applied) != 1 || applied[0] != version {
		t.Fatalf("applied %v, %v; want [%s]", applied, err, version)
	}

	checkOldRecords(t, st)
	u, err := st.GetUser(ctx, "t1", "u1")
	must(err)
	if len(u.Fields) != 0 {
		t.Errorf("the old user has the values %q, want none", u.Fields)
	}
	a, err := st.GetApplication(ctx, "t1", "a1")
	must(err)
	if a.TokenFields == nil || len(a.TokenFields) != 0 {
		t.Errorf("the old application has the token fields %#v, want an empty list", a.TokenFields)
	}

	f := &domain.UserField{ID: "f1", TenantID: "t1", Name: "team", Label: "Team", Type: domain.UserFieldString,
		MaxLength: 200, Edit: domain.UserFieldEditAdmin, CreatedAt: time.UnixMilli(3000), UpdatedAt: time.UnixMilli(3000)}
	must(st.CreateUserField(ctx, f))
	before := u.UpdatedAt
	u.Fields, u.UpdatedAt = map[string]json.RawMessage{"f1": json.RawMessage(`"<é>"`)}, time.UnixMilli(3000)
	must(st.UpdateUser(ctx, u, before))
	before = a.UpdatedAt
	a.TokenFields, a.UpdatedAt = []string{"f1"}, time.UnixMilli(3000)
	must(st.UpdateApplication(ctx, a, before))
	u, err = st.GetUser(ctx, "t1", "u1")
	must(err)
	a, err = st.GetApplication(ctx, "t1", "a1")
	must(err)
	if len(u.Fields) != 1 || string(u.Fields["f1"]) != `"<é>"` || !slices.Equal(a.TokenFields, []string{"f1"}) {
		t.Errorf("after an update: the values %q and the token fields %q", u.Fields, a.TokenFields)
	}
}
