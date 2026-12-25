package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
)

// TestMySQLTenantPolicyMigrationResumes stops the migration after each of its
// statements, as a crash would. The next run must finish it.
func TestMySQLTenantPolicyMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0011_tenant_policy.sql")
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
	if len(stmts) != 6 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	drops := []string{
		"ALTER TABLE tenants DROP COLUMN mfa_required",
		"ALTER TABLE tenants DROP COLUMN password_min_length",
		"ALTER TABLE tenants DROP COLUMN max_failed_logins",
		"ALTER TABLE tenants DROP COLUMN lockout_seconds",
		"ALTER TABLE sessions DROP COLUMN auth_methods",
		"ALTER TABLE sso_sessions DROP COLUMN auth_methods",
		"DELETE FROM schema_migrations WHERE version = '0011_tenant_policy'",
	}
	for done := range len(stmts) + 1 {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			for _, stmt := range drops {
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
			if err != nil || len(applied) != 1 || applied[0] != "0011_tenant_policy" {
				t.Fatalf("first run: applied %v, %v; want [0011_tenant_policy]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			roundTripPolicy(t, st, fmt.Sprintf("resume%d", done))
		})
	}
}

// roundTripPolicy writes a tenant with a policy, a session and a shared
// sign-in with methods, and reads them back. Names carry tag, since the
// database is shared between subtests.
func roundTripPolicy(t *testing.T, st store.Store, tag string) {
	t.Helper()
	ctx := context.Background()
	at := time.UnixMilli(1_700_000_000_000)
	tn := &domain.Tenant{ID: security.NewID(), Slug: tag, Name: tag, Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at,
		MFARequired: domain.MFARequiredAdmins, PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 600}
	u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: tag + "@x.test", Name: "N", PasswordHash: "h",
		Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}
	a := &domain.Application{ID: security.NewID(), TenantID: tn.ID, Name: tag, Type: domain.AppConfidential,
		ClientID: "app_" + security.NewID(), ClientSecretHash: "x", RedirectURIs: []string{"https://a.test/cb"},
		AllowedOrigins: []string{"https://a.test"}, AccessTokenTTL: 900, RefreshTokenTTL: 3600,
		Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}
	methods := []string{domain.AuthPassword, domain.AuthTOTP}
	s := &domain.Session{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID, IP: "1.2.3.4",
		UserAgent: "ua", CreatedAt: at, LastUsedAt: at, ExpiresAt: at.Add(time.Hour), AuthMethods: methods}
	x := &domain.SSOSession{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID, ApplicationID: a.ID, TokenHash: "h-" + tag,
		SecurityStamp: "s", AuthTime: at, CreatedAt: at, LastUsedAt: at, ExpiresAt: at.Add(time.Hour), AuthMethods: methods}
	for _, err := range []error{st.CreateTenant(ctx, tn), st.CreateUser(ctx, u), st.CreateApplication(ctx, a),
		st.CreateSession(ctx, s), st.CreateSSOSession(ctx, x)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	gt, err := st.GetTenant(ctx, tn.ID)
	if err != nil || gt.MFARequired != domain.MFARequiredAdmins || gt.PasswordMinLength != 12 || gt.MaxFailedLogins != 3 || gt.LockoutSeconds != 600 {
		t.Fatalf("tenant = %+v, %v", gt, err)
	}
	gs, err := st.GetSession(ctx, s.ID)
	if err != nil || !slices.Equal(gs.AuthMethods, methods) {
		t.Fatalf("session = %+v, %v", gs, err)
	}
	gx, err := st.GetSSOSession(ctx, tn.ID, x.ID)
	if err != nil || !slices.Equal(gx.AuthMethods, methods) {
		t.Fatalf("sso session = %+v, %v", gx, err)
	}
}
