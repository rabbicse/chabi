// Package storetest is the conformance suite every store.Store must pass.
// Running one suite against every backend is what keeps them interchangeable.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

var ctx = context.Background()

func ts(offset time.Duration) time.Time {
	return time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC).Add(offset)
}

type fixture struct {
	t  *testing.T
	st store.Store
}

func (f fixture) tenant(slug string) *domain.Tenant {
	f.t.Helper()
	tn := &domain.Tenant{ID: security.NewID(), Slug: slug, Name: slug, Status: domain.StatusActive, CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(f.t, f.st.CreateTenant(ctx, tn))
	return tn
}

func (f fixture) user(tenantID, email string) *domain.User {
	f.t.Helper()
	u := &domain.User{ID: security.NewID(), TenantID: tenantID, Email: email, Name: "N", PasswordHash: "h",
		Status: domain.StatusActive, CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(f.t, f.st.CreateUser(ctx, u))
	return u
}

func (f fixture) app(tenantID, name string) *domain.Application {
	f.t.Helper()
	a := &domain.Application{ID: security.NewID(), TenantID: tenantID, Name: name, Type: domain.AppConfidential,
		ClientID: "app_" + security.NewID(), ClientSecretHash: "x", RedirectURIs: []string{"https://a.test/cb"},
		AllowedOrigins: []string{"https://" + name + ".test"}, AccessTokenTTL: 900, RefreshTokenTTL: 3600,
		Status: domain.StatusActive, CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(f.t, f.st.CreateApplication(ctx, a))
	return a
}

func (f fixture) session(u *domain.User, a *domain.Application) *domain.Session {
	f.t.Helper()
	s := &domain.Session{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID, IP: "1.2.3.4",
		UserAgent: "ua", CreatedAt: ts(0), LastUsedAt: ts(0), ExpiresAt: ts(time.Hour)}
	must(f.t, f.st.CreateSession(ctx, s))
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

// Run executes the suite. newStore must return an empty store each call.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	tests := map[string]func(*testing.T, fixture){
		"Tenants":                           testTenants,
		"Applications":                      testApplications,
		"Users":                             testUsers,
		"UserIDsAreUnique":                  testUserIDsAreUnique,
		"LoginCounters":                     testLoginCounters,
		"RolesAndPermissions":               testRoles,
		"ApplicationRoles":                  testApplicationRoles,
		"Sessions":                          testSessions,
		"RefreshTokens":                     testRefreshTokens,
		"RefreshTokenRace":                  testRefreshRace,
		"VerificationTokens":                testVerificationTokens,
		"VerificationTokenRead":             testVerificationTokenRead,
		"AuthorizationCodes":                testAuthorizationCodes,
		"LegacyCredentials":                 testLegacyCredentials,
		"Audit":                             testAudit,
		"AuditTimeFilter":                   testAuditTimeFilter,
		"AuditExport":                       testAuditExport,
		"TenantIsolation":                   testIsolation,
		"CascadeAndExpiry":                  testCascade,
		"HostileInputIsStored":              testHostileInput,
		"NoOpUpdates":                       testNoOpUpdates,
		"ExactTextMatching":                 testExactText,
		"RecreatedNames":                    testRecreatedNames,
		"MFA":                               testMFA,
		"MFARace":                           testMFARace,
		"MFASpentTokens":                    testMFASpentTokens,
		"MFASpendRace":                      testMFASpendRace,
		"SSOSettings":                       testSSOSettings,
		"SSOSessionLinks":                   testSSOSessionLinks,
		"SSOSessions":                       testSSOSessions,
		"SSORenewRace":                      testSSORenewRace,
		"SSOEnd":                            testSSOEnd,
		"SSOEndRace":                        testSSOEndRace,
		"SSODeletes":                        testSSODeletes,
		"SSOCleanup":                        testSSOCleanup,
		"OPAQUERecords":                     testOPAQUERecords,
		"OPAQUELogins":                      testOPAQUELogins,
		"OPAQUEConsumeRace":                 testOPAQUEConsumeRace,
		"OPAQUEDeletes":                     testOPAQUEDeletes,
		"Devices":                           testDevices,
		"DeviceSessions":                    testDeviceSessions,
		"DeviceRemovalRace":                 testDeviceRemovalRace,
		"TenantMFARememberDays":             testTenantMFARememberDays,
		"TenantPolicy":                      testTenantPolicy,
		"TenantSignUp":                      testTenantSignUp,
		"SessionAuthMethods":                testSessionAuthMethods,
		"SSOSessionAuthMethods":             testSSOSessionAuthMethods,
		"WebAuthnApplicationFields":         testWebAuthnApplicationFields,
		"WebAuthnCredentials":               testWebAuthnCredentials,
		"WebAuthnCredentialIDsAreUnique":    testWebAuthnCredentialIDsAreUnique,
		"WebAuthnDeadKeys":                  testWebAuthnDeadKeys,
		"WebAuthnUseRace":                   testWebAuthnUseRace,
		"WebAuthnChallenges":                testWebAuthnChallenges,
		"WebAuthnChallengeRace":             testWebAuthnChallengeRace,
		"WebAuthnDeletes":                   testWebAuthnDeletes,
		"Passkeys":                          testPasskeys,
		"PasskeyCredentialIDsAreUnique":     testPasskeyCredentialIDsAreUnique,
		"PasskeyUseRace":                    testPasskeyUseRace,
		"PasskeyChallenges":                 testPasskeyChallenges,
		"PasskeyDeletes":                    testPasskeyDeletes,
		"CredentialExistsAcrossTables":      testCredentialExistsAcrossTables,
		"IdentityProviders":                 testIdentityProviders,
		"ExternalIdentities":                testExternalIdentities,
		"ExternalIdentitiesAreUnique":       testExternalIdentitiesAreUnique,
		"ExternalIdentityRace":              testExternalIdentityRace,
		"IdentityProviderOIDCFields":        testIdentityProviderOIDCFields,
		"ExternalIdentityIssuer":            testExternalIdentityIssuer,
		"ExternalLogins":                    testExternalLogins,
		"ExternalLoginRace":                 testExternalLoginRace,
		"ExternalDeletes":                   testExternalDeletes,
		"UsersWithoutPassword":              testUsersWithoutPassword,
		"ConditionalUpdate":                 testConditionalUpdate,
		"ConditionalUpdateRace":             testConditionalUpdateRace,
		"PutIdentityProviderMustNotExist":   testPutIdentityProviderMustNotExist,
		"IdempotencyRecords":                testIdempotencyRecords,
		"IdempotencyReserveIsAtomic":        testIdempotencyReserveIsAtomic,
		"IdempotencyTakeoverFencesOldToken": testIdempotencyTakeoverFencesOldToken,
		"IdempotencyExpiry":                 testIdempotencyExpiry,
		"RepresentationsRoundTrip":          testRepresentationsRoundTrip,
		"CursorPaging":                      testCursorPaging,
		"WebhookEndpoints":                  testWebhookEndpoints,
		"WebhookEndpointIsolation":          testWebhookEndpointIsolation,
		"WebhookEndpointResults":            testWebhookEndpointResults,
		"WebhookDisableRace":                testWebhookDisableRace,
		"WebhookOutbox":                     testWebhookOutbox,
		"WebhookEventClaimRace":             testWebhookEventClaimRace,
		"WebhookDeliveries":                 testWebhookDeliveries,
		"WebhookDeliveryClaimRace":          testWebhookDeliveryClaimRace,
		"WebhookLeaseFencesOldToken":        testWebhookLeaseFencesOldToken,
		"WebhookDeletes":                    testWebhookDeletes,
		"WebhookExpiry":                     testWebhookExpiry,
		"WebhookTiedPages":                  testWebhookTiedPages,
		"WebhookClaimOrder":                 testWebhookClaimOrder,
		"WebhookClaimSkipsTenants":          testWebhookClaimSkipsTenants,
		"WebhookClaimBehindBacklog":         testWebhookClaimBehindBacklog,
		"WebhookFinishClearsLease":          testWebhookFinishClearsLease,
		"WebhookFinishedClaimRace":          testWebhookFinishedClaimRace,
		"WebhookRequeueRace":                testWebhookRequeueRace,
		"WebhookEndpointDeleteRace":         testWebhookEndpointDeleteRace,
		"WebhookDeliveryTenant":             testWebhookDeliveryTenant,
		"WebhookDeleteDuringExpiry":         testWebhookDeleteDuringExpiry,
		"DPoPProofs":                        testDPoPProofs,
		"DPoPProofRace":                     testDPoPProofRace,
		"RefreshTokenBinding":               testRefreshTokenBinding,
		"ApplicationRequireDPoP":            testApplicationRequireDPoP,
		"Groups":                            testGroups,
		"GroupRoles":                        testGroupRoles,
		"GroupMembers":                      testGroupMembers,
		"EffectiveUserRoles":                testEffectiveUserRoles,
		"GroupsStayInTheirTenant":           testGroupsStayInTheirTenant,
		"GroupDeletes":                      testGroupDeletes,
		"GroupLimits":                       testGroupLimits,
		"GroupLimitRace":                    testGroupLimitRace,
		"GroupDeleteRace":                   testGroupDeleteRace,
		"UserFields":                        testUserFields,
		"UserFieldValues":                   testUserFieldValues,
		"ApplicationTokenFields":            testApplicationTokenFields,
		"Invitations":                       testInvitations,
		"InvitationIsolation":               testInvitationIsolation,
		"InvitationReplaceRace":             testInvitationReplaceRace,
		"InvitationAccept":                  testInvitationAccept,
		"InvitationAcceptRace":              testInvitationAcceptRace,
		"InvitationRevokeRace":              testInvitationRevokeRace,
		"InvitationResendRace":              testInvitationResendRace,
		"InvitationAddressTaken":            testInvitationAddressTaken,
		"InvitationSkipsDeleted":            testInvitationSkipsDeleted,
		"InvitationPurge":                   testInvitationPurge,
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			st := newStore(t)
			must(t, st.Ping(ctx))
			fn(t, fixture{t: t, st: st})
		})
	}
}

func testTenants(t *testing.T, f fixture) {
	a := f.tenant("acme")
	wantErr(t, f.st.CreateTenant(ctx, &domain.Tenant{ID: security.NewID(), Slug: "acme", Name: "x", Status: "active", CreatedAt: ts(0), UpdatedAt: ts(0)}), domain.ErrConflict)
	got, err := f.st.GetTenant(ctx, a.ID)
	must(t, err)
	if got.Slug != "acme" || !got.CreatedAt.Equal(ts(0)) {
		t.Fatalf("unexpected tenant %+v", got)
	}
	_, err = f.st.GetTenant(ctx, "missing")
	wantErr(t, err, domain.ErrNotFound)

	got.Status, got.UpdatedAt = domain.StatusSuspended, ts(time.Minute)
	must(t, f.st.UpdateTenant(ctx, got, time.Time{}))
	got, _ = f.st.GetTenant(ctx, a.ID)
	if got.Status != domain.StatusSuspended {
		t.Fatal("status not updated")
	}
	f.tenant("beta")
	list, total, err := f.st.ListTenants(ctx, store.Page{Limit: 1})
	must(t, err)
	if total != 2 || len(list) != 1 {
		t.Fatalf("pagination: total=%d len=%d", total, len(list))
	}
}

func testApplications(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	a := f.app(tn.ID, "web")
	dup := *a
	dup.ID, dup.ClientID = security.NewID(), "other"
	wantErr(t, f.st.CreateApplication(ctx, &dup), domain.ErrConflict) // same name in tenant

	got, err := f.st.GetApplicationByClientID(ctx, a.ClientID)
	must(t, err)
	if got.ID != a.ID || len(got.RedirectURIs) != 1 || got.AllowedOrigins[0] != "https://web.test" || got.ClientSecretHash != "x" || got.TrackDevices {
		t.Fatalf("unexpected application %+v", got)
	}
	tracking := *a
	tracking.ID, tracking.ClientID, tracking.Name, tracking.TrackDevices = security.NewID(), "tracking", "tracking", true
	tracking.AllowedOrigins = nil
	must(t, f.st.CreateApplication(ctx, &tracking))
	if x, err := f.st.GetApplication(ctx, tn.ID, tracking.ID); err != nil || !x.TrackDevices {
		t.Fatalf("TrackDevices was not stored: %+v, %v", x, err)
	}
	got.AllowedOrigins, got.Status, got.ClientSecretHash, got.TrackDevices = []string{"https://new.test"}, domain.StatusDisabled, "y", true
	must(t, f.st.UpdateApplication(ctx, got, time.Time{}))
	got, _ = f.st.GetApplication(ctx, tn.ID, a.ID)
	if got.Status != domain.StatusDisabled || got.ClientSecretHash != "y" || !got.TrackDevices {
		t.Fatal("application not updated")
	}
	got.TrackDevices = false
	must(t, f.st.UpdateApplication(ctx, got, time.Time{}))
	if got, _ = f.st.GetApplication(ctx, tn.ID, a.ID); got.TrackDevices {
		t.Fatal("TrackDevices was not turned off")
	}
	origins, err := f.st.ListAllowedOrigins(ctx)
	must(t, err)
	if len(origins) != 0 {
		t.Fatalf("disabled applications must not contribute origins, got %v", origins)
	}
	_, total, _ := f.st.ListApplications(ctx, tn.ID, store.Page{Limit: 10})
	if total != 2 {
		t.Fatalf("total=%d", total)
	}
	must(t, f.st.DeleteApplication(ctx, tn.ID, a.ID))
	wantErr(t, f.st.DeleteApplication(ctx, tn.ID, a.ID), domain.ErrNotFound)
	missing := *a
	missing.ID, missing.ClientID, missing.TenantID = security.NewID(), "z", "no-such-tenant"
	wantErr(t, f.st.CreateApplication(ctx, &missing), domain.ErrNotFound)
}

// A user ID is never given to a second user, in the same tenant or another,
// and trying changes nothing about the user who has it.
func testUserIDsAreUnique(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("globex")
	u := f.user(tn.ID, "ada@example.com")
	for name, dup := range map[string]domain.User{
		"same tenant":    {ID: u.ID, TenantID: tn.ID, Email: "eve@example.com", Name: "Eve", PasswordHash: "h2"},
		"another tenant": {ID: u.ID, TenantID: other.ID, Email: "eve@example.com", Name: "Eve", PasswordHash: "h2"},
	} {
		dup.Status, dup.EmailVerified, dup.CreatedAt, dup.UpdatedAt = domain.StatusDisabled, true, ts(time.Hour), ts(time.Hour)
		if err := f.st.CreateUser(ctx, &dup); !errors.Is(err, domain.ErrConflict) {
			t.Errorf("%s: got %v, want ErrConflict", name, err)
		}
		got, err := f.st.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		if got.Email != u.Email || got.Name != u.Name || got.PasswordHash != u.PasswordHash || got.Status != u.Status ||
			got.EmailVerified != u.EmailVerified || !got.CreatedAt.Equal(u.CreatedAt) {
			t.Fatalf("%s: the existing user changed: %+v", name, got)
		}
		if _, err := f.st.GetUser(ctx, other.ID, u.ID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: the ID now names a user in another tenant", name)
		}
		if _, err := f.st.GetUserByEmail(ctx, dup.TenantID, "eve@example.com"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: the refused user was stored", name)
		}
	}
}

func testUsers(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	dup := *u
	dup.ID = security.NewID()
	wantErr(t, f.st.CreateUser(ctx, &dup), domain.ErrConflict)

	got, err := f.st.GetUserByEmail(ctx, tn.ID, "ada@example.com")
	must(t, err)
	if got.ID != u.ID || got.EmailVerified || got.LockedUntil != nil || got.LastLoginAt != nil {
		t.Fatalf("unexpected user %+v", got)
	}
	got.Name, got.EmailVerified, got.PasswordHash = "Ada", true, "h2"
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	got, _ = f.st.GetUser(ctx, tn.ID, u.ID)
	if got.Name != "Ada" || !got.EmailVerified || got.PasswordHash != "h2" {
		t.Fatal("user not updated")
	}
	for i := 0; i < 5; i++ {
		x := f.user(tn.ID, fmt.Sprintf("u%d@example.com", i))
		if i == 0 {
			x.Status = domain.StatusDisabled
			must(t, f.st.UpdateUser(ctx, x, time.Time{}))
		}
	}
	list, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 2, Offset: 4})
	must(t, err)
	if total != 6 || len(list) != 2 {
		t.Fatalf("pagination: total=%d len=%d", total, len(list))
	}
	_, total, _ = f.st.ListUsers(ctx, tn.ID, store.UserFilter{Email: "ADA"}, store.Page{Limit: 10})
	if total != 1 {
		t.Fatalf("email filter total=%d", total)
	}
	_, total, _ = f.st.ListUsers(ctx, tn.ID, store.UserFilter{Email: "%"}, store.Page{Limit: 10})
	if total != 0 {
		t.Fatalf("LIKE wildcard must be matched literally, total=%d", total)
	}
	_, total, _ = f.st.ListUsers(ctx, tn.ID, store.UserFilter{Status: domain.StatusDisabled}, store.Page{Limit: 10})
	if total != 1 {
		t.Fatalf("status filter total=%d", total)
	}
	// Characters that are special in a LIKE pattern must still be found.
	special := f.user(tn.ID, `a_b%c!d\e@example.com`)
	for _, part := range []string{"a_b", "b%c", "c!d", `d\e`, `_b%c!d\`} {
		_, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{Email: part}, store.Page{Limit: 10})
		must(t, err)
		if total != 1 {
			t.Fatalf("filter %q found %d users, want 1", part, total)
		}
	}
	must(t, f.st.DeleteUser(ctx, tn.ID, special.ID))
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	_, err = f.st.GetUser(ctx, tn.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)
}

func testLoginCounters(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	for want := 1; want <= 3; want++ {
		n, err := f.st.IncrementFailedLogins(ctx, tn.ID, u.ID)
		must(t, err)
		if n != want {
			t.Fatalf("count=%d want %d", n, want)
		}
	}
	must(t, f.st.LockUser(ctx, tn.ID, u.ID, ts(time.Hour)))
	got, _ := f.st.GetUser(ctx, tn.ID, u.ID)
	if got.LockedUntil == nil || !got.LockedUntil.Equal(ts(time.Hour)) || got.FailedLogins != 3 {
		t.Fatalf("lock not stored: %+v", got)
	}
	// UpdateUser must not clobber the counters.
	got.Name = "changed"
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	login := ts(2 * time.Hour)
	must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, &login))
	got, _ = f.st.GetUser(ctx, tn.ID, u.ID)
	if got.LockedUntil != nil || got.FailedLogins != 0 || got.LastLoginAt == nil || !got.LastLoginAt.Equal(login) {
		t.Fatalf("counters not cleared: %+v", got)
	}
	_, err := f.st.IncrementFailedLogins(ctx, tn.ID, "missing")
	wantErr(t, err, domain.ErrNotFound)

	// RecordLogin records a sign-in and leaves the count and the lock alone.
	if _, err := f.st.IncrementFailedLogins(ctx, tn.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	must(t, f.st.LockUser(ctx, tn.ID, u.ID, ts(3*time.Hour)))
	must(t, f.st.RecordLogin(ctx, tn.ID, u.ID, ts(4*time.Hour)))
	got, _ = f.st.GetUser(ctx, tn.ID, u.ID)
	if got.FailedLogins != 1 || got.LockedUntil == nil || !got.LockedUntil.Equal(ts(3*time.Hour)) ||
		got.LastLoginAt == nil || !got.LastLoginAt.Equal(ts(4*time.Hour)) {
		t.Fatalf("RecordLogin: %+v", got)
	}
	wantErr(t, f.st.RecordLogin(ctx, tn.ID, "missing", ts(0)), domain.ErrNotFound)
	must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, nil))

	// Concurrent failures must all be counted.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.st.IncrementFailedLogins(ctx, tn.ID, u.ID) }()
	}
	wg.Wait()
	got, _ = f.st.GetUser(ctx, tn.ID, u.ID)
	if got.FailedLogins != 20 {
		t.Fatalf("lost updates: failed_logins=%d want 20", got.FailedLogins)
	}
}

func testRoles(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	perm := func(name string) *domain.Permission {
		p := &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: name, CreatedAt: ts(0)}
		must(t, f.st.CreatePermission(ctx, p))
		return p
	}
	read, _ := perm("orders:read"), perm("orders:write")
	wantErr(t, f.st.CreatePermission(ctx, &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: "orders:read", CreatedAt: ts(0)}), domain.ErrConflict)

	role := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "editor", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, role))
	wantErr(t, f.st.CreateRole(ctx, &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "editor", CreatedAt: ts(0), UpdatedAt: ts(0)}), domain.ErrConflict)

	must(t, f.st.SetRolePermissions(ctx, tn.ID, role.ID, []string{"orders:write", "orders:read", "orders:read"}, ts(0), time.Time{}))
	wantErr(t, f.st.SetRolePermissions(ctx, tn.ID, role.ID, []string{"nope"}, ts(0), time.Time{}), domain.ErrNotFound)
	got, err := f.st.GetRole(ctx, tn.ID, role.ID)
	must(t, err)
	if fmt.Sprint(got.Permissions) != "[orders:read orders:write]" {
		t.Fatalf("permissions=%v (a failed set must not change them)", got.Permissions)
	}

	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, role.ID, ts(0)))
	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, role.ID, ts(0))) // idempotent
	wantErr(t, f.st.AssignRole(ctx, tn.ID, u.ID, "missing", ts(0)), domain.ErrNotFound)
	roles, err := f.st.ListUserRoles(ctx, tn.ID, u.ID)
	must(t, err)
	if len(roles) != 1 || len(roles[0].Permissions) != 2 {
		t.Fatalf("user roles=%+v", roles)
	}

	must(t, f.st.DeletePermission(ctx, tn.ID, read.ID))
	got, _ = f.st.GetRole(ctx, tn.ID, role.ID)
	if fmt.Sprint(got.Permissions) != "[orders:write]" {
		t.Fatalf("deleting a permission must detach it from roles, got %v", got.Permissions)
	}
	got.Name = "writer"
	must(t, f.st.UpdateRole(ctx, got, time.Time{}))
	list, total, _ := f.st.ListRoles(ctx, tn.ID, store.Page{Limit: 10})
	if total != 1 || list[0].Name != "writer" || len(list[0].Permissions) != 1 {
		t.Fatalf("roles=%+v", list)
	}
	must(t, f.st.UnassignRole(ctx, tn.ID, u.ID, role.ID))
	wantErr(t, f.st.UnassignRole(ctx, tn.ID, u.ID, role.ID), domain.ErrNotFound)
	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, role.ID, ts(0)))
	must(t, f.st.DeleteRole(ctx, tn.ID, role.ID))
	roles, _ = f.st.ListUserRoles(ctx, tn.ID, u.ID)
	if len(roles) != 0 {
		t.Fatal("deleting a role must unassign it")
	}
}

func testSessions(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	s1, s2, s3 := f.session(u, a), f.session(u, a), f.session(u, a)

	must(t, f.st.TouchSession(ctx, s1.ID, ts(time.Minute), ts(2*time.Hour)))
	got, err := f.st.GetSession(ctx, s1.ID)
	must(t, err)
	if !got.ExpiresAt.Equal(ts(2*time.Hour)) || !got.LastUsedAt.Equal(ts(time.Minute)) || got.RevokedAt != nil {
		t.Fatalf("unexpected session %+v", got)
	}
	must(t, f.st.RevokeSession(ctx, s2.ID, ts(time.Minute)))
	must(t, f.st.RevokeSession(ctx, s2.ID, ts(time.Hour))) // keeps the first timestamp
	got, _ = f.st.GetSession(ctx, s2.ID)
	if got.RevokedAt == nil || !got.RevokedAt.Equal(ts(time.Minute)) || got.Active(ts(2*time.Minute)) {
		t.Fatalf("revocation wrong: %+v", got)
	}
	wantErr(t, f.st.RevokeSession(ctx, "missing", ts(0)), domain.ErrNotFound)

	_, total, _ := f.st.ListSessions(ctx, tn.ID, store.SessionFilter{UserID: u.ID}, store.Page{Limit: 10})
	if total != 3 {
		t.Fatalf("total=%d", total)
	}
	_, total, _ = f.st.ListSessions(ctx, tn.ID, store.SessionFilter{ActiveOnly: true, Now: ts(90 * time.Minute)}, store.Page{Limit: 10})
	if total != 1 { // s1 was extended; s2 revoked; s3 expired
		t.Fatalf("active total=%d want 1", total)
	}
	n, err := f.st.RevokeUserSessions(ctx, tn.ID, u.ID, s3.ID, ts(time.Minute))
	must(t, err)
	if n != 1 {
		t.Fatalf("revoked %d sessions, want 1 (s1 only)", n)
	}
	got, _ = f.st.GetSession(ctx, s3.ID)
	if got.RevokedAt != nil {
		t.Fatal("excepted session was revoked")
	}
}

func testRefreshTokens(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	s := f.session(f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web"))
	tok := &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: "hash-1", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}
	must(t, f.st.CreateRefreshToken(ctx, tok))
	wantErr(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: "hash-1", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}), domain.ErrConflict)

	got, reused, err := f.st.ConsumeRefreshToken(ctx, "hash-1", ts(time.Minute))
	must(t, err)
	if reused || got.SessionID != s.ID || got.UsedAt == nil {
		t.Fatalf("first consume: reused=%v tok=%+v", reused, got)
	}
	got, reused, err = f.st.ConsumeRefreshToken(ctx, "hash-1", ts(2*time.Minute))
	must(t, err)
	if !reused || !got.UsedAt.Equal(ts(time.Minute)) {
		t.Fatalf("second consume must report reuse and keep first used_at: reused=%v tok=%+v", reused, got)
	}
	_, _, err = f.st.ConsumeRefreshToken(ctx, "unknown", ts(0))
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetRefreshTokenByHash(ctx, "unknown")
	wantErr(t, err, domain.ErrNotFound)
}

func testRefreshRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	s := f.session(f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web"))
	must(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: "race", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}))
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, reused, err := f.st.ConsumeRefreshToken(ctx, "race", ts(time.Minute))
			if err == nil && !reused {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("%d callers consumed the same refresh token; exactly 1 must win", winners)
	}
}

func testVerificationTokens(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	mk := func(hash string, exp time.Time) {
		must(t, f.st.CreateVerificationToken(ctx, &domain.VerificationToken{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID,
			Purpose: domain.PurposePasswordReset, TokenHash: hash, CreatedAt: ts(0), ExpiresAt: exp}))
	}
	mk("v1", ts(time.Hour))
	mk("expired", ts(time.Minute))

	_, err := f.st.ConsumeVerificationToken(ctx, "v1", domain.PurposeEmailVerification, ts(2*time.Minute))
	wantErr(t, err, domain.ErrNotFound) // wrong purpose
	got, err := f.st.ConsumeVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(2*time.Minute))
	must(t, err)
	if got.UserID != u.ID || got.TenantID != tn.ID {
		t.Fatalf("unexpected token %+v", got)
	}
	_, err = f.st.ConsumeVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(3*time.Minute))
	wantErr(t, err, domain.ErrNotFound) // single use
	_, err = f.st.ConsumeVerificationToken(ctx, "expired", domain.PurposePasswordReset, ts(2*time.Minute))
	wantErr(t, err, domain.ErrNotFound)

	// Deleting a user deletes their tokens.
	mk("unused", ts(time.Hour))
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	_, err = f.st.ConsumeVerificationToken(ctx, "unused", domain.PurposePasswordReset, ts(2*time.Minute))
	wantErr(t, err, domain.ErrNotFound)
}

// GetVerificationToken reads an unused, unexpired token without using it up.
func testVerificationTokenRead(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	mk := func(hash string, exp time.Time) {
		must(t, f.st.CreateVerificationToken(ctx, &domain.VerificationToken{ID: security.NewID(), TenantID: tn.ID, UserID: u.ID,
			Purpose: domain.PurposePasswordReset, TokenHash: hash, CreatedAt: ts(0), ExpiresAt: exp}))
	}
	mk("v1", ts(time.Hour))
	mk("expired", ts(time.Minute))

	for name, try := range map[string]func() error{
		"wrong purpose": func() error {
			_, err := f.st.GetVerificationToken(ctx, "v1", domain.PurposeEmailVerification, ts(2*time.Minute))
			return err
		},
		"unknown": func() error {
			_, err := f.st.GetVerificationToken(ctx, "missing", domain.PurposePasswordReset, ts(2*time.Minute))
			return err
		},
		"expired": func() error {
			_, err := f.st.GetVerificationToken(ctx, "expired", domain.PurposePasswordReset, ts(2*time.Minute))
			return err
		},
		"at its expiry": func() error {
			_, err := f.st.GetVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(time.Hour))
			return err
		},
	} {
		if err := try(); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: got %v, want not found", name, err)
		}
	}
	// Reading twice leaves the token as it was: it can still be used.
	for range 2 {
		got, err := f.st.GetVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(2*time.Minute))
		must(t, err)
		if got.UserID != u.ID || got.TenantID != tn.ID || got.Purpose != domain.PurposePasswordReset || got.TokenHash != "v1" ||
			got.UsedAt != nil || !got.ExpiresAt.Equal(ts(time.Hour)) {
			t.Fatalf("unexpected token %+v", got)
		}
	}
	_, err := f.st.ConsumeVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(3*time.Minute))
	must(t, err)
	_, err = f.st.GetVerificationToken(ctx, "v1", domain.PurposePasswordReset, ts(4*time.Minute))
	wantErr(t, err, domain.ErrNotFound) // used

	// Deleting a user deletes their tokens.
	mk("unused", ts(time.Hour))
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	_, err = f.st.GetVerificationToken(ctx, "unused", domain.PurposePasswordReset, ts(2*time.Minute))
	wantErr(t, err, domain.ErrNotFound)
}

func testAuthorizationCodes(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	s := f.session(u, a)
	mk := func(hash string) *domain.AuthorizationCode {
		c := &domain.AuthorizationCode{ID: security.NewID(), CodeHash: hash, TenantID: tn.ID, ApplicationID: a.ID, UserID: u.ID,
			SessionID: s.ID, RedirectURI: "https://a.test/cb", CodeChallenge: "challenge", Scope: "profile", Nonce: "n-1",
			CreatedAt: ts(0), ExpiresAt: ts(time.Minute)}
		must(t, f.st.CreateAuthorizationCode(ctx, c))
		return c
	}
	mk("code-1")
	wantErr(t, f.st.CreateAuthorizationCode(ctx, &domain.AuthorizationCode{ID: security.NewID(), CodeHash: "code-1", TenantID: tn.ID,
		ApplicationID: a.ID, UserID: u.ID, SessionID: s.ID, CreatedAt: ts(0), ExpiresAt: ts(time.Minute)}), domain.ErrConflict)

	// Reading a code does not use it.
	for range 2 {
		read, err := f.st.GetAuthorizationCode(ctx, "code-1")
		must(t, err)
		if read.UsedAt != nil || read.ApplicationID != a.ID || read.UserID != u.ID || read.SessionID != s.ID ||
			read.RedirectURI != "https://a.test/cb" || read.CodeChallenge != "challenge" || !read.ExpiresAt.Equal(ts(time.Minute)) {
			t.Fatalf("read code=%+v", read)
		}
	}
	_, err := f.st.GetAuthorizationCode(ctx, "unknown")
	wantErr(t, err, domain.ErrNotFound)

	got, reused, err := f.st.ConsumeAuthorizationCode(ctx, "code-1", ts(time.Second))
	must(t, err)
	if reused || got.SessionID != s.ID || got.RedirectURI != "https://a.test/cb" || got.CodeChallenge != "challenge" ||
		got.Scope != "profile" || got.Nonce != "n-1" || got.ApplicationID != a.ID || !got.ExpiresAt.Equal(ts(time.Minute)) {
		t.Fatalf("first consume: reused=%v code=%+v", reused, got)
	}
	_, reused, err = f.st.ConsumeAuthorizationCode(ctx, "code-1", ts(2*time.Second))
	must(t, err)
	if !reused {
		t.Fatal("second consume must report reuse")
	}
	read, err := f.st.GetAuthorizationCode(ctx, "code-1")
	must(t, err)
	if read.UsedAt == nil {
		t.Fatal("a redeemed code reads as unused")
	}
	_, _, err = f.st.ConsumeAuthorizationCode(ctx, "unknown", ts(0))
	wantErr(t, err, domain.ErrNotFound)

	// Exactly one of many concurrent redemptions wins.
	mk("race")
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, reused, err := f.st.ConsumeAuthorizationCode(ctx, "race", ts(time.Second)); err == nil && !reused {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("%d callers redeemed the same authorization code; exactly 1 must win", winners)
	}

	mk("purge-me")
	if _, err := f.st.DeleteExpired(ctx, ts(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.st.ConsumeAuthorizationCode(ctx, "purge-me", ts(0))
	wantErr(t, err, domain.ErrNotFound)
}

func testLegacyCredentials(t *testing.T, f fixture) {
	a, b := f.tenant("acme"), f.tenant("beta")
	u, other := f.user(a.ID, "ada@example.com"), f.user(b.ID, "bob@example.com")
	cred := &domain.LegacyCredential{UserID: u.ID, TenantID: a.ID, Username: "ada", Salt: []byte{0, 1, 2, 255}, Verifier: []byte("verifier-bytes\x00\xff"), CreatedAt: ts(0)}
	must(t, f.st.CreateLegacyCredential(ctx, cred))
	got, err := f.st.GetLegacyCredential(ctx, a.ID, "ada")
	must(t, err)
	if got.UserID != u.ID || string(got.Salt) != string(cred.Salt) || string(got.Verifier) != string(cred.Verifier) {
		t.Fatalf("credential not round-tripped: %+v", got)
	}
	u2 := f.user(a.ID, "eve@example.com")
	wantErr(t, f.st.CreateLegacyCredential(ctx, &domain.LegacyCredential{UserID: u2.ID, TenantID: a.ID, Username: "ada", CreatedAt: ts(0)}), domain.ErrConflict)
	// The same username is free in another tenant, and invisible across tenants.
	must(t, f.st.CreateLegacyCredential(ctx, &domain.LegacyCredential{UserID: other.ID, TenantID: b.ID, Username: "ada", Salt: []byte{9}, Verifier: []byte{9}, CreatedAt: ts(0)}))
	if got, _ := f.st.GetLegacyCredential(ctx, b.ID, "ada"); got.UserID != other.ID {
		t.Fatal("credential lookup crossed tenants")
	}
	// A credential cannot be attached to a user of another tenant.
	wantErr(t, f.st.CreateLegacyCredential(ctx, &domain.LegacyCredential{UserID: u2.ID, TenantID: b.ID, Username: "x", CreatedAt: ts(0)}), domain.ErrNotFound)
	_, err = f.st.GetLegacyCredential(ctx, a.ID, "nobody")
	wantErr(t, err, domain.ErrNotFound)
	must(t, f.st.DeleteUser(ctx, a.ID, u.ID))
	_, err = f.st.GetLegacyCredential(ctx, a.ID, "ada")
	wantErr(t, err, domain.ErrNotFound)
}

func testAudit(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	for i := 0; i < 3; i++ {
		typ := "user.login.succeeded"
		if i == 2 {
			typ = "user.locked"
		}
		must(t, f.st.AppendAuditEvent(ctx, &domain.AuditEvent{ID: security.NewID(), TenantID: tn.ID, Type: typ, ActorType: "user",
			ActorID: "u1", Metadata: map[string]string{"k": "v"}, CreatedAt: ts(time.Duration(i) * time.Second)}))
	}
	list, total, err := f.st.ListAuditEvents(ctx, tn.ID, store.AuditFilter{}, store.Page{Limit: 2})
	must(t, err)
	if total != 3 || len(list) != 2 || list[0].Type != "user.locked" || list[0].Metadata["k"] != "v" {
		t.Fatalf("audit list wrong (newest first expected): total=%d %+v", total, list)
	}
	_, total, _ = f.st.ListAuditEvents(ctx, tn.ID, store.AuditFilter{Type: "user.locked", ActorID: "u1"}, store.Page{Limit: 10})
	if total != 1 {
		t.Fatalf("filtered total=%d", total)
	}
}

// auditIDs is the IDs of events, in order.
func auditIDs(events []*domain.AuditEvent) []string {
	ids := make([]string, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	return ids
}

func testAuditTimeFilter(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	var ids []string // oldest first
	for i := 0; i < 5; i++ {
		typ := "a.b"
		if i%2 == 1 {
			typ = "c.d"
		}
		e := &domain.AuditEvent{ID: security.NewID(), TenantID: tn.ID, Type: typ, ActorType: "user", ActorID: "u1",
			CreatedAt: ts(time.Duration(i) * time.Minute)}
		must(t, f.st.AppendAuditEvent(ctx, e))
		ids = append(ids, e.ID)
	}
	at := func(m int) time.Time { return ts(time.Duration(m) * time.Minute) }
	for _, c := range []struct {
		name   string
		filter store.AuditFilter
		want   []string // newest first
	}{
		{"from and until", store.AuditFilter{From: at(1), Until: at(3)}, []string{ids[2], ids[1]}},
		{"from only", store.AuditFilter{From: at(3)}, []string{ids[4], ids[3]}},
		{"until only", store.AuditFilter{Until: at(1)}, []string{ids[0]}},
		{"type and time", store.AuditFilter{Type: "c.d", From: at(2), Until: at(5)}, []string{ids[3]}},
	} {
		list, total, err := f.st.ListAuditEvents(ctx, tn.ID, c.filter, store.Page{Limit: 10})
		must(t, err)
		if got := auditIDs(list); total != len(c.want) || !slices.Equal(got, c.want) {
			t.Fatalf("%s: total=%d got %v, want %v", c.name, total, got, c.want)
		}
	}

	// The bounds hold on every page, and the total covers all of them.
	window := store.AuditFilter{From: at(1), Until: at(4)}
	list, total, err := f.st.ListAuditEvents(ctx, tn.ID, window, store.Page{Limit: 10, After: &store.Cursor{CreatedAt: at(3), ID: ids[3]}})
	must(t, err)
	if got, want := auditIDs(list), []string{ids[2], ids[1]}; total != 3 || !slices.Equal(got, want) {
		t.Fatalf("a window after a cursor: total=%d got %v, want 3 and %v", total, got, want)
	}
}

// testAuditExport walks the trail oldest first. It must be the exact reverse
// of the list, so that nothing is skipped or repeated at a page boundary.
func testAuditExport(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	other := f.tenant("beta")
	// Three events share one created_at, so the ID decides their order. They
	// are not appended in time order.
	seconds := []int{3, 2, 0, 2, 4, 1, 2}
	for i, sec := range seconds {
		typ, actor := "a.b", "u1"
		if i%2 == 1 {
			typ = "c.d"
		}
		if i%3 == 0 {
			actor = "u2"
		}
		must(t, f.st.AppendAuditEvent(ctx, &domain.AuditEvent{ID: security.NewID(), TenantID: tn.ID, Type: typ, ActorType: "user",
			ActorID: actor, Metadata: map[string]string{"k": "v"}, CreatedAt: ts(time.Duration(sec) * time.Second)}))
	}
	foreign := &domain.AuditEvent{ID: security.NewID(), TenantID: other.ID, Type: "a.b", ActorType: "user", ActorID: "u1", CreatedAt: ts(2 * time.Second)}
	must(t, f.st.AppendAuditEvent(ctx, foreign))

	export := func(tenantID string, filter store.AuditFilter, after *store.Cursor, limit int) []*domain.AuditEvent {
		t.Helper()
		events, err := f.st.ExportAuditEvents(ctx, tenantID, filter, after, limit)
		must(t, err)
		for _, e := range events {
			if e.TenantID != tenantID {
				t.Fatalf("export of %s returned an event of %s", tenantID, e.TenantID)
			}
		}
		return events
	}
	after := func(e *domain.AuditEvent) *store.Cursor { return &store.Cursor{CreatedAt: e.CreatedAt, ID: e.ID} }

	all := export(tn.ID, store.AuditFilter{}, nil, 0)
	listed, _, err := f.st.ListAuditEvents(ctx, tn.ID, store.AuditFilter{}, store.Page{Limit: 100})
	must(t, err)
	want := auditIDs(listed)
	slices.Reverse(want)
	if len(all) != 7 || !slices.Equal(auditIDs(all), want) {
		t.Fatalf("export %v, want the reverse of the list %v", auditIDs(all), want)
	}
	if all[0].Metadata["k"] != "v" || !all[0].CreatedAt.Equal(ts(0)) || all[0].ActorType != "user" {
		t.Fatalf("event not read back: %+v", all[0])
	}

	for _, limit := range []int{1, 2, 3} {
		var walked []*domain.AuditEvent
		var at *store.Cursor
		for i := 0; i < 10; i++ {
			events := export(tn.ID, store.AuditFilter{}, at, limit)
			if len(events) > limit {
				t.Fatalf("limit %d returned %d events", limit, len(events))
			}
			if len(events) == 0 {
				break
			}
			walked = append(walked, events...)
			at = after(events[len(events)-1])
		}
		if !slices.Equal(auditIDs(walked), want) {
			t.Fatalf("limit %d walked %v, want %v", limit, auditIDs(walked), want)
		}
	}

	matching := func(events []*domain.AuditEvent, keep func(*domain.AuditEvent) bool) []string {
		var out []*domain.AuditEvent
		for _, e := range events {
			if keep(e) {
				out = append(out, e)
			}
		}
		return auditIDs(out)
	}
	for _, c := range []struct {
		name   string
		filter store.AuditFilter
		keep   func(*domain.AuditEvent) bool
	}{
		{"type", store.AuditFilter{Type: "a.b"}, func(e *domain.AuditEvent) bool { return e.Type == "a.b" }},
		{"actor", store.AuditFilter{ActorID: "u2"}, func(e *domain.AuditEvent) bool { return e.ActorID == "u2" }},
		{"time", store.AuditFilter{From: ts(2 * time.Second), Until: ts(4 * time.Second)}, func(e *domain.AuditEvent) bool {
			return !e.CreatedAt.Before(ts(2*time.Second)) && e.CreatedAt.Before(ts(4*time.Second))
		}},
	} {
		got, wantAll := auditIDs(export(tn.ID, c.filter, nil, 0)), matching(all, c.keep)
		if len(wantAll) == 0 || !slices.Equal(got, wantAll) {
			t.Fatalf("%s filter: got %v, want %v", c.name, got, wantAll)
		}
		got, wantRest := auditIDs(export(tn.ID, c.filter, after(all[2]), 0)), matching(all[3:], c.keep)
		if !slices.Equal(got, wantRest) {
			t.Fatalf("%s filter after a cursor: got %v, want %v", c.name, got, wantRest)
		}
	}

	// Both lower bounds hold, whichever is later. all[2] to all[4] are tied.
	for _, c := range []struct {
		name string
		from time.Duration
		at   int // the cursor is after all[at]
		want []string
	}{
		{"from before the cursor", time.Second, 2, want[3:]},
		{"from at the cursor's time", 2 * time.Second, 3, want[4:]},
		{"from after the cursor", 3 * time.Second, 2, want[5:]},
	} {
		if got := auditIDs(export(tn.ID, store.AuditFilter{From: ts(c.from)}, after(all[c.at]), 0)); !slices.Equal(got, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// The cursor names a position, not an event: all[2] is the first of the
	// three tied events, and every ID sorts before "zzzz".
	got := auditIDs(export(tn.ID, store.AuditFilter{}, &store.Cursor{CreatedAt: ts(2 * time.Second), ID: "zzzz"}, 0))
	if !slices.Equal(got, want[2:]) {
		t.Fatalf("after a position with no event: got %v, want %v", got, want[2:])
	}

	if none := export(security.NewID(), store.AuditFilter{}, nil, 0); none == nil || len(none) != 0 {
		t.Fatalf("unknown tenant: got %#v, want an empty slice", none)
	}
}

// testIsolation proves that an ID from one tenant is useless under another.
func testIsolation(t *testing.T, f fixture) {
	a, b := f.tenant("acme"), f.tenant("beta")
	ua, ub := f.user(a.ID, "same@example.com"), f.user(b.ID, "same@example.com") // same email, different tenants
	appA := f.app(a.ID, "web")
	appB := f.app(b.ID, "web") // same name allowed across tenants
	roleA := &domain.Role{ID: security.NewID(), TenantID: a.ID, Name: "admin", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, roleA))
	permA := &domain.Permission{ID: security.NewID(), TenantID: a.ID, Name: "secret:read", CreatedAt: ts(0)}
	must(t, f.st.CreatePermission(ctx, permA))
	roleB := &domain.Role{ID: security.NewID(), TenantID: b.ID, Name: "admin", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, roleB))

	_, err := f.st.GetUser(ctx, b.ID, ua.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetApplication(ctx, b.ID, appA.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetRole(ctx, b.ID, roleA.ID)
	wantErr(t, err, domain.ErrNotFound)

	wantErr(t, f.st.DeleteUser(ctx, b.ID, ua.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeleteApplication(ctx, b.ID, appA.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeleteRole(ctx, b.ID, roleA.ID), domain.ErrNotFound)
	wantErr(t, f.st.DeletePermission(ctx, b.ID, permA.ID), domain.ErrNotFound)
	wantErr(t, f.st.LockUser(ctx, b.ID, ua.ID, ts(time.Hour)), domain.ErrNotFound)

	hijack := *ua
	hijack.TenantID, hijack.Name = b.ID, "hijacked"
	wantErr(t, f.st.UpdateUser(ctx, &hijack, time.Time{}), domain.ErrNotFound)

	// A role from tenant A cannot be granted to a user of tenant B, in either framing.
	wantErr(t, f.st.AssignRole(ctx, b.ID, ub.ID, roleA.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, f.st.AssignRole(ctx, a.ID, ub.ID, roleA.ID, ts(0)), domain.ErrNotFound)
	// Tenant B's role cannot reference tenant A's permission.
	wantErr(t, f.st.SetRolePermissions(ctx, b.ID, roleB.ID, []string{"secret:read"}, ts(0), time.Time{}), domain.ErrNotFound)
	wantErr(t, f.st.SetRolePermissions(ctx, b.ID, roleA.ID, []string{}, ts(0), time.Time{}), domain.ErrNotFound)

	must(t, f.st.AssignRole(ctx, a.ID, ua.ID, roleA.ID, ts(0)))
	if roles, _ := f.st.ListUserRoles(ctx, b.ID, ua.ID); len(roles) != 0 {
		t.Fatal("roles leaked across tenants")
	}
	// An application and its role must be of the tenant in the request.
	wantErr(t, f.st.AssignApplicationRole(ctx, a.ID, appA.ID, roleB.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, f.st.AssignApplicationRole(ctx, b.ID, appA.ID, roleB.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, f.st.AssignApplicationRole(ctx, a.ID, appB.ID, roleA.ID, ts(0)), domain.ErrNotFound)
	wantErr(t, f.st.AssignApplicationRole(ctx, b.ID, appB.ID, roleA.ID, ts(0)), domain.ErrNotFound)
	must(t, f.st.AssignApplicationRole(ctx, a.ID, appA.ID, roleA.ID, ts(0)))
	if roles, err := f.st.ListApplicationRoles(ctx, b.ID, appA.ID); err != nil || len(roles) != 0 {
		t.Fatalf("application roles leaked across tenants: %+v, %v", roles, err)
	}
	wantErr(t, f.st.UnassignApplicationRole(ctx, b.ID, appA.ID, roleA.ID), domain.ErrNotFound)
	if roles, err := f.st.ListApplicationRoles(ctx, a.ID, appA.ID); err != nil || len(roles) != 1 {
		t.Fatalf("the assignment did not survive another tenant: %+v, %v", roles, err)
	}

	f.session(ua, appA)
	for name, total := range map[string]func() int{
		"users": func() int { _, n, _ := f.st.ListUsers(ctx, b.ID, store.UserFilter{}, store.Page{Limit: 10}); return n },
		"sessions": func() int {
			_, n, _ := f.st.ListSessions(ctx, b.ID, store.SessionFilter{}, store.Page{Limit: 10})
			return n
		},
		"roles": func() int { _, n, _ := f.st.ListRoles(ctx, b.ID, store.Page{Limit: 10}); return n },
	} {
		want := map[string]int{"users": 1, "sessions": 0, "roles": 1}[name]
		if got := total(); got != want {
			t.Fatalf("tenant B sees %d %s, want %d", got, name, want)
		}
	}
	if n, _ := f.st.RevokeUserSessions(ctx, b.ID, ua.ID, "", ts(0)); n != 0 {
		t.Fatal("revoked another tenant's sessions")
	}
}

func testCascade(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	s := f.session(u, a)
	must(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: "c1", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}))
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	_, err := f.st.GetSession(ctx, s.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetRefreshTokenByHash(ctx, "c1")
	wantErr(t, err, domain.ErrNotFound)

	u2 := f.user(tn.ID, "bob@example.com")
	old := f.session(u2, a)
	must(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: old.ID, TokenHash: "c2", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}))
	must(t, f.st.TouchSession(ctx, old.ID, ts(0), ts(time.Minute)))
	keep := f.session(u2, a)
	n, err := f.st.DeleteExpired(ctx, ts(30*time.Minute))
	must(t, err)
	if n == 0 {
		t.Fatal("nothing purged")
	}
	if _, err := f.st.GetSession(ctx, old.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("expired session survived")
	}
	if _, err := f.st.GetSession(ctx, keep.ID); err != nil {
		t.Fatal("live session was purged")
	}

	// An application with a role can be deleted, and the role stays.
	role := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "worker", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, role))
	worker := f.app(tn.ID, "worker")
	must(t, f.st.AssignApplicationRole(ctx, tn.ID, worker.ID, role.ID, ts(0)))
	must(t, f.st.DeleteApplication(ctx, tn.ID, worker.ID))
	if roles, err := f.st.ListApplicationRoles(ctx, tn.ID, worker.ID); err != nil || len(roles) != 0 {
		t.Fatalf("a deleted application kept roles: %+v, %v", roles, err)
	}
	wantErr(t, f.st.UnassignApplicationRole(ctx, tn.ID, worker.ID, role.ID), domain.ErrNotFound)
	_, err = f.st.GetRole(ctx, tn.ID, role.ID)
	must(t, err)
}

// testHostileInput stores classic injection payloads and reads them back
// byte for byte, proving values are bound and never interpreted as SQL.
func testHostileInput(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	for i, payload := range []string{
		`'; DROP TABLE users; --`, `" OR "1"="1`, `x' OR '1'='1`, `\'; SELECT pg_sleep(5); --`, "Robert'); DROP TABLE tenants;--", `%_\`,
	} {
		email := fmt.Sprintf("u%d@example.com", i)
		u := f.user(tn.ID, email)
		u.Name = payload
		must(t, f.st.UpdateUser(ctx, u, time.Time{}))
		got, err := f.st.GetUserByEmail(ctx, tn.ID, email)
		must(t, err)
		if got.Name != payload {
			t.Fatalf("payload not round-tripped: %q != %q", got.Name, payload)
		}
		if _, err := f.st.GetUserByEmail(ctx, tn.ID, payload); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("lookup by payload %q returned %v", payload, err)
		}
		if _, _, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{Email: payload, Status: payload}, store.Page{Limit: 5}); err != nil {
			t.Fatalf("filter with payload %q failed: %v", payload, err)
		}
	}
	if _, total, _ := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 100}); total != 6 {
		t.Fatalf("users table damaged: total=%d", total)
	}
}

// testNoOpUpdates checks that writing the values a row already has succeeds.
// Some databases report such an update as affecting no rows, which must not be
// mistaken for a missing row.
func testNoOpUpdates(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u, a := f.user(tn.ID, "ada@example.com"), f.app(tn.ID, "web")
	s := f.session(u, a)
	role := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "editor", CreatedAt: ts(0), UpdatedAt: ts(0)}
	must(t, f.st.CreateRole(ctx, role))
	for range 2 {
		must(t, f.st.UpdateTenant(ctx, tn, time.Time{}))
		must(t, f.st.UpdateApplication(ctx, a, time.Time{}))
		must(t, f.st.UpdateUser(ctx, u, time.Time{}))
		must(t, f.st.UpdateRole(ctx, role, time.Time{}))
		must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, nil))
		must(t, f.st.LockUser(ctx, tn.ID, u.ID, ts(time.Hour)))
		must(t, f.st.TouchSession(ctx, s.ID, ts(0), ts(time.Hour)))
		must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, nil))
	}
	for range 2 {
		must(t, f.st.RevokeSession(ctx, s.ID, ts(time.Minute)))
	}
}

// testRecreatedNames checks that deleting a permission or role takes it away
// for good. A new one with the same name must not be granted to whoever had
// the old one.
func testRecreatedNames(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "ada@example.com")
	perm := func() *domain.Permission {
		p := &domain.Permission{ID: security.NewID(), TenantID: tn.ID, Name: "orders:read", CreatedAt: ts(0)}
		must(t, f.st.CreatePermission(ctx, p))
		return p
	}
	role := func() *domain.Role {
		r := &domain.Role{ID: security.NewID(), TenantID: tn.ID, Name: "editor", CreatedAt: ts(0), UpdatedAt: ts(0)}
		must(t, f.st.CreateRole(ctx, r))
		return r
	}
	p, r := perm(), role()
	must(t, f.st.SetRolePermissions(ctx, tn.ID, r.ID, []string{p.Name}, ts(0), time.Time{}))
	must(t, f.st.AssignRole(ctx, tn.ID, u.ID, r.ID, ts(0)))

	must(t, f.st.DeletePermission(ctx, tn.ID, p.ID))
	p = perm()
	if got, err := f.st.GetRole(ctx, tn.ID, r.ID); err != nil || len(got.Permissions) != 0 {
		t.Fatalf("a recreated permission was granted to a role: %+v, %v", got, err)
	}
	must(t, f.st.SetRolePermissions(ctx, tn.ID, r.ID, []string{p.Name}, ts(0), time.Time{}))
	must(t, f.st.DeleteRole(ctx, tn.ID, r.ID))
	r = role()
	if roles, err := f.st.ListUserRoles(ctx, tn.ID, u.ID); err != nil || len(roles) != 0 {
		t.Fatalf("a recreated role was assigned to a user: %+v, %v", roles, err)
	}
	if got, err := f.st.GetRole(ctx, tn.ID, r.ID); err != nil || len(got.Permissions) != 0 {
		t.Fatalf("a recreated role got the old role's permissions: %+v, %v", got, err)
	}
}

// testExactText checks that text is compared byte for byte. A database that
// ignores case, accents or trailing spaces could find one user by another's
// email address, or accept a value that is not the one stored.
func testExactText(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	emails := []string{"jose@example.com", "Jose@example.com", "jos\u00e9@example.com", "jose\u0301@example.com", "jose@example.com "}
	ids := map[string]string{}
	for _, e := range emails {
		ids[e] = f.user(tn.ID, e).ID
	}
	for _, e := range emails {
		got, err := f.st.GetUserByEmail(ctx, tn.ID, e)
		must(t, err)
		if got.ID != ids[e] || got.Email != e {
			t.Fatalf("looking up %q found %q", e, got.Email)
		}
	}

	a := f.app(tn.ID, "web")
	s := f.session(&domain.User{ID: ids[emails[0]], TenantID: tn.ID}, a)
	must(t, f.st.CreateRefreshToken(ctx, &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: "AbC", CreatedAt: ts(0), ExpiresAt: ts(time.Hour)}))
	for _, h := range []string{"abc", "ABC", "AbC ", "\u00c1bC"} {
		_, _, err := f.st.ConsumeRefreshToken(ctx, h, ts(time.Minute))
		wantErr(t, err, domain.ErrNotFound)
	}
	for _, id := range []string{a.ClientID + " ", "APP_" + a.ClientID[4:]} {
		_, err := f.st.GetApplicationByClientID(ctx, id)
		wantErr(t, err, domain.ErrNotFound)
	}
	for i, name := range []string{"orders:read", "Orders:read"} {
		must(t, f.st.CreatePermission(ctx, &domain.Permission{ID: fmt.Sprintf("p%d", i), TenantID: tn.ID, Name: name, CreatedAt: ts(0)}))
	}
}

func (f fixture) mfa(u *domain.User) *domain.MFA {
	f.t.Helper()
	m := &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: u.TenantID, TOTPSecret: "sealed", CreatedAt: ts(0)}
	must(f.t, f.st.CreateMFA(ctx, m))
	got, err := f.st.GetMFA(ctx, u.TenantID, u.ID)
	must(f.t, err)
	return got
}

func testMFA(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("globex")
	u := f.user(tn.ID, "a@x.test")
	_, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)

	// A record needs a user in the same tenant, and each user has only one.
	wantErr(t, f.st.CreateMFA(ctx, &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: other.ID, CreatedAt: ts(0)}), domain.ErrNotFound)
	wantErr(t, f.st.CreateMFA(ctx, &domain.MFA{ID: security.NewID(), UserID: security.NewID(), TenantID: tn.ID, CreatedAt: ts(0)}), domain.ErrNotFound)
	m := f.mfa(u)
	if m.UserID != u.ID || m.TenantID != tn.ID || m.TOTPSecret != "sealed" || m.ConfirmedAt != nil || m.LastStep != 0 ||
		len(m.RecoveryHashes) != 0 || !m.CreatedAt.Equal(ts(0)) {
		t.Fatalf("unexpected record: %+v", m)
	}
	wantErr(t, f.st.CreateMFA(ctx, &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: tn.ID, CreatedAt: ts(0)}), domain.ErrConflict)
	_, err = f.st.GetMFA(ctx, other.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)

	// An update saves every field that can change, and replaces the version.
	stale := *m
	at := ts(time.Minute)
	until := ts(2 * time.Minute)
	m.ConfirmedAt, m.LastStep, m.RecoveryHashes = &at, 1<<40, []string{"h1", "h2"}
	m.Failures, m.LockedUntil = 7, &until
	must(t, f.st.UpdateMFA(ctx, m))
	got, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if got.ConfirmedAt == nil || !got.ConfirmedAt.Equal(at) || got.LastStep != 1<<40 || got.TOTPSecret != "sealed" ||
		fmt.Sprint(got.RecoveryHashes) != "[h1 h2]" || got.Version == stale.Version ||
		got.Failures != 7 || got.LockedUntil == nil || !got.LockedUntil.Equal(until) {
		t.Fatalf("unexpected record: %+v", got)
	}
	got.Failures, got.LockedUntil = 0, nil
	must(t, f.st.UpdateMFA(ctx, got))
	got, err = f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if got.Failures != 0 || got.LockedUntil != nil {
		t.Fatalf("the failures were not cleared: %+v", got)
	}

	// Neither an old copy nor another tenant can change or delete the record.
	foreign := *got
	foreign.TenantID = other.ID
	for name, bad := range map[string]domain.MFA{"old copy": stale, "other tenant": foreign} {
		if err := f.st.UpdateMFA(ctx, &bad); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s: update got %v, want ErrConflict", name, err)
		}
		if err := f.st.DeleteMFA(ctx, &bad); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s: delete got %v, want ErrConflict", name, err)
		}
	}

	// Changes to the user leave the MFA record alone.
	u.Name, u.UpdatedAt = "New name", ts(time.Hour)
	must(t, f.st.UpdateUser(ctx, u, time.Time{}))
	must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, nil))
	same, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if same.Version != got.Version || same.ID != got.ID || len(same.RecoveryHashes) != 2 {
		t.Fatalf("a change to the user changed the MFA record: %+v", same)
	}

	// A copy from before the record was replaced cannot change the new one,
	// even if both have the same version.
	must(t, f.st.DeleteMFA(ctx, got))
	_, err = f.st.GetMFA(ctx, tn.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.UpdateMFA(ctx, got), domain.ErrConflict)
	fresh := f.mfa(u)
	old := stale
	old.Version = fresh.Version
	wantErr(t, f.st.UpdateMFA(ctx, &old), domain.ErrConflict)
	wantErr(t, f.st.DeleteMFA(ctx, &old), domain.ErrConflict)

	// Deleting the user deletes the record.
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	_, err = f.st.GetMFA(ctx, tn.ID, u.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.UpdateMFA(ctx, fresh), domain.ErrConflict)
}

// Codes are single use because only one of several writers that read the same
// version can save its change.
func testMFARace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "a@x.test")
	m := f.mfa(u)
	const writers = 20
	errs := make([]error, writers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := *m
			c.LastStep = int64(i + 1)
			<-start
			errs[i] = f.st.UpdateMFA(ctx, &c)
		}()
	}
	close(start)
	wg.Wait()
	winner := int64(0)
	for i, err := range errs {
		switch {
		case err == nil && winner == 0:
			winner = int64(i + 1)
		case err == nil:
			t.Fatal("two writers with the same version both succeeded")
		default:
			wantErr(t, err, domain.ErrConflict)
		}
	}
	got, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if winner == 0 || got.LastStep != winner {
		t.Fatalf("saved step %d, but writer %d won", got.LastStep, winner)
	}
}
