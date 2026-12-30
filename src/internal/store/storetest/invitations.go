package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

const retention = domain.InvitationRetention

// newInvitation is a pending invitation for a day, as a store returns it, with
// one field value.
func newInvitation(tenantID, email string, at time.Time) *domain.Invitation {
	return &domain.Invitation{ID: security.NewID(), TenantID: tenantID, Email: email, Name: "N", TokenHash: security.HashToken(security.NewID()),
		RoleIDs: []string{}, GroupIDs: []string{}, Fields: map[string]json.RawMessage{"f": json.RawMessage(`"secret <é>"`)},
		Status: domain.InvitationPending, InvitedByType: "root", ExpiresAt: at.Add(24 * time.Hour), CreatedAt: at, UpdatedAt: at,
		DeleteAt: at.Add(24*time.Hour + retention)}
}

// invite stores an invitation that replaces none.
func (f fixture) invite(inv *domain.Invitation) *domain.Invitation {
	f.t.Helper()
	replaced, err := f.st.CreateInvitation(ctx, inv)
	must(f.t, err)
	if replaced != "" {
		f.t.Fatalf("a first invitation replaced %q", replaced)
	}
	return inv
}

func closed(inv *domain.Invitation, status, userID string, at time.Time) *domain.Invitation {
	c := *inv
	c.Status, c.UserID, c.Fields, c.ClosedAt, c.UpdatedAt, c.DeleteAt = status, userID, nil, &at, at, at.Add(retention)
	return &c
}

func withoutFields(inv *domain.Invitation) *domain.Invitation {
	c := *inv
	c.Fields = nil
	return &c
}

// sameInvitation also compares what is not in the JSON.
func sameInvitation(t *testing.T, what string, want, got *domain.Invitation) {
	t.Helper()
	sameJSON(t, what, want, got)
	wantFields(t, what, got.Fields, want.Fields)
	if got.TokenHash != want.TokenHash || !got.DeleteAt.Equal(want.DeleteAt) {
		t.Fatalf("%s: token hash %s and DeleteAt %v, want %s and %v", what, got.TokenHash, got.DeleteAt, want.TokenHash, want.DeleteAt)
	}
}

// checkInvitation reads the invitation by its ID.
func (f fixture) checkInvitation(what string, want *domain.Invitation, now time.Time) {
	f.t.Helper()
	got, err := f.st.GetInvitation(ctx, want.TenantID, want.ID, now)
	must(f.t, err)
	sameInvitation(f.t, what, want, got)
}

// acceptance accepts inv with a new user.
func acceptance(inv *domain.Invitation, at time.Time) store.InvitationAcceptance {
	return store.InvitationAcceptance{InvitationID: inv.ID, TokenHash: inv.TokenHash, RoleIDs: inv.RoleIDs, GroupIDs: inv.GroupIDs, At: at,
		User: &domain.User{ID: security.NewID(), TenantID: inv.TenantID, Email: inv.Email, Name: inv.Name, PasswordHash: "h",
			Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}}
}

// noAccount checks that a refused acceptance left nothing of its user.
func (f fixture) noAccount(a store.InvitationAcceptance) {
	f.t.Helper()
	_, err := f.st.GetUser(ctx, a.User.TenantID, a.User.ID)
	wantErr(f.t, err, domain.ErrNotFound)
	_, err = f.st.GetUserByEmail(ctx, a.User.TenantID, a.User.Email)
	wantErr(f.t, err, domain.ErrNotFound)
	wantText(f.t, "the effective roles of a refused user", f.effective(a.User.TenantID, a.User.ID))
	wantText(f.t, "the groups of a refused user", f.userGroups(a.User.TenantID, a.User.ID))
}

func testInvitations(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	at := ts(0).Add(123 * time.Millisecond)
	// Every member that a caller can set has a value here that is not its zero
	// value. The roles and groups need not exist.
	full := newInvitation(tn.ID, "ada@example.com", at)
	full.Name, full.RoleIDs, full.GroupIDs = `Ada "é" <b>`, []string{"r2", "r1"}, []string{"g2", "g1"}
	full.Fields = map[string]json.RawMessage{"text": json.RawMessage(`"a \"é\" <b> & c"`), "number": json.RawMessage(`9007199254740991`), "flag": json.RawMessage(`false`)}
	full.InvitedByType, full.InvitedBy, full.Mailed = "user", "admin-1", true
	given := *full
	// What the store sets itself is ignored in what it is given.
	given.Status, given.UserID, given.ClosedAt, given.DeleteAt = domain.InvitationAccepted, "u", &at, at
	f.invite(&given)
	f.checkInvitation("a full invitation", full, at)
	byHash, err := f.st.GetInvitationByTokenHash(ctx, full.TokenHash, at)
	must(t, err)
	sameInvitation(t, "a full invitation by its token", full, byHash)

	// A read returns a copy.
	byHash.RoleIDs[0], byHash.GroupIDs[0] = "changed", "changed"
	copy(byHash.Fields["number"], "1")
	delete(byHash.Fields, "text")
	f.checkInvitation("after changing a copy", full, at)

	// Lists that were never set read as empty ones.
	bare := newInvitation(tn.ID, "bare@example.com", at.Add(time.Second))
	bare.RoleIDs, bare.GroupIDs, bare.Name, bare.Fields = nil, nil, "", nil
	f.invite(bare)
	bare.RoleIDs, bare.GroupIDs = []string{}, []string{}
	f.checkInvitation("a bare invitation", bare, at)

	// The ID and the token hash are unique everywhere. A refused invitation
	// replaces nothing.
	other := f.tenant("beta")
	for _, tenantID := range []string{tn.ID, other.ID} {
		sameID, sameHash := newInvitation(tenantID, full.Email, at), newInvitation(tenantID, full.Email, at)
		sameID.ID, sameHash.TokenHash = bare.ID, bare.TokenHash
		for _, dup := range []*domain.Invitation{sameID, sameHash} {
			_, err := f.st.CreateInvitation(ctx, dup)
			wantErr(t, err, domain.ErrConflict)
		}
	}
	_, err = f.st.CreateInvitation(ctx, newInvitation("no-such-tenant", "x@example.com", at))
	wantErr(t, err, domain.ErrNotFound)
	f.checkInvitation("after refused creates", full, at)
	f.checkInvitation("after refused creates", bare, at)

	// It expires at ExpiresAt. Then no read returns its fields.
	last, expiry := full.ExpiresAt.Add(-time.Millisecond), full.ExpiresAt
	f.checkInvitation("just before the expiry", full, last)
	_, err = f.st.GetInvitationByTokenHash(ctx, full.TokenHash, last)
	must(t, err)
	f.checkInvitation("at the expiry", withoutFields(full), expiry)
	_, err = f.st.GetInvitationByTokenHash(ctx, full.TokenHash, expiry)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetInvitationByTokenHash(ctx, "no such hash", at)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.GetInvitation(ctx, tn.ID, "missing", at)
	wantErr(t, err, domain.ErrNotFound)

	// One of each status, and a second pending one.
	revoked := f.invite(newInvitation(tn.ID, "revoked@example.com", at.Add(2*time.Second)))
	must(t, f.st.RevokeInvitation(ctx, tn.ID, revoked.ID, at.Add(time.Minute)))
	revoked = closed(revoked, domain.InvitationRevoked, "", at.Add(time.Minute))
	accepted := f.invite(newInvitation(tn.ID, "accepted@example.com", at.Add(3*time.Second)))
	a := acceptance(accepted, at.Add(time.Minute))
	_, err = f.st.AcceptInvitation(ctx, a)
	must(t, err)
	accepted = closed(accepted, domain.InvitationAccepted, a.User.ID, at.Add(time.Minute))
	long := newInvitation(tn.ID, "long@example.com", at.Add(4*time.Second))
	long.ExpiresAt, long.DeleteAt = expiry.Add(time.Hour), expiry.Add(time.Hour+retention)
	f.invite(long)
	f.invite(newInvitation(other.ID, "elsewhere@example.com", at))
	for _, x := range []*domain.Invitation{revoked, accepted} {
		f.checkInvitation("a closed invitation", x, at)
		_, err := f.st.GetInvitationByTokenHash(ctx, x.TokenHash, at)
		wantErr(t, err, domain.ErrNotFound)
		wantErr(t, f.st.RevokeInvitation(ctx, tn.ID, x.ID, at), domain.ErrNotFound)
		wantErr(t, f.st.ResendInvitation(ctx, x, x.TokenHash), domain.ErrNotFound)
		f.checkInvitation("a closed invitation after a revoke and a resend", x, at)
	}
	listed := func(status string, now time.Time, want ...*domain.Invitation) {
		t.Helper()
		filter := store.InvitationFilter{Status: status, Now: now}
		all, total, err := f.st.ListInvitations(ctx, tn.ID, filter, store.Page{Limit: 10})
		must(t, err)
		if total != len(want) || len(all) != len(want) {
			t.Fatalf("status %q: %d of %d invitations, want %d", status, len(all), total, len(want))
		}
		var after *store.Cursor
		for i, x := range want {
			sameInvitation(t, fmt.Sprintf("status %q, item %d", status, i), x, all[i])
			one, total, err := f.st.ListInvitations(ctx, tn.ID, filter, store.Page{Limit: 1, After: after})
			must(t, err)
			if total != len(want) || len(one) != 1 || one[0].ID != x.ID {
				t.Fatalf("status %q, page %d: %d items of %d, want the one %s", status, i, len(one), total, x.ID)
			}
			after = &store.Cursor{CreatedAt: x.CreatedAt, ID: x.ID}
		}
	}
	listed("", at, long, accepted, revoked, bare, full)
	listed(domain.InvitationPending, at, long, bare, full)
	listed(domain.InvitationExpired, at)
	listed("", expiry, long, accepted, revoked, bare, withoutFields(full))
	listed(domain.InvitationPending, expiry, long, bare) // bare expires a second later
	listed(domain.InvitationExpired, expiry, withoutFields(full))
	listed(domain.InvitationAccepted, expiry, accepted)
	listed(domain.InvitationRevoked, expiry, revoked)
	listed("other", expiry)
	// Without Now nothing counts as expired, and no fields are returned.
	listed("", time.Time{}, withoutFields(long), accepted, revoked, withoutFields(bare), withoutFields(full))
	listed(domain.InvitationPending, time.Time{}, withoutFields(long), withoutFields(bare), withoutFields(full))
	none, total, err := f.st.ListInvitations(ctx, "no-such-tenant", store.InvitationFilter{Now: at}, store.Page{Limit: 10})
	must(t, err)
	if none == nil || len(none) != 0 || total != 0 {
		t.Fatalf("an unknown tenant: %v of %d", none, total)
	}

	// A resend changes the token, the expiry and the sender, nothing else.
	resent := *full
	resent.TokenHash, resent.ExpiresAt, resent.DeleteAt = security.HashToken("second"), expiry.Add(time.Hour), expiry.Add(time.Hour+retention)
	resent.InvitedByType, resent.InvitedBy, resent.Mailed, resent.UpdatedAt = "root", "", false, at.Add(time.Hour)
	call := resent
	call.Email, call.Name, call.RoleIDs, call.GroupIDs, call.Fields, call.CreatedAt = "x@example.com", "x", nil, nil, nil, at.Add(time.Hour)
	call.Status, call.UserID, call.DeleteAt = domain.InvitationRevoked, "x", at
	wantErr(t, f.st.ResendInvitation(ctx, &call, "another hash"), domain.ErrNotFound)
	taken := call
	taken.TokenHash = bare.TokenHash
	wantErr(t, f.st.ResendInvitation(ctx, &taken, full.TokenHash), domain.ErrConflict)
	f.checkInvitation("after refused resends", full, at)
	must(t, f.st.ResendInvitation(ctx, &call, full.TokenHash))
	f.checkInvitation("a resent invitation", &resent, at)
	wantErr(t, f.st.ResendInvitation(ctx, &call, full.TokenHash), domain.ErrNotFound)
	_, err = f.st.GetInvitationByTokenHash(ctx, full.TokenHash, at)
	wantErr(t, err, domain.ErrNotFound)
	_, err = f.st.AcceptInvitation(ctx, acceptance(full, at))
	wantErr(t, err, domain.ErrNotFound)
	byHash, err = f.st.GetInvitationByTokenHash(ctx, resent.TokenHash, at)
	must(t, err)
	sameInvitation(t, "a resent invitation by its token", &resent, byHash)

	// Resending an expired one makes it pending again, but its fields are gone
	// for good, although no purge had run.
	again := resent
	again.TokenHash, again.UpdatedAt = security.HashToken("third"), resent.ExpiresAt
	again.ExpiresAt, again.DeleteAt = again.UpdatedAt.Add(time.Hour), again.UpdatedAt.Add(time.Hour+retention)
	must(t, f.st.ResendInvitation(ctx, &again, resent.TokenHash))
	again.Fields = nil
	f.checkInvitation("an expired invitation after a resend", &again, again.UpdatedAt)

	// A new invitation for the address replaces the pending one, expired or not.
	at = at.Add(2 * time.Hour)
	for range 2 {
		next := newInvitation(tn.ID, full.Email, at)
		replaced, err := f.st.CreateInvitation(ctx, next)
		must(t, err)
		if replaced != again.ID {
			t.Fatalf("replaced %q, want %q", replaced, again.ID)
		}
		f.checkInvitation("a replaced invitation", closed(&again, domain.InvitationRevoked, "", at), at)
		_, err = f.st.GetInvitationByTokenHash(ctx, again.TokenHash, at)
		wantErr(t, err, domain.ErrNotFound)
		f.checkInvitation("the invitation that replaced it", next, at)
		again, at = *next, next.ExpiresAt.Add(time.Hour)
	}
	// An expired one can be revoked.
	must(t, f.st.RevokeInvitation(ctx, tn.ID, again.ID, at))
	f.checkInvitation("an expired invitation after a revoke", closed(&again, domain.InvitationRevoked, "", at), at)
	f.invite(newInvitation(tn.ID, full.Email, at))
}

func testInvitationIsolation(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	inv := newInvitation(tn.ID, "ada@example.com", ts(0))
	ownRole, ownGroup := f.role(tn.ID, "own"), f.group(tn.ID, "own")
	theirRole, theirGroup := f.role(other.ID, "theirs"), f.group(other.ID, "theirs")
	must(t, f.st.AssignGroupRole(ctx, other.ID, theirGroup.ID, theirRole.ID, ts(0)))
	inv.RoleIDs, inv.GroupIDs = []string{theirRole.ID, ownRole.ID}, []string{theirGroup.ID, ownGroup.ID}
	f.invite(inv)
	theirs := f.invite(newInvitation(other.ID, inv.Email, ts(0))) // the same address in both

	_, err := f.st.GetInvitation(ctx, other.ID, inv.ID, ts(0))
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.RevokeInvitation(ctx, other.ID, inv.ID, ts(0)), domain.ErrNotFound)
	crossed := *inv
	crossed.TenantID, crossed.TokenHash = other.ID, security.HashToken("crossed")
	wantErr(t, f.st.ResendInvitation(ctx, &crossed, inv.TokenHash), domain.ErrNotFound)
	list, total, err := f.st.ListInvitations(ctx, other.ID, store.InvitationFilter{Now: ts(0)}, store.Page{Limit: 10})
	must(t, err)
	if total != 1 || len(list) != 1 || list[0].ID != theirs.ID {
		t.Fatalf("the other tenant lists %d of %d invitations", len(list), total)
	}

	// The user must be of the invitation's tenant.
	a := acceptance(inv, ts(time.Minute))
	a.User.TenantID = other.ID
	_, err = f.st.AcceptInvitation(ctx, a)
	wantErr(t, err, domain.ErrNotFound)
	f.noAccount(a)
	f.checkInvitation("after calls through the other tenant", inv, ts(0))

	// A role and a group of another tenant are skipped, never assigned.
	a.User.TenantID = tn.ID
	out, err := f.st.AcceptInvitation(ctx, a)
	must(t, err)
	wantText(t, "skipped roles", out.SkippedRoles, theirRole.ID)
	wantText(t, "skipped groups", out.SkippedGroups, theirGroup.ID)
	for _, tenantID := range []string{tn.ID, other.ID} {
		var roles, groups []string
		if tenantID == tn.ID {
			roles, groups = []string{"own[] from direct"}, []string{"own"}
		}
		wantText(t, "effective roles", f.effective(tenantID, a.User.ID), roles...)
		wantText(t, "groups", f.userGroups(tenantID, a.User.ID), groups...)
	}
	wantText(t, "members of the other tenant's group", f.members(other.ID, theirGroup.ID))
	f.checkInvitation("the other tenant's invitation", theirs, ts(0))
}

func testInvitationReplaceRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	created := 0
	for round := range 5 {
		invs := make([]*domain.Invitation, 8)
		fns := make([]func() error, len(invs))
		for i := range invs {
			invs[i] = newInvitation(tn.ID, "ada@example.com", ts(time.Duration(round)*time.Minute))
			fns[i] = func() error { _, err := f.st.CreateInvitation(ctx, invs[i]); return err }
		}
		succeeded := map[string]bool{}
		for i, err := range together(fns...) {
			if err == nil {
				succeeded[invs[i].ID] = true
			} else if !errors.Is(err, domain.ErrConflict) {
				t.Fatalf("round %d: got %v, want nil or ErrConflict", round, err)
			}
		}
		created += len(succeeded)
		now := store.InvitationFilter{Status: domain.InvitationPending, Now: ts(time.Hour)}
		pending, total, err := f.st.ListInvitations(ctx, tn.ID, now, store.Page{Limit: 10})
		must(t, err)
		if total != 1 || len(pending) != 1 || !succeeded[pending[0].ID] {
			t.Fatalf("round %d: %d pending invitations after %d successes, want one of those", round, total, len(succeeded))
		}
		now.Status = domain.InvitationRevoked
		_, total, err = f.st.ListInvitations(ctx, tn.ID, now, store.Page{Limit: 1})
		must(t, err)
		if total != created-1 {
			t.Fatalf("round %d: %d revoked invitations, want %d", round, total, created-1)
		}
	}
	replaceAcceptRace(t, f)
}

// replaceAcceptRace runs an acceptance against a new invitation for the same
// address. The first invitation ends as one of the two left it.
func replaceAcceptRace(t *testing.T, f fixture) {
	tn := f.tenant("beta")
	for round := range 20 {
		inv := f.invite(newInvitation(tn.ID, fmt.Sprintf("u%d@example.com", round), ts(0)))
		next := newInvitation(tn.ID, inv.Email, ts(2*time.Minute))
		a := acceptance(inv, ts(time.Minute))
		replaced := ""
		fns := []func() error{
			func() error { _, err := f.st.AcceptInvitation(ctx, a); return err },
			func() (err error) { replaced, err = f.st.CreateInvitation(ctx, next); return err },
		}
		first := round % 2
		errs := together(fns[first], fns[1-first])
		accepted, created := errs[first], errs[1-first]
		if accepted != nil && !errors.Is(accepted, domain.ErrNotFound) || created != nil && !errors.Is(created, store.ErrInvitationBusy) {
			t.Fatalf("round %d: acceptance %v, create %v", round, accepted, created)
		}
		if accepted == nil {
			f.checkInvitation("after the acceptance won", closed(inv, domain.InvitationAccepted, a.User.ID, a.At), ts(0))
			if replaced != "" {
				t.Fatalf("round %d: the create says that it replaced %q, which was accepted", round, replaced)
			}
		} else {
			must(t, created)
			f.checkInvitation("after the create won", closed(inv, domain.InvitationRevoked, "", next.CreatedAt), ts(0))
			if replaced != inv.ID {
				t.Fatalf("round %d: replaced %q, want %q", round, replaced, inv.ID)
			}
			f.noAccount(a)
		}
		if created == nil {
			f.checkInvitation("the new invitation", next, ts(0))
		}
	}
}

// rights makes two roles and two groups, one of which has a role of its own, and
// puts them in the invitation.
func (f fixture) rights(inv *domain.Invitation) {
	f.t.Helper()
	viaGroup := f.role(inv.TenantID, "via group")
	inv.RoleIDs = []string{f.role(inv.TenantID, "editor").ID, f.role(inv.TenantID, "author").ID}
	inv.GroupIDs = []string{f.group(inv.TenantID, "staff").ID, f.group(inv.TenantID, "all").ID}
	must(f.t, f.st.AssignGroupRole(ctx, inv.TenantID, inv.GroupIDs[0], viaGroup.ID, ts(0)))
}

func (f fixture) checkRights(u *domain.User) {
	f.t.Helper()
	wantText(f.t, "effective roles", f.effective(u.TenantID, u.ID), "author[] from direct", "editor[] from direct", "via group[] from staff")
	wantText(f.t, "groups", f.userGroups(u.TenantID, u.ID), "all", "staff")
}

func testInvitationAccept(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	inv := newInvitation(tn.ID, "ada@example.com", ts(0))
	f.rights(inv)
	f.invite(inv)
	a := acceptance(inv, ts(time.Minute))
	a.User.Name, a.User.EmailVerified = "Ada", true
	a.User.Fields = map[string]json.RawMessage{"f": json.RawMessage(`"<é>"`), "n": json.RawMessage(`9007199254740991`)}
	a.OPAQUE = f.opaqueRecord(a.User, 7)
	a.User.PasswordHash = a.OPAQUE.PasswordHash()
	a.RoleIDs = append(slices.Clone(inv.RoleIDs), inv.RoleIDs[0]) // a duplicate changes nothing
	a.GroupIDs = append(slices.Clone(inv.GroupIDs), inv.GroupIDs[0])

	// Every refusal leaves the invitation as it was, and no user.
	refused := func(what string, want error, change func(*store.InvitationAcceptance)) {
		t.Helper()
		bad := a
		change(&bad)
		if _, err := f.st.AcceptInvitation(ctx, bad); !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", what, err, want)
		}
		f.noAccount(bad)
		f.checkInvitation(what, inv, ts(0))
	}
	refused("an unknown invitation", domain.ErrNotFound, func(x *store.InvitationAcceptance) { x.InvitationID = "missing" })
	refused("a wrong token", domain.ErrNotFound, func(x *store.InvitationAcceptance) { x.TokenHash = "wrong" })
	refused("an expired invitation", domain.ErrNotFound, func(x *store.InvitationAcceptance) { x.At = inv.ExpiresAt })
	refused("another address", domain.ErrNotFound, func(x *store.InvitationAcceptance) {
		u := *x.User
		u.Email = "eve@example.com"
		x.User = &u
	})
	refused("51 groups", domain.ErrUserGroupLimitReached, func(x *store.InvitationAcceptance) {
		x.GroupIDs = nil
		for i := range domain.MaxGroupsPerUser + 1 {
			x.GroupIDs = append(x.GroupIDs, fmt.Sprintf("g%d", i))
		}
	})

	out, err := f.st.AcceptInvitation(ctx, a)
	must(t, err)
	if len(out.SkippedRoles) != 0 || len(out.SkippedGroups) != 0 || out.RecoveredUserID != "" {
		t.Fatalf("outcome = %+v, want nothing", out)
	}
	u, err := f.st.GetUserByEmail(ctx, tn.ID, inv.Email)
	must(t, err)
	sameJSON(t, "the user", a.User, u)
	wantFields(t, "the user", u.Fields, a.User.Fields)
	f.checkOPAQUERecord(a.OPAQUE)
	f.checkRights(u)
	direct, err := f.st.ListUserRoles(ctx, tn.ID, u.ID)
	must(t, err)
	if len(direct) != 2 {
		t.Fatalf("%d direct roles, want 2", len(direct))
	}
	f.checkInvitation("an accepted invitation", closed(inv, domain.InvitationAccepted, u.ID, a.At), ts(0))

	// It works once, also when its user is gone.
	_, err = f.st.AcceptInvitation(ctx, acceptance(inv, ts(time.Minute)))
	wantErr(t, err, domain.ErrNotFound)
	must(t, f.st.DeleteUser(ctx, tn.ID, u.ID))
	b := acceptance(inv, ts(time.Minute))
	_, err = f.st.AcceptInvitation(ctx, b)
	wantErr(t, err, domain.ErrNotFound)
	f.noAccount(b)

	// With a password there is no OPAQUE record. The last moment counts, and so
	// do 50 groups, of which all are gone here.
	inv = f.invite(newInvitation(tn.ID, "bob@example.com", ts(0)))
	a = acceptance(inv, inv.ExpiresAt.Add(-time.Millisecond))
	for i := range domain.MaxGroupsPerUser {
		a.GroupIDs = append(a.GroupIDs, fmt.Sprintf("g%d", i))
	}
	out, err = f.st.AcceptInvitation(ctx, a)
	must(t, err)
	if !slices.Equal(out.SkippedGroups, a.GroupIDs) {
		t.Fatalf("skipped groups = %q, want %q", out.SkippedGroups, a.GroupIDs)
	}
	_, err = f.st.GetOPAQUERecord(ctx, tn.ID, a.User.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantText(t, "effective roles of a user without rights", f.effective(tn.ID, a.User.ID))
}

func testInvitationAcceptRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	inv := newInvitation(tn.ID, "", ts(0))
	f.rights(inv)
	for round := range 5 {
		x := newInvitation(tn.ID, fmt.Sprintf("u%d@example.com", round), ts(0))
		x.RoleIDs, x.GroupIDs = inv.RoleIDs, inv.GroupIDs
		f.invite(x)
		as := make([]store.InvitationAcceptance, 8)
		fns := make([]func() error, len(as))
		for i := range as {
			as[i] = acceptance(x, ts(time.Minute))
			fns[i] = func() error { _, err := f.st.AcceptInvitation(ctx, as[i]); return err }
		}
		won := -1
		for i, err := range together(fns...) {
			switch {
			case err == nil && won < 0:
				won = i
			case err == nil:
				t.Fatalf("round %d: two acceptances succeeded", round)
			case !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, store.ErrInvitationBusy):
				t.Fatalf("round %d: got %v, want nil, ErrNotFound or ErrInvitationBusy", round, err)
			}
		}
		if won < 0 {
			t.Fatalf("round %d: no acceptance succeeded", round)
		}
		_, total, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{}, store.Page{Limit: 1})
		must(t, err)
		if total != round+1 {
			t.Fatalf("round %d: %d users, want %d", round, total, round+1)
		}
		u, err := f.st.GetUserByEmail(ctx, tn.ID, x.Email)
		must(t, err)
		if u.ID != as[won].User.ID {
			t.Fatalf("round %d: the user is %s, want that of the acceptance that succeeded", round, u.ID)
		}
		f.checkRights(u)
		f.checkInvitation("after the race", closed(x, domain.InvitationAccepted, u.ID, ts(time.Minute)), ts(0))
	}
}

// closeRace runs an acceptance with the first token against another call that
// ends that token. Exactly one of them wins.
func closeRace(t *testing.T, f fixture, other func(inv *domain.Invitation) error, after func(inv *domain.Invitation)) {
	tn := f.tenant("acme")
	for round := range 20 {
		inv := f.invite(newInvitation(tn.ID, fmt.Sprintf("u%d@example.com", round), ts(0)))
		a := acceptance(inv, ts(time.Minute))
		fns := []func() error{
			func() error { _, err := f.st.AcceptInvitation(ctx, a); return err },
			func() error { return other(inv) },
		}
		// Calls tend to start in order, so the order changes every round.
		first := round % 2
		errs := together(fns[first], fns[1-first])
		accepted, ended := errs[first], errs[1-first]
		for _, err := range errs {
			if err != nil && !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, store.ErrInvitationBusy) {
				t.Fatalf("round %d: got %v, want nil, ErrNotFound or ErrInvitationBusy", round, err)
			}
		}
		if (accepted == nil) == (ended == nil) {
			t.Fatalf("round %d: acceptance %v, other call %v; want exactly one to win", round, accepted, ended)
		}
		if accepted == nil {
			f.checkInvitation("after the acceptance won", closed(inv, domain.InvitationAccepted, a.User.ID, a.At), ts(0))
			_, err := f.st.GetUser(ctx, tn.ID, a.User.ID)
			must(t, err)
			continue
		}
		f.noAccount(a)
		after(inv)
	}
}

func testInvitationRevokeRace(t *testing.T, f fixture) {
	at := ts(2 * time.Minute)
	closeRace(t, f, func(inv *domain.Invitation) error { return f.st.RevokeInvitation(ctx, inv.TenantID, inv.ID, at) },
		func(inv *domain.Invitation) {
			f.checkInvitation("after the revoke won", closed(inv, domain.InvitationRevoked, "", at), ts(0))
			// Also when nothing else happens at the same moment.
			_, err := f.st.AcceptInvitation(ctx, acceptance(inv, ts(time.Minute)))
			wantErr(t, err, domain.ErrNotFound)
		})
}

func testInvitationResendRace(t *testing.T, f fixture) {
	resent := func(inv *domain.Invitation) *domain.Invitation {
		c := *inv
		c.TokenHash, c.UpdatedAt = security.HashToken("again "+inv.ID), ts(2*time.Minute)
		return &c
	}
	closeRace(t, f, func(inv *domain.Invitation) error { return f.st.ResendInvitation(ctx, resent(inv), inv.TokenHash) },
		func(inv *domain.Invitation) {
			f.checkInvitation("after the resend won", resent(inv), ts(0))
			a := acceptance(inv, ts(time.Minute))
			_, err := f.st.AcceptInvitation(ctx, a) // with the old token
			wantErr(t, err, domain.ErrNotFound)
			f.noAccount(a)
			_, err = f.st.AcceptInvitation(ctx, acceptance(resent(inv), ts(time.Minute)))
			must(t, err)
		})

	// Of several resends at once one wins, and its token is the one that works.
	tn := f.tenant("beta")
	for round := range 5 {
		inv := f.invite(newInvitation(tn.ID, fmt.Sprintf("u%d@example.com", round), ts(0)))
		hashes := make([]string, 6)
		fns := make([]func() error, len(hashes))
		for i := range hashes {
			c := *inv
			hashes[i] = security.HashToken(security.NewID())
			c.TokenHash = hashes[i]
			fns[i] = func() error { return f.st.ResendInvitation(ctx, &c, inv.TokenHash) }
		}
		var won []string
		for i, err := range together(fns...) {
			if err == nil {
				won = append(won, hashes[i])
			} else if !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("round %d: got %v, want nil or ErrNotFound", round, err)
			}
		}
		got, err := f.st.GetInvitation(ctx, tn.ID, inv.ID, ts(0))
		must(t, err)
		if len(won) != 1 || got.TokenHash != won[0] {
			t.Fatalf("round %d: %d resends succeeded, or the token is not that of the one that did", round, len(won))
		}
	}
}

func testInvitationAddressTaken(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	inv := newInvitation(tn.ID, "ada@example.com", ts(0))
	f.rights(inv)
	f.invite(inv)
	last := ts(time.Second)
	taken := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: inv.Email, Name: "Eve", PasswordHash: "theirs",
		Status: domain.StatusDisabled, LastLoginAt: &last, CreatedAt: ts(0), UpdatedAt: ts(0),
		Fields: map[string]json.RawMessage{"f": json.RawMessage(`"kept"`)}}
	must(t, f.st.CreateUser(ctx, taken))
	unchanged := func(want *domain.User) {
		t.Helper()
		got, err := f.st.GetUser(ctx, want.TenantID, want.ID)
		must(t, err)
		sameJSON(t, "the existing user", want, got)
		wantFields(t, "the existing user", got.Fields, want.Fields)
		if got.PasswordHash != want.PasswordHash || got.FailedLogins != 0 {
			t.Fatalf("the existing user has the password hash %q and %d failures", got.PasswordHash, got.FailedLogins)
		}
		wantText(t, "roles of the existing user", f.effective(want.TenantID, want.ID))
		wantText(t, "groups of the existing user", f.userGroups(want.TenantID, want.ID))
		_, err = f.st.GetOPAQUERecord(ctx, want.TenantID, want.ID)
		wantErr(t, err, domain.ErrNotFound)
		f.checkInvitation("a refused invitation", inv, ts(0))
	}
	a := acceptance(inv, ts(time.Minute))
	a.OPAQUE = f.opaqueRecord(a.User, 1)
	a.User.PasswordHash = a.OPAQUE.PasswordHash()
	out, err := f.st.AcceptInvitation(ctx, a)
	wantErr(t, err, domain.ErrConflict)
	if out.RecoveredUserID != "" {
		t.Fatalf("someone else's account was taken for %q, an earlier attempt", out.RecoveredUserID)
	}
	unchanged(taken)
	_, err = f.st.GetUser(ctx, tn.ID, a.User.ID)
	wantErr(t, err, domain.ErrNotFound)

	// The same with a user ID that is taken, in this tenant or another, once the
	// address is free.
	must(t, f.st.DeleteUser(ctx, tn.ID, taken.ID))
	for _, tenantID := range []string{tn.ID, other.ID} {
		x := f.user(tenantID, "bob@example.com")
		b := a
		u := *a.User
		u.ID = x.ID
		b.User, b.OPAQUE = &u, nil
		_, err = f.st.AcceptInvitation(ctx, b)
		wantErr(t, err, domain.ErrConflict)
		unchanged(x)
	}

	// The invitation still works.
	_, err = f.st.AcceptInvitation(ctx, a)
	must(t, err)
	f.checkRights(a.User)
	f.checkOPAQUERecord(a.OPAQUE)
}

func testInvitationSkipsDeleted(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	inv := newInvitation(tn.ID, "ada@example.com", ts(0))
	f.rights(inv)
	goneRole, goneGroup := f.role(tn.ID, "gone"), f.group(tn.ID, "gone")
	inv.RoleIDs = slices.Insert(inv.RoleIDs, 1, goneRole.ID)
	inv.GroupIDs = slices.Insert(inv.GroupIDs, 1, goneGroup.ID)
	f.invite(inv)
	must(t, f.st.DeleteRole(ctx, tn.ID, goneRole.ID))
	must(t, f.st.DeleteGroup(ctx, tn.ID, goneGroup.ID))
	f.checkInvitation("after its role and group were deleted", inv, ts(0))
	a := acceptance(inv, ts(time.Minute))
	out, err := f.st.AcceptInvitation(ctx, a)
	must(t, err)
	wantText(t, "skipped roles", out.SkippedRoles, goneRole.ID)
	wantText(t, "skipped groups", out.SkippedGroups, goneGroup.ID)
	f.checkRights(a.User)

	// Deleted at the same moment: the acceptance succeeds, and the user has
	// what is left.
	for round := range 10 {
		role, group := f.role(tn.ID, fmt.Sprintf("gone %d", round)), f.group(tn.ID, fmt.Sprintf("gone %d", round))
		x := newInvitation(tn.ID, fmt.Sprintf("u%d@example.com", round), ts(0))
		x.RoleIDs = append([]string{role.ID}, a.RoleIDs...)
		x.GroupIDs = append([]string{group.ID}, a.GroupIDs...)
		f.invite(x)
		b := acceptance(x, ts(time.Minute))
		for i, err := range together(
			func() error { _, err := f.st.AcceptInvitation(ctx, b); return err },
			func() error { return f.st.DeleteRole(ctx, tn.ID, role.ID) },
			func() error { return f.st.DeleteGroup(ctx, tn.ID, group.ID) },
		) {
			if err != nil {
				t.Fatalf("round %d, call %d: %v", round, i, err)
			}
		}
		f.checkRights(b.User)
	}
}

func testInvitationPurge(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	inv := f.invite(newInvitation(tn.ID, "ada@example.com", ts(0)))
	later := newInvitation(tn.ID, "bob@example.com", ts(0))
	later.ExpiresAt, later.DeleteAt = ts(50*24*time.Hour), ts(50*24*time.Hour+retention)
	f.invite(later)
	revoked := f.invite(newInvitation(tn.ID, "eve@example.com", ts(0)))
	must(t, f.st.RevokeInvitation(ctx, tn.ID, revoked.ID, ts(0)))
	revoked = closed(revoked, domain.InvitationRevoked, "", ts(0))
	accepted := f.invite(newInvitation(tn.ID, "joe@example.com", ts(0)))
	a := acceptance(accepted, ts(time.Second))
	_, err := f.st.AcceptInvitation(ctx, a)
	must(t, err)
	accepted = closed(accepted, domain.InvitationAccepted, a.User.ID, a.At)

	purge := func(now time.Time, want int) {
		t.Helper()
		n, err := f.st.PurgeInvitations(ctx, now)
		must(t, err)
		if n != want {
			t.Fatalf("at %v: %d deleted, want %d", now, n, want)
		}
	}
	gone := func(x *domain.Invitation) {
		t.Helper()
		_, err := f.st.GetInvitation(ctx, tn.ID, x.ID, ts(0))
		wantErr(t, err, domain.ErrNotFound)
	}
	// Reading as of ts(0) shows the fields that are stored, also once the
	// invitation has expired.
	purge(inv.ExpiresAt.Add(-time.Millisecond), 0)
	f.checkInvitation("before the expiry", inv, ts(0))
	purge(inv.ExpiresAt, 0)
	inv = withoutFields(inv)
	f.checkInvitation("after the expiry", inv, ts(0))

	// 30 days after each was closed or expired.
	purge(revoked.DeleteAt.Add(-time.Millisecond), 0)
	f.checkInvitation("a revoked invitation just before its 30 days", revoked, ts(0))
	purge(revoked.DeleteAt, 1)
	gone(revoked)
	f.checkInvitation("an accepted invitation just before its 30 days", accepted, ts(0))
	purge(accepted.DeleteAt, 1)
	gone(accepted)
	if _, err := f.st.GetUser(ctx, tn.ID, a.User.ID); err != nil {
		t.Fatalf("the user went with the invitation: %v", err)
	}
	purge(inv.DeleteAt.Add(-time.Millisecond), 0)
	f.checkInvitation("an expired invitation just before its 30 days", inv, ts(0))
	purge(inv.DeleteAt, 1)
	gone(inv)
	f.checkInvitation("another invitation", later, ts(0))
	f.invite(newInvitation(tn.ID, inv.Email, ts(0)))
}
