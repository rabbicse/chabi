package mongostore

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// stopper stops a call at one of its commands, as if Chabi had crashed there,
// or was very slow: the call can go on later.
type stopper struct {
	mu   sync.Mutex
	next *stop
}

type stop struct {
	command, collection string
	after               bool // stop at whatever command follows this one
	reached, resume     chan struct{}
}

func (s *stopper) hook(command, collection string, _ bson.Raw) {
	s.mu.Lock()
	x := s.next
	if x == nil || (x.command != "" && (x.command != command || x.collection != collection)) {
		s.mu.Unlock()
		return
	}
	if x.after {
		x.after, x.command = false, ""
		s.mu.Unlock()
		return
	}
	s.next = nil
	s.mu.Unlock()
	close(x.reached)
	<-x.resume
}

// run starts fn and returns once it has stopped. The function it returns lets
// it go on and returns its error. No other call may run until then.
func (s *stopper) run(t *testing.T, x stop, fn func() error) (resume func() error) {
	t.Helper()
	x.reached, x.resume = make(chan struct{}), make(chan struct{})
	s.mu.Lock()
	s.next = &x
	s.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	release := sync.OnceFunc(func() { close(x.resume) })
	t.Cleanup(release)
	select {
	case <-x.reached:
	case err := <-done:
		t.Fatalf("the call ended with %v before it reached the place to stop", err)
	}
	return func() error {
		release()
		return <-done
	}
}

var (
	beforeUser  = stop{command: "insert", collection: "users"}
	afterUser   = stop{command: "insert", collection: "users", after: true}
	beforeClose = stop{command: "update", collection: "invitations"}
)

func stoppable(t *testing.T) (*Store, *stopper) {
	s := &stopper{}
	return newStore(t, s.hook), s
}

func addTenant(t *testing.T, st *Store) string {
	t.Helper()
	tn := &domain.Tenant{ID: security.NewID(), Slug: security.NewID(), Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateTenant(t.Context(), tn))
	return tn.ID
}

func newInvitation(tenantID string) *domain.Invitation {
	return &domain.Invitation{ID: security.NewID(), TenantID: tenantID, Email: "ada@example.com", TokenHash: security.NewID(),
		Fields: map[string]json.RawMessage{"f": json.RawMessage(`"secret"`)}, InvitedByType: "root",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}
}

// invite makes an invitation in a new tenant that gives the role "editor" and
// the group "staff", which has the role "viewer".
func invite(t *testing.T, st *Store) *domain.Invitation {
	t.Helper()
	inv := newInvitation(addTenant(t, st))
	g := addGroup(t, st, inv.TenantID, "staff")
	must(t, st.AssignGroupRole(t.Context(), inv.TenantID, g.ID, addRole(t, st, inv.TenantID, "viewer").ID, now))
	inv.RoleIDs, inv.GroupIDs = []string{addRole(t, st, inv.TenantID, "editor").ID}, []string{g.ID}
	_, err := st.CreateInvitation(t.Context(), inv)
	must(t, err)
	return inv
}

// acceptance accepts inv with a new user who has an OPAQUE record.
func acceptance(inv *domain.Invitation, at time.Time) store.InvitationAcceptance {
	u := &domain.User{ID: security.NewID(), TenantID: inv.TenantID, Email: inv.Email, Status: domain.StatusActive,
		Fields: map[string]json.RawMessage{"f": json.RawMessage(`"secret"`)}, CreatedAt: at, UpdatedAt: at}
	r := &domain.OPAQUERecord{ID: security.NewID(), TenantID: inv.TenantID, UserID: u.ID, Suite: 1, Record: []byte{1}, CreatedAt: at}
	u.PasswordHash = r.PasswordHash()
	return store.InvitationAcceptance{InvitationID: inv.ID, TokenHash: inv.TokenHash, User: u,
		RoleIDs: inv.RoleIDs, GroupIDs: inv.GroupIDs, OPAQUE: r, At: at}
}

// sameRegistration finishes the OPAQUE registration of a again: with the same
// user ID and the same record ID.
func sameRegistration(a store.InvitationAcceptance, at time.Time) store.InvitationAcceptance {
	u, r := *a.User, *a.OPAQUE
	u.CreatedAt, u.UpdatedAt, r.CreatedAt = at, at, at
	a.User, a.OPAQUE, a.At = &u, &r, at
	return a
}

func accept(t *testing.T, st *Store, a store.InvitationAcceptance) func() error {
	return func() error { _, err := st.AcceptInvitation(t.Context(), a); return err }
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v (%T), want %v (%T)", what, err, err, want, want)
	}
}

func wantUsers(t *testing.T, st *Store, tenantID string, want int64) {
	t.Helper()
	if n := count(t, st.users, bson.D{eq("tenant_id", tenantID)}); n != want {
		t.Fatalf("the tenant has %d users, want %d", n, want)
	}
}

func wantStatus(t *testing.T, st *Store, inv *domain.Invitation, status string) *domain.Invitation {
	t.Helper()
	got, err := st.GetInvitation(t.Context(), inv.TenantID, inv.ID, now)
	must(t, err)
	if got.Status != status {
		t.Fatalf("the invitation is %s, want %s", got.Status, status)
	}
	return got
}

// wantAccepted checks that a's user is the only one of the tenant and is
// complete, and that the invitation is accepted with them.
func wantAccepted(t *testing.T, st *Store, inv *domain.Invitation, a store.InvitationAcceptance) {
	t.Helper()
	wantUsers(t, st, inv.TenantID, 1)
	u, err := st.GetUser(t.Context(), inv.TenantID, a.User.ID)
	must(t, err)
	if string(u.Fields["f"]) != `"secret"` {
		t.Fatalf("the user has the field values %q", u.Fields)
	}
	wantNames(t, "effective roles", effectiveRoles(t, st, inv.TenantID, u.ID), "editor from direct", "viewer from staff")
	wantNames(t, "groups", groupsOfUser(t, st, inv.TenantID, u.ID), "staff")
	r, err := st.GetOPAQUERecord(t.Context(), inv.TenantID, u.ID)
	must(t, err)
	if r.ID != a.OPAQUE.ID {
		t.Fatalf("the user has the OPAQUE record %s, want %s", r.ID, a.OPAQUE.ID)
	}
	got := wantStatus(t, st, inv, domain.InvitationAccepted)
	if got.UserID != u.ID || got.Fields != nil || got.ClosedAt == nil || !got.ClosedAt.Equal(a.At) || !got.DeleteAt.Equal(a.At.Add(domain.InvitationRetention)) {
		t.Fatalf("the accepted invitation is %+v", got)
	}
}

// TestMongoInvitationHalfFinished stops an acceptance after its claim and after
// its user was inserted. For a minute nobody else can accept. Then there is one
// complete user, and there still is when the first acceptance goes on.
func TestMongoInvitationHalfFinished(t *testing.T) {
	st, s := stoppable(t)
	for _, c := range []struct {
		name       string
		at         stop
		userExists bool
		newAddress bool // the user changes their address before the next acceptance
	}{
		{"after the claim", beforeUser, false, false},
		{"after the insert", afterUser, true, false},
		{"after the insert, with a new address", afterUser, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			inv := invite(t, st)
			first := acceptance(inv, now)
			resume := s.run(t, c.at, accept(t, st, first))
			for _, at := range []time.Time{now, now.Add(time.Minute - time.Millisecond)} {
				wantErr(t, "a second acceptance within the minute", accept(t, st, acceptance(inv, at))(), store.ErrInvitationBusy)
			}
			wantStatus(t, st, inv, domain.InvitationPending)
			if c.newAddress {
				u := *first.User
				u.Email = "new@example.com"
				must(t, st.UpdateUser(t.Context(), &u, time.Time{}))
			}

			second := acceptance(inv, now.Add(time.Minute))
			out, err := st.AcceptInvitation(t.Context(), second)
			winner := second
			var wantResumed error = domain.ErrConflict
			if c.userExists {
				wantErr(t, "an acceptance after the minute", err, domain.ErrConflict)
				if out.RecoveredUserID != first.User.ID {
					t.Fatalf("recovered user %q, want %q", out.RecoveredUserID, first.User.ID)
				}
				winner, wantResumed = first, nil
			} else {
				must(t, err)
			}
			wantAccepted(t, st, inv, winner)
			wantErr(t, "the first acceptance", resume(), wantResumed)
			wantAccepted(t, st, inv, winner)
			wantErr(t, "a third acceptance", accept(t, st, acceptance(inv, now.Add(2*time.Minute)))(), domain.ErrNotFound)
		})
	}
}

// TestMongoInvitationLostClaim: an acceptance goes on after its claim has run
// out and another one took over.
func TestMongoInvitationLostClaim(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()

	t.Run("the address is taken", func(t *testing.T) {
		inv := invite(t, st)
		resume := s.run(t, beforeUser, accept(t, st, acceptance(inv, now)))
		second := acceptance(inv, now.Add(time.Minute))
		must(t, accept(t, st, second)())
		wantErr(t, "the slow acceptance", resume(), domain.ErrConflict)
		wantAccepted(t, st, inv, second)
	})

	t.Run("the address is free again", func(t *testing.T) {
		inv := invite(t, st)
		first, second := acceptance(inv, now), acceptance(inv, now.Add(time.Minute))
		resume := s.run(t, beforeUser, accept(t, st, first))
		must(t, accept(t, st, second)())
		moved := *second.User
		moved.Email = "new@example.com"
		must(t, st.UpdateUser(ctx, &moved, time.Time{}))
		wantErr(t, "the slow acceptance", resume(), domain.ErrNotFound)
		_, err := st.GetUser(ctx, inv.TenantID, first.User.ID)
		wantErr(t, "the user of the slow acceptance", err, domain.ErrNotFound)
		wantAccepted(t, st, inv, second)
	})

	// The second acceptance has found the user of the first and is about to
	// close the invitation with them when the first one removes them. The
	// invitation must not end as accepted by nobody.
	t.Run("the user is withdrawn during the recovery", func(t *testing.T) {
		inv := invite(t, st)
		resumeFirst := s.run(t, afterUser, accept(t, st, acceptance(inv, now)))
		resumeSecond := s.run(t, beforeClose, accept(t, st, acceptance(inv, now.Add(time.Minute))))
		wantErr(t, "the slow acceptance", resumeFirst(), domain.ErrNotFound)
		wantErr(t, "the second acceptance", resumeSecond(), store.ErrInvitationBusy)
		wantUsers(t, st, inv.TenantID, 0)
		wantStatus(t, st, inv, domain.InvitationPending)
		third := acceptance(inv, now.Add(time.Minute))
		must(t, accept(t, st, third)())
		wantAccepted(t, st, inv, third)
	})
}

// TestMongoInvitationRevokeAfterCrash: a revoke, a resend and a new invitation
// have to wait while a claim is live. After that they find an accepted
// invitation if the user exists, and otherwise do their work, and the
// acceptance fails when it goes on.
func TestMongoInvitationRevokeAfterCrash(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	for name, c := range map[string]struct {
		do     func(inv *domain.Invitation, at time.Time) error
		status string // of the invitation, if there is no user
	}{
		"revoke": {func(inv *domain.Invitation, at time.Time) error {
			return st.RevokeInvitation(ctx, inv.TenantID, inv.ID, at)
		}, domain.InvitationRevoked},
		"resend": {func(inv *domain.Invitation, at time.Time) error {
			again := *inv
			again.TokenHash, again.UpdatedAt = security.NewID(), at
			return st.ResendInvitation(ctx, &again, inv.TokenHash)
		}, domain.InvitationPending},
		"replace": {func(inv *domain.Invitation, at time.Time) error {
			next := newInvitation(inv.TenantID)
			next.CreatedAt = at
			replaced, err := st.CreateInvitation(ctx, next)
			if err == nil && replaced == "" {
				return domain.ErrNotFound // it found no pending invitation
			}
			return err
		}, domain.InvitationRevoked},
	} {
		t.Run(name+" with the user", func(t *testing.T) {
			inv := invite(t, st)
			a := acceptance(inv, now)
			resume := s.run(t, afterUser, accept(t, st, a))
			wantErr(t, "within the minute", c.do(inv, now.Add(time.Minute-time.Millisecond)), store.ErrInvitationBusy)
			wantErr(t, "after the minute", c.do(inv, now.Add(time.Minute)), domain.ErrNotFound)
			wantAccepted(t, st, inv, a)
			must(t, resume())
			wantAccepted(t, st, inv, a)
		})
		t.Run(name+" without the user", func(t *testing.T) {
			inv := invite(t, st)
			resume := s.run(t, beforeUser, accept(t, st, acceptance(inv, now)))
			wantErr(t, "within the minute", c.do(inv, now.Add(time.Minute-time.Millisecond)), store.ErrInvitationBusy)
			must(t, c.do(inv, now.Add(time.Minute)))
			wantErr(t, "the acceptance", resume(), domain.ErrNotFound)
			wantStatus(t, st, inv, c.status)
			wantUsers(t, st, inv.TenantID, 0)
		})
	}
}

// TestMongoInvitationPurgeAfterCrash: a purge leaves a live claim alone and
// settles one that has run out, before it clears the fields.
func TestMongoInvitationPurgeAfterCrash(t *testing.T) {
	st, s := stoppable(t)
	fields := func(inv *domain.Invitation) bool {
		return count(t, st.invitations, bson.D{eq("_id", inv.ID), eq("fields", bson.D{eq("$ne", nil)})}) == 1
	}
	for _, userExists := range []bool{true, false} {
		inv := newInvitation(addTenant(t, st))
		inv.ExpiresAt = now.Add(time.Second)
		_, err := st.CreateInvitation(t.Context(), inv)
		must(t, err)
		a, at := acceptance(inv, now), beforeUser
		if userExists {
			at = afterUser
		}
		resume := s.run(t, at, accept(t, st, a))
		purge := func(at time.Time) {
			t.Helper()
			if n, err := st.PurgeInvitations(t.Context(), at); err != nil || n != 0 {
				t.Fatalf("purge: %d deleted, %v", n, err)
			}
		}
		purge(now.Add(time.Minute - time.Millisecond))
		if !fields(inv) {
			t.Fatal("the purge changed an invitation that is being accepted")
		}
		purge(now.Add(time.Minute))
		if fields(inv) {
			t.Fatal("the fields are still there after the purge")
		}
		if userExists {
			if got := wantStatus(t, st, inv, domain.InvitationAccepted); got.UserID != a.User.ID {
				t.Fatalf("accepted with %q, want %q", got.UserID, a.User.ID)
			}
			must(t, resume())
			wantUsers(t, st, inv.TenantID, 1)
			continue
		}
		wantStatus(t, st, inv, domain.InvitationPending)
		wantErr(t, "the acceptance", resume(), domain.ErrNotFound)
		wantUsers(t, st, inv.TenantID, 0)
	}
}

// TestMongoInvitationFailedRecovery: an acceptance that cannot find out whether
// an earlier one created its user leaves that to the next call. The look for the
// earlier user fails because their document cannot be decoded for a while.
func TestMongoInvitationFailedRecovery(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	// checkAndSettle has the second acceptance fail, and then a revoke find the
	// invitation accepted with the user of the first.
	checkAndSettle := func(t *testing.T, inv *domain.Invitation, first store.InvitationAcceptance, second func() error) {
		t.Helper()
		created := func(v any) {
			t.Helper()
			must(t, update(ctx, st.users, owned(inv.TenantID, first.User.ID), set(eq("created_at", v))))
		}
		created("not a time")
		err := second()
		for _, known := range []error{nil, domain.ErrConflict, domain.ErrNotFound, store.ErrInvitationBusy} {
			if errors.Is(err, known) {
				t.Fatalf("the second acceptance: got %v, want the error of the look for the earlier user", err)
			}
		}
		// The claim is still there but has run out, and names the first user only.
		if n := count(t, st.invitations, bson.D{eq("_id", inv.ID), eq("claim_token", bson.D{eq("$ne", nil)}),
			eq("claim_until", now.Add(time.Minute)), eq("claimed_user_ids", bson.A{first.User.ID})}); n != 1 {
			t.Fatal("the claim was given back although an earlier user may exist")
		}
		created(first.User.CreatedAt)
		wantErr(t, "a revoke", st.RevokeInvitation(ctx, inv.TenantID, inv.ID, now.Add(time.Minute)), domain.ErrNotFound)
		wantAccepted(t, st, inv, first)
	}

	for suffix, next := range map[string]func(store.InvitationAcceptance, time.Time) store.InvitationAcceptance{
		"": func(a store.InvitationAcceptance, at time.Time) store.InvitationAcceptance {
			return acceptance(&domain.Invitation{ID: a.InvitationID, TenantID: a.User.TenantID, Email: a.User.Email,
				TokenHash: a.TokenHash, RoleIDs: a.RoleIDs, GroupIDs: a.GroupIDs}, at)
		},
		" of the same registration": sameRegistration,
	} {
		t.Run("before the insert"+suffix, func(t *testing.T) {
			inv := invite(t, st)
			first := acceptance(inv, now)
			resume := s.run(t, afterUser, accept(t, st, first))
			checkAndSettle(t, inv, first, accept(t, st, next(first, now.Add(time.Minute))))
			must(t, resume())
			wantAccepted(t, st, inv, first)
		})

		t.Run("after a duplicate"+suffix, func(t *testing.T) {
			inv := invite(t, st)
			first := acceptance(inv, now)
			resumeFirst := s.run(t, beforeUser, accept(t, st, first))
			resumeSecond := s.run(t, beforeUser, accept(t, st, next(first, now.Add(time.Minute))))
			resumeFirst = s.run(t, beforeClose, resumeFirst)
			checkAndSettle(t, inv, first, resumeSecond)
			must(t, resumeFirst())
			wantAccepted(t, st, inv, first)
		})
	}
}

// TestMongoInvitationDuplicateIsRecovered: the user of the first acceptance is
// inserted after the second one has looked for them. The second finds them when
// its own insert is refused, and closes the invitation with them.
func TestMongoInvitationDuplicateIsRecovered(t *testing.T) {
	st, s := stoppable(t)
	inv := invite(t, st)
	first := acceptance(inv, now)
	resumeFirst := s.run(t, beforeUser, accept(t, st, first))
	var out store.InvitationOutcome
	resumeSecond := s.run(t, beforeUser, func() (err error) {
		out, err = st.AcceptInvitation(t.Context(), acceptance(inv, now.Add(time.Minute)))
		return err
	})
	resumeFirst = s.run(t, beforeClose, resumeFirst)
	wantErr(t, "the second acceptance", resumeSecond(), domain.ErrConflict)
	if out.RecoveredUserID != first.User.ID {
		t.Fatalf("recovered user %q, want %q", out.RecoveredUserID, first.User.ID)
	}
	wantAccepted(t, st, inv, first)
	must(t, resumeFirst())
	wantAccepted(t, st, inv, first)
}

// TestMongoInvitationSameRegistration: two finishes of one OPAQUE registration
// carry the same user ID, so one can meet the user that the other has made. There
// is one user in the end, and neither finish removes the other's.
func TestMongoInvitationSameRegistration(t *testing.T) {
	st, s := stoppable(t)
	later := now.Add(time.Minute)

	t.Run("at once", func(t *testing.T) {
		for range 10 {
			inv := invite(t, st)
			a := acceptance(inv, now)
			won := 0
			for _, err := range atOnce(8, func(int) error { return accept(t, st, sameRegistration(a, now))() }) {
				if err == nil {
					won++
				} else if !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, store.ErrInvitationBusy) {
					t.Fatalf("got %v, want nil, ErrNotFound or ErrInvitationBusy", err)
				}
			}
			if won != 1 {
				t.Fatalf("%d finishes succeeded, want 1", won)
			}
			wantAccepted(t, st, inv, a)
		}
	})

	t.Run("one after the other", func(t *testing.T) {
		inv := invite(t, st)
		a := acceptance(inv, now)
		must(t, accept(t, st, a)())
		for _, at := range []time.Time{now, later} {
			wantErr(t, "the second finish", accept(t, st, sameRegistration(a, at))(), domain.ErrNotFound)
			wantAccepted(t, st, inv, a)
		}
	})

	t.Run("after a crash between insert and close", func(t *testing.T) {
		inv := invite(t, st)
		first := acceptance(inv, now)
		resume := s.run(t, afterUser, accept(t, st, first))
		wantErr(t, "a finish within the minute", accept(t, st, sameRegistration(first, now))(), store.ErrInvitationBusy)
		out, err := st.AcceptInvitation(t.Context(), sameRegistration(first, later))
		wantErr(t, "a finish after the minute", err, domain.ErrConflict)
		if out.RecoveredUserID != first.User.ID {
			t.Fatalf("recovered user %q, want %q", out.RecoveredUserID, first.User.ID)
		}
		wantAccepted(t, st, inv, first)
		must(t, resume())
		wantAccepted(t, st, inv, first)
	})

	// The first finish goes on while the second one has inserted the user but not
	// closed the invitation. It must not take that user for its own.
	t.Run("refused by the user of the other", func(t *testing.T) {
		inv := invite(t, st)
		first := acceptance(inv, now)
		second := sameRegistration(first, later)
		resumeFirst := s.run(t, beforeUser, accept(t, st, first))
		resumeSecond := s.run(t, afterUser, accept(t, st, second))
		wantErr(t, "the first finish", resumeFirst(), domain.ErrConflict)
		wantUsers(t, st, inv.TenantID, 1)
		must(t, resumeSecond())
		wantAccepted(t, st, inv, second)
	})

	t.Run("the slow one inserts first", func(t *testing.T) {
		inv := invite(t, st)
		first := acceptance(inv, now)
		resumeFirst := s.run(t, beforeUser, accept(t, st, first))
		resumeSecond := s.run(t, beforeUser, accept(t, st, sameRegistration(first, later)))
		resumeFirst = s.run(t, beforeClose, resumeFirst)
		wantErr(t, "the second finish", resumeSecond(), domain.ErrConflict)
		wantAccepted(t, st, inv, first)
		must(t, resumeFirst())
		wantAccepted(t, st, inv, first)
	})

	t.Run("withdrawn during the recovery", func(t *testing.T) {
		inv := invite(t, st)
		first := acceptance(inv, now)
		resumeFirst := s.run(t, afterUser, accept(t, st, first))
		resumeSecond := s.run(t, beforeClose, accept(t, st, sameRegistration(first, later)))
		wantErr(t, "the first finish", resumeFirst(), domain.ErrNotFound)
		wantErr(t, "the second finish", resumeSecond(), store.ErrInvitationBusy)
		wantUsers(t, st, inv.TenantID, 0)
		third := sameRegistration(first, later)
		must(t, accept(t, st, third)())
		wantAccepted(t, st, inv, third)
	})
}

// TestMongoInvitationLateUser: a resend drops the claim of an acceptance that
// had no user yet. The user is inserted after that, and the acceptance stops.
// The invitation has no claim any more, but a revoke and a purge still find the
// user.
func TestMongoInvitationLateUser(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	at := now.Add(2 * time.Minute)
	for name, settle := range map[string]func(t *testing.T, inv *domain.Invitation){
		"revoke": func(t *testing.T, inv *domain.Invitation) {
			wantErr(t, "the revoke", st.RevokeInvitation(ctx, inv.TenantID, inv.ID, at), domain.ErrNotFound)
		},
		"purge": func(t *testing.T, inv *domain.Invitation) {
			if n, err := st.PurgeInvitations(ctx, at); err != nil || n != 0 {
				t.Fatalf("purge: %d deleted, %v", n, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			inv := invite(t, st)
			a := acceptance(inv, now)
			resume := s.run(t, beforeUser, accept(t, st, a))
			again := *inv
			again.TokenHash, again.UpdatedAt = security.NewID(), now.Add(time.Minute)
			must(t, st.ResendInvitation(ctx, &again, inv.TokenHash))
			resume = s.run(t, beforeClose, resume)
			settle(t, inv)
			wantAccepted(t, st, inv, a)
			must(t, resume())
			wantAccepted(t, st, inv, a)
		})
	}
}

// TestMongoInvitationPurgeKeepsUnsettled: an invitation that cannot be settled
// does not stop the purge and is not deleted, although it is due. A later purge
// settles it. It has no claim any more, so only its claimed_user_ids say that
// there may be a user.
func TestMongoInvitationPurgeKeepsUnsettled(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	inv, plain := invite(t, st), invite(t, st)
	a := acceptance(inv, now)
	resume := s.run(t, beforeUser, accept(t, st, a))
	again := *inv
	again.TokenHash, again.UpdatedAt = security.NewID(), now.Add(time.Minute)
	must(t, st.ResendInvitation(ctx, &again, inv.TokenHash))
	resume = s.run(t, beforeClose, resume) // the user is inserted late

	purge := func(at time.Time, want int) error {
		t.Helper()
		n, err := st.PurgeInvitations(ctx, at)
		if n != want {
			t.Fatalf("purge: %d deleted, %v, want %d", n, err, want)
		}
		return err
	}
	// The user cannot be decoded for a while, so the look for them fails.
	created := func(v any) {
		t.Helper()
		must(t, update(ctx, st.users, owned(inv.TenantID, a.User.ID), set(eq("created_at", v))))
	}
	due := inv.ExpiresAt.Add(domain.InvitationRetention)
	created("not a time")
	if err := purge(due, 1); err == nil {
		t.Fatal("the purge did not say that it could not settle an invitation")
	} else if !strings.Contains(err.Error(), inv.ID) {
		t.Fatalf("the error does not name the invitation %s: %v", inv.ID, err)
	}
	_, err := st.GetInvitation(ctx, plain.TenantID, plain.ID, now)
	wantErr(t, "the plain invitation", err, domain.ErrNotFound)
	wantStatus(t, st, inv, domain.InvitationPending)

	// An accepted invitation is due 30 days after its user was created. This
	// purge is just before that, so that the result can be seen.
	created(a.User.CreatedAt)
	must(t, purge(now.Add(domain.InvitationRetention-time.Millisecond), 0))
	wantAccepted(t, st, inv, a)
	must(t, resume())
	must(t, purge(due, 1))
	wantUsers(t, st, inv.TenantID, 1)
}

// TestMongoInvitationGoneKeepsUser: the invitation was settled with the user and
// purged a month later, before the acceptance went on. It must not delete an
// account that has been in use since.
func TestMongoInvitationGoneKeepsUser(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	inv := invite(t, st)
	a := acceptance(inv, now)
	resume := s.run(t, afterUser, accept(t, st, a))
	wantErr(t, "a revoke after the minute", st.RevokeInvitation(ctx, inv.TenantID, inv.ID, now.Add(time.Minute)), domain.ErrNotFound)
	if n, err := st.PurgeInvitations(ctx, now.Add(domain.InvitationRetention)); err != nil || n != 1 {
		t.Fatalf("purge: %d deleted, %v, want 1", n, err)
	}
	wantErr(t, "the acceptance", resume(), errInvitationGone)
	if _, err := st.GetUser(ctx, inv.TenantID, a.User.ID); err != nil {
		t.Fatalf("the user: %v", err)
	}
}

// TestMongoInvitationSettledIsLogged: whoever settles an acceptance that nobody
// has reported logs it once, by the IDs of the tenant and the invitation only. An
// acceptance that recovers logs nothing, as the service audits it, and neither
// does a claim without a user.
func TestMongoInvitationSettledIsLogged(t *testing.T) {
	st, s := stoppable(t)
	var log bytes.Buffer
	st.SetLogger(slog.New(slog.NewJSONHandler(&log, nil)))
	ctx := t.Context()
	later := now.Add(time.Minute)
	for name, c := range map[string]struct {
		do     func(inv *domain.Invitation) error
		want   error // if the user exists
		logged bool
	}{
		"revoke": {func(inv *domain.Invitation) error {
			return st.RevokeInvitation(ctx, inv.TenantID, inv.ID, later)
		}, domain.ErrNotFound, true},
		"resend": {func(inv *domain.Invitation) error {
			again := *inv
			again.TokenHash, again.UpdatedAt = security.NewID(), later
			return st.ResendInvitation(ctx, &again, inv.TokenHash)
		}, domain.ErrNotFound, true},
		"replace": {func(inv *domain.Invitation) error {
			next := newInvitation(inv.TenantID)
			next.CreatedAt = later
			_, err := st.CreateInvitation(ctx, next)
			return err
		}, nil, true},
		"purge": {func(*domain.Invitation) error {
			_, err := st.PurgeInvitations(ctx, later)
			return err
		}, nil, true},
		"accept": {func(inv *domain.Invitation) error {
			return accept(t, st, acceptance(inv, later))()
		}, domain.ErrConflict, false},
	} {
		t.Run(name, func(t *testing.T) {
			inv := invite(t, st)
			a := acceptance(inv, now)
			a.User.Name = "Ada Lovelace"
			resume := s.run(t, afterUser, accept(t, st, a))
			log.Reset()
			wantErr(t, name, c.do(inv), c.want)
			wantAccepted(t, st, inv, a)
			must(t, resume())
			if !c.logged {
				if log.Len() != 0 {
					t.Fatalf("logged %s", log.String())
				}
				return
			}
			var line map[string]any
			if err := json.Unmarshal(log.Bytes(), &line); err != nil { // also if there are two
				t.Fatalf("want one line, got %q: %v", log.String(), err)
			}
			msg, _ := line["msg"].(string)
			if line["level"] != "WARN" || !strings.Contains(msg, "its audit events may be missing") ||
				line["tenant_id"] != inv.TenantID || line["invitation_id"] != inv.ID {
				t.Fatalf("logged %s", log.String())
			}
			// Nothing else: no address, name, token hash or user ID.
			wantNames(t, "members of the line", slices.Sorted(maps.Keys(line)), "invitation_id", "level", "msg", "tenant_id", "time")
			for _, private := range []string{inv.Email, a.User.Name, a.User.ID, inv.TokenHash} {
				if strings.Contains(msg, private) {
					t.Fatalf("the message has %q", private)
				}
			}
		})
		t.Run(name+" without a user", func(t *testing.T) {
			inv := invite(t, st)
			resume := s.run(t, beforeUser, accept(t, st, acceptance(inv, now)))
			log.Reset()
			must(t, c.do(inv))
			_ = resume() // refused or withdrawn, see TestMongoInvitationLostClaim
			if log.Len() != 0 {
				t.Fatalf("logged %s", log.String())
			}
		})
	}
}

// TestStoreLogger needs no database: without SetLogger, or with nil, the store
// logs to slog.Default(). The server only finds SetLogger if it has this form.
func TestStoreLogger(t *testing.T) {
	var _ interface{ SetLogger(*slog.Logger) } = (*Store)(nil)
	st := &Store{}
	if st.logger() != slog.Default() {
		t.Error("a new store does not use slog.Default()")
	}
	own := slog.New(slog.DiscardHandler)
	st.SetLogger(own)
	if st.logger() != own {
		t.Error("the store does not use the logger it was given")
	}
	st.SetLogger(nil)
	if st.logger() != slog.Default() {
		t.Error("a store that was given nil does not use slog.Default()")
	}
}

// TestMongoInvitationSettledByOther: the acceptance finds that somebody has
// closed the invitation with its user. That is a success, reported like any
// other.
func TestMongoInvitationSettledByOther(t *testing.T) {
	st, s := stoppable(t)
	inv := invite(t, st)
	a := acceptance(inv, now)
	a.RoleIDs = append(slices.Clone(a.RoleIDs), "gone")
	var out store.InvitationOutcome
	resume := s.run(t, afterUser, func() (err error) { out, err = st.AcceptInvitation(t.Context(), a); return err })
	wantErr(t, "a revoke after the minute", st.RevokeInvitation(t.Context(), inv.TenantID, inv.ID, now.Add(time.Minute)), domain.ErrNotFound)
	wantAccepted(t, st, inv, a)
	must(t, resume())
	if !slices.Equal(out.SkippedRoles, []string{"gone"}) || out.RecoveredUserID != "" {
		t.Fatalf("outcome %+v, want the skipped role only", out)
	}
	wantAccepted(t, st, inv, a)
}

// TestMongoInvitationRoleDeletedDuringAccept: a role and a group are deleted
// after the acceptance has read them. The user is created and has neither.
func TestMongoInvitationRoleDeletedDuringAccept(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	inv := invite(t, st)
	role, group := addRole(t, st, inv.TenantID, "gone"), addGroup(t, st, inv.TenantID, "gone")
	a := acceptance(inv, now)
	a.RoleIDs, a.GroupIDs = append(slices.Clone(a.RoleIDs), role.ID), append(slices.Clone(a.GroupIDs), group.ID)
	resume := s.run(t, beforeUser, accept(t, st, a))
	must(t, st.DeleteRole(ctx, inv.TenantID, role.ID))
	must(t, st.DeleteGroup(ctx, inv.TenantID, group.ID))
	must(t, resume())
	if n := count(t, st.users, bson.D{eq("roles.role_id", role.ID), eq("groups.group_id", group.ID)}); n != 1 {
		t.Fatal("the user does not name the deleted role and group, so this tested nothing")
	}
	wantAccepted(t, st, inv, a)
}

// TestMongoInvitationClaimIsReleased: when the user was certainly not inserted,
// the next acceptance need not wait for the claim to run out, and nothing of the
// claim is left.
func TestMongoInvitationClaimIsReleased(t *testing.T) {
	st := newStore(t)
	inv := invite(t, st)
	bad := acceptance(inv, now)
	bad.User.Name = "\xff"
	wantErr(t, "a name that cannot be stored", accept(t, st, bad)(), domain.ErrUnstorable)
	taken := addUser(t, st, addTenant(t, st))
	bad = acceptance(inv, now)
	bad.User.ID = taken.ID
	wantErr(t, "a user ID that is taken", accept(t, st, bad)(), domain.ErrConflict)
	if n := count(t, st.invitations, bson.D{eq("_id", inv.ID), eq("claim_token", nil), eq("claim_until", nil),
		eq("claimed_user_ids", bson.A{})}); n != 1 {
		t.Fatal("a part of the claim is left")
	}
	good := acceptance(inv, now)
	must(t, accept(t, st, good)())
	wantAccepted(t, st, inv, good)
}

// TestInvitationDocs needs no database: the documents are flat, a new invitation
// has no claim, and a user without roles, groups or an OPAQUE record has none of
// those keys ($push cannot add to null).
func TestInvitationDocs(t *testing.T) {
	keys := func(v any) []string {
		raw, err := encode(v)
		must(t, err)
		var m bson.M
		must(t, bson.Unmarshal(raw, &m))
		return slices.Sorted(maps.Keys(m))
	}
	wantNames(t, "keys of an invitation", keys(newInvitationDoc{}), "_id", "closed_at", "created_at", "delete_at", "email",
		"expires_at", "fields", "group_ids", "invited_by", "invited_by_type", "mailed", "name", "open_key", "role_ids", "status",
		"tenant_id", "token_hash", "updated_at", "user_id")
	plain := keys(userDoc{})
	wantNames(t, "keys of a user without rights", keys(invitedUserDoc{}), plain...)
	full := append(slices.Clone(plain), "groups", "opaque", "roles")
	slices.Sort(full)
	wantNames(t, "keys of a user with rights", keys(invitedUserDoc{Roles: []roleOfUserDoc{{}}, Groups: []groupOfUserDoc{{}},
		OPAQUE: &opaqueRecordDoc{}}), full...)
}

// TestMongoInvitationPurgeUnreadable: an invitation that cannot be decoded is
// kept and named in the error, and the others are settled, deleted and cleared.
func TestMongoInvitationPurgeUnreadable(t *testing.T) {
	st, s := stoppable(t)
	ctx := t.Context()
	// claimed gives inv a claim that has run out, of a user who was not created.
	claimed := func(inv *domain.Invitation) {
		t.Helper()
		must(t, update(ctx, st.invitations, owned(inv.TenantID, inv.ID), set(eq("claim_token", security.NewID()),
			eq("claim_until", now), eq("claimed_user_ids", bson.A{security.NewID()}))))
	}
	tenantID := 6 // each its own: two invitations of one tenant and address are one too many
	damage := func(inv *domain.Invitation) {
		t.Helper()
		tenantID++
		must(t, update(ctx, st.invitations, owned(inv.TenantID, inv.ID),
			set(eq("tenant_id", tenantID), eq("claimed_user_ids", "damaged-value"))))
	}
	// The unreadable ones are first, so that the others come after them. One
	// has a claim that has run out, and the other has none any more.
	withClaim, withoutClaim := invite(t, st), invite(t, st)
	claimed(withClaim)
	damage(withClaim)
	damage(withoutClaim)

	plain, noUser, withUser := invite(t, st), invite(t, st), invite(t, st)
	claimed(noUser)
	a := acceptance(withUser, now)
	resume := s.run(t, afterUser, accept(t, st, a))
	later := newInvitation(addTenant(t, st)) // expired at the purge, but not due
	later.ExpiresAt = now.Add(2 * time.Hour)
	_, err := st.CreateInvitation(ctx, later)
	must(t, err)

	stored := func(inv *domain.Invitation, also ...bson.E) bool {
		t.Helper()
		return count(t, st.invitations, append(bson.D{eq("_id", inv.ID)}, also...)) == 1
	}
	due := plain.ExpiresAt.Add(domain.InvitationRetention)
	for _, want := range []int{3, 0} {
		n, err := st.PurgeInvitations(ctx, due)
		if n != want || err == nil {
			t.Fatalf("purge: %d deleted, %v, want %d and an error", n, err, want)
		}
		for _, inv := range []*domain.Invitation{withClaim, withoutClaim} {
			if !strings.Contains(err.Error(), inv.ID) {
				t.Fatalf("the error does not name the invitation %s: %v", inv.ID, err)
			}
			for _, secret := range []string{inv.Email, inv.TokenHash, "secret", "damaged-value"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("the error has %q: %v", secret, err)
				}
			}
			if !stored(inv) {
				t.Fatal("the purge deleted an invitation that it cannot read")
			}
		}
	}
	for name, inv := range map[string]*domain.Invitation{"plain": plain, "without a user": noUser, "with a user": withUser} {
		if stored(inv) {
			t.Fatalf("the invitation %q is still there", name)
		}
	}
	if !stored(later, eq("fields", nil)) || !stored(withoutClaim, eq("fields", nil)) {
		t.Fatal("the fields are still there after the purge")
	}
	// The purge deleted the invitation under the stalled acceptance, which keeps its user.
	if err := resume(); !errors.Is(err, errInvitationGone) {
		t.Fatalf("the stalled acceptance: %v, want %v", err, errInvitationGone)
	}
	wantUsers(t, st, withUser.TenantID, 1)
}
