package mongostore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Invitations = (*Store)(nil)

// Accepting an invitation writes two documents, the user and the invitation,
// without a transaction. A claim in the invitation holds the two together:
//
//  1. Claim the invitation for invitationClaim. While the claim is live, every
//     other change of the invitation fails with store.ErrInvitationBusy.
//  2. Insert the user as one document, with everything the invitation gives.
//  3. Close the invitation, only if it still has this claim.
//
// If Chabi stops in between, the claim runs out, and whoever changes the
// invitation next settles it first: if the user of any claim exists, the
// acceptance did happen, and the invitation is closed as accepted. If not, the
// claim is dropped, but claimed_user_ids keeps the user ID, for a user who is
// inserted late.
//
// An acceptance stops work after invitationWork, long before its claim runs
// out. The rest is there because servers' clocks differ. One that is slower all
// the same finds at step 3 that it has lost its claim. If somebody has settled
// the invitation with its user, it has succeeded; otherwise it removes its user
// (unless the invitation has been deleted, see withdrawUser).
const (
	invitationClaim = time.Minute
	invitationWork  = 20 * time.Second
)

// invitationRetries is how often a change starts again because another call
// changed the invitation in between.
const invitationRetries = 3

// readInvitation returns what a read at a moment shows: no fields if the
// invitation has expired, or if the reader gave no time to tell.
func readInvitation(now time.Time) func(*invitationDoc) *domain.Invitation {
	return func(d *invitationDoc) *domain.Invitation {
		if d == nil {
			return nil
		}
		for _, l := range []*[]string{&d.RoleIDs, &d.GroupIDs} {
			if *l == nil {
				*l = []string{}
			}
		}
		inv := (*domain.Invitation)(d)
		if now.IsZero() || inv.StatusAt(now) == domain.InvitationExpired {
			inv.Fields = nil
		}
		return inv
	}
}

// pendingInvitation matches the invitation if it is pending, expired or not.
func pendingInvitation(tenantID, id string) bson.D {
	return append(owned(tenantID, id), eq("status", domain.InvitationPending))
}

// newestData reads c with a linearizable read: it shows every write that was
// done before it, also one that a majority read may not show yet.
func newestData(c *mongo.Collection) *mongo.Collection {
	return c.Clone(options.Collection().SetReadConcern(readconcern.Linearizable()))
}

// dropClaim is the update that removes a claim. claimed_user_ids stays.
func dropClaim() bson.E {
	return eq("$unset", bson.D{eq("claim_token", ""), eq("claim_until", ""), eq("claim_user_id", "")})
}

// closing is the update that closes an invitation.
func closing(id, status, userID string, at time.Time) bson.D {
	return append(set(eq("status", status), eq("user_id", userID), eq("open_key", id), eq("fields", nil),
		eq("closed_at", at), eq("updated_at", at), eq("delete_at", at.Add(domain.InvitationRetention))), dropClaim())
}

// CreateInvitation closes the pending invitation for the address and then
// inserts the new one. The unique open_key makes sure that there is one at
// most: if another caller was faster, the insert fails and this starts again.
// If Chabi stops between the two, the address has no pending invitation, and
// the caller, who got no answer, invites again.
func (s *Store) CreateInvitation(ctx context.Context, inv *domain.Invitation) (string, error) {
	d := newInvitationDoc{Invitation: invitationDoc(*inv), OpenKey: inv.Email}
	d.Invitation.Status, d.Invitation.UserID, d.Invitation.ClosedAt = domain.InvitationPending, "", nil
	d.Invitation.DeleteAt = inv.ExpiresAt.Add(domain.InvitationRetention)
	raw, err := encode(d)
	if err != nil {
		return "", err
	}
	if err := exists(ctx, s.tenants, bson.D{eq("_id", inv.TenantID)}); err != nil {
		return "", err
	}
	replaced := ""
	for range 1 + invitationRetries {
		// An invitation that is refused must replace none, so this comes first.
		err := exists(ctx, s.invitations, bson.D{eq("$or", bson.A{
			bson.D{eq("_id", inv.ID)}, bson.D{eq("token_hash", inv.TokenHash)}})})
		if err == nil {
			return "", domain.ErrConflict
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return "", err
		}
		old, err := findOne[invitationDoc](ctx, newestData(s.invitations),
			bson.D{eq("tenant_id", inv.TenantID), eq("open_key", inv.Email)})
		if err == nil {
			err = s.changePending(ctx, pendingInvitation(old.TenantID, old.ID),
				closing(old.ID, domain.InvitationRevoked, "", inv.CreatedAt), inv.CreatedAt)
			if err == nil {
				replaced = old.ID
			}
		}
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return "", err
		}
		_, err = s.invitations.InsertOne(ctx, raw)
		if err == nil {
			return replaced, nil
		}
		if !mongo.IsDuplicateKeyError(err) {
			return "", err
		}
	}
	return "", domain.ErrConflict
}

func (s *Store) GetInvitation(ctx context.Context, tenantID, id string, now time.Time) (*domain.Invitation, error) {
	d, err := findOne[invitationDoc](ctx, s.invitations, owned(tenantID, id))
	return readInvitation(now)(d), err
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, hash string, at time.Time) (*domain.Invitation, error) {
	d, err := findOne[invitationDoc](ctx, s.invitations, bson.D{eq("token_hash", hash),
		eq("status", domain.InvitationPending), eq("expires_at", bson.D{eq("$gt", at)})})
	return readInvitation(at)(d), err
}

func (s *Store) ListInvitations(ctx context.Context, tenantID string, f store.InvitationFilter, p store.Page) ([]*domain.Invitation, int, error) {
	filter := bson.D{eq("tenant_id", tenantID)}
	switch f.Status {
	case "":
	case domain.InvitationPending:
		filter = append(filter, eq("status", domain.InvitationPending), eq("expires_at", bson.D{eq("$gt", f.Now)}))
	case domain.InvitationExpired:
		filter = append(filter, eq("status", domain.InvitationPending), eq("expires_at", bson.D{eq("$lte", f.Now)}))
	default:
		filter = append(filter, eq("status", f.Status))
	}
	return list(ctx, s.invitations, filter, p, readInvitation(f.Now))
}

func (s *Store) ResendInvitation(ctx context.Context, inv *domain.Invitation, oldHash string) error {
	filter := append(pendingInvitation(inv.TenantID, inv.ID), eq("token_hash", oldHash))
	old, err := findOne[invitationDoc](ctx, s.invitations, filter)
	if err != nil {
		return err
	}
	fields := []bson.E{eq("token_hash", inv.TokenHash), eq("expires_at", inv.ExpiresAt), eq("mailed", inv.Mailed),
		eq("invited_by_type", inv.InvitedByType), eq("invited_by", inv.InvitedBy), eq("updated_at", inv.UpdatedAt),
		eq("delete_at", inv.ExpiresAt.Add(domain.InvitationRetention))}
	// The expiry only changes together with the token hash, which the filter
	// checks again, so it is still the one that was read.
	if !old.ExpiresAt.After(inv.UpdatedAt) {
		fields = append(fields, eq("fields", nil))
	}
	return s.changePending(ctx, filter, set(fields...), inv.UpdatedAt)
}

func (s *Store) RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error {
	return s.changePending(ctx, pendingInvitation(tenantID, id), closing(id, domain.InvitationRevoked, "", at), at)
}

// changePending changes an invitation that matches filter, which must ask for
// one invitation and for the status pending, unless somebody is accepting it or
// has accepted it. A claim that is live at the given time gives
// store.ErrInvitationBusy. Otherwise, if the invitation had claims, it is settled
// first; if that closes it, nothing matches any more, and this returns
// domain.ErrNotFound.
func (s *Store) changePending(ctx context.Context, filter, change bson.D, at time.Time) error {
	var checked []string // the claimed_user_ids of which none has a user
	for range 1 + invitationRetries {
		// Most invitations never had a claim, or it was released. Those need
		// this one write only.
		err := update(ctx, s.invitations, append(slices.Clone(filter), eq("claim_token", nil),
			eq("claimed_user_ids", bson.D{eq("$in", bson.A{nil, bson.A{}, checked})})), change)
		if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		d, err := findOne[claimedInvitationDoc](ctx, newestData(s.invitations), filter)
		if err != nil {
			return err
		}
		if d.ClaimToken != "" && d.ClaimUntil.After(at) {
			return store.ErrInvitationBusy
		}
		noUser, err := s.settle(ctx, d)
		if err != nil {
			return err
		}
		if noUser {
			checked = d.ClaimedUserIDs
		}
	}
	return store.ErrInvitationBusy
}

// settle closes a pending invitation as accepted, and logs it, if a user of its
// claims exists: the acceptance may have stopped before anybody reported it.
// Otherwise settle drops the claim, which must have run out, if there is one, and
// reports noUser. Its errors name the invitation, as a purge settles many. If
// somebody else changes the invitation at the same moment, it may do nothing.
func (s *Store) settle(ctx context.Context, d *claimedInvitationDoc) (noUser bool, err error) {
	_, err = s.closeForEarlierUser(ctx, d, d.ClaimToken)
	if err == nil {
		// Not who or what else: the log is for finding the invitation, which names
		// the user.
		s.logger().WarnContext(ctx, "closed an invitation whose acceptance had stopped halfway; its audit events may be missing",
			"tenant_id", d.Invitation.TenantID, "invitation_id", d.Invitation.ID)
		return false, nil
	}
	if errors.Is(err, store.ErrInvitationBusy) {
		return false, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return false, fmt.Errorf("settle invitation %s: %w", d.Invitation.ID, err)
	}
	if d.ClaimToken != "" {
		err = update(ctx, s.invitations, append(pendingInvitation(d.Invitation.TenantID, d.Invitation.ID),
			eq("claim_token", d.ClaimToken)), bson.D{dropClaim()})
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return false, fmt.Errorf("settle invitation %s: %w", d.Invitation.ID, err)
		}
	}
	return true, nil
}

// closeForEarlierUser looks for a user that an earlier claim in d created. If
// there is one, it closes the invitation as accepted with that user, provided
// that the invitation has the given claim, or none if token is "", and returns
// the user's ID. The invitation was accepted when the user was created.
//
// It returns domain.ErrNotFound if there is no such user. It returns
// store.ErrInvitationBusy if the invitation has changed: it is closed, does not
// have the given claim any more (or, if token is "", has one now), or
// withdrawUser is about to remove the user.
func (s *Store) closeForEarlierUser(ctx context.Context, d *claimedInvitationDoc, token string) (string, error) {
	if len(d.ClaimedUserIDs) == 0 {
		return "", domain.ErrNotFound
	}
	// A majority read may miss a user that has just been inserted.
	user, err := findOne[userDoc](ctx, newestData(s.users), bson.D{eq("tenant_id", d.Invitation.TenantID),
		eq("_id", bson.D{eq("$in", d.ClaimedUserIDs)})})
	if err != nil {
		return "", err
	}
	err = s.closeAsAccepted(ctx, d.Invitation.TenantID, d.Invitation.ID, token, user.ID, user.CreatedAt)
	if errors.Is(err, domain.ErrNotFound) {
		return "", store.ErrInvitationBusy
	}
	return user.ID, err
}

// closeAsAccepted closes a pending invitation that has the claim token, or no
// claim if token is "", and still names the user among those who claimed it (see
// withdrawUser).
func (s *Store) closeAsAccepted(ctx context.Context, tenantID, id, token, userID string, at time.Time) error {
	var claim any // nil also matches a missing claim_token
	if token != "" {
		claim = token
	}
	return update(ctx, s.invitations, append(pendingInvitation(tenantID, id), eq("claim_token", claim),
		eq("claimed_user_ids", userID)), closing(id, domain.InvitationAccepted, userID, at))
}

// AcceptInvitation is described at invitationClaim. Cancelling ctx does not stop
// it, because it would leave the claim behind.
func (s *Store) AcceptInvitation(ctx context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	var none store.InvitationOutcome
	roleIDs, groupIDs, err := a.Rights()
	if err != nil {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), invitationWork)
	defer cancel()
	token := security.NewID()
	before, err := s.claimInvitation(ctx, a, token)
	if err != nil {
		return none, err
	}
	// Until the insert is sent, every failure gives the claim back, unless an
	// earlier user may exist.
	earlier, err := s.closeForEarlierUser(ctx, before, token)
	if err == nil {
		return store.InvitationOutcome{RecoveredUserID: earlier}, domain.ErrConflict
	}
	if !errors.Is(err, domain.ErrNotFound) {
		s.releaseClaim(ctx, a, before, token, false)
		return none, err
	}
	user, out, err := s.invitedUser(ctx, a, roleIDs, groupIDs)
	if err != nil {
		s.releaseClaim(ctx, a, before, token, true)
		return none, err
	}
	_, err = s.users.InsertOne(ctx, user)
	if mongo.IsDuplicateKeyError(err) {
		// The address can belong to the user of an earlier claim that was
		// inserted since the check above.
		earlier, err := s.closeForEarlierUser(ctx, before, token)
		if err == nil {
			return store.InvitationOutcome{RecoveredUserID: earlier}, domain.ErrConflict
		}
		s.releaseClaim(ctx, a, before, token, errors.Is(err, domain.ErrNotFound))
		if errors.Is(err, domain.ErrNotFound) {
			err = domain.ErrConflict
		}
		return none, err
	}
	if err != nil {
		return none, err // the user may exist or not, so the claim stays until it runs out
	}
	err = s.closeAsAccepted(ctx, a.User.TenantID, a.InvitationID, token, a.User.ID, a.At)
	if errors.Is(err, domain.ErrNotFound) {
		err = s.withdrawUser(ctx, a)
	}
	if err != nil {
		return none, err
	}
	return out, nil
}

// claimInvitation claims the invitation for a.User and returns it as it was
// before.
func (s *Store) claimInvitation(ctx context.Context, a store.InvitationAcceptance, token string) (*claimedInvitationDoc, error) {
	valid := append(pendingInvitation(a.User.TenantID, a.InvitationID), eq("email", a.User.Email), eq("token_hash", a.TokenHash),
		eq("expires_at", bson.D{eq("$gt", a.At)}))
	free := append(slices.Clone(valid), eq("$or", bson.A{
		bson.D{eq("claim_until", nil)}, bson.D{eq("claim_until", bson.D{eq("$lte", a.At)})}}))
	change, err := encode(append(set(eq("claim_token", token), eq("claim_until", a.At.Add(invitationClaim)), eq("claim_user_id", a.User.ID)),
		eq("$addToSet", bson.D{eq("claimed_user_ids", a.User.ID)})))
	if err != nil {
		return nil, err
	}
	var before claimedInvitationDoc
	err = mapErr(s.invitations.FindOneAndUpdate(ctx, free, change,
		options.FindOneAndUpdate().SetReturnDocument(options.Before)).Decode(&before))
	if err == nil {
		return &before, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	// If it is valid all the same, a claim stopped this one, even if that claim
	// has gone since.
	if err := exists(ctx, newestData(s.invitations), valid); err != nil {
		return nil, err
	}
	return nil, store.ErrInvitationBusy
}

// invitedUser returns the document of the user, with the roles and groups that
// still exist. If one is deleted after this, its ID stays in the document and
// gives nothing, as in AssignRole.
func (s *Store) invitedUser(ctx context.Context, a store.InvitationAcceptance, roleIDs, groupIDs []string) (bson.Raw, store.InvitationOutcome, error) {
	var out store.InvitationOutcome
	d := invitedUserDoc{User: userDoc(*a.User)}
	var err error
	if len(roleIDs) > 0 {
		if out.SkippedRoles, err = s.rolesOfGroups().leftovers(ctx, s.roles, a.User.TenantID, roleIDs); err != nil {
			return nil, out, err
		}
	}
	if len(groupIDs) > 0 {
		if out.SkippedGroups, err = s.groupsOfUsers().leftovers(ctx, s.groups, a.User.TenantID, groupIDs); err != nil {
			return nil, out, err
		}
	}
	for _, id := range roleIDs {
		if !slices.Contains(out.SkippedRoles, id) {
			d.Roles = append(d.Roles, roleOfUserDoc{RoleID: id, CreatedAt: a.At})
		}
	}
	for _, id := range groupIDs {
		if !slices.Contains(out.SkippedGroups, id) {
			d.Groups = append(d.Groups, groupOfUserDoc{GroupID: id, CreatedAt: a.At})
		}
	}
	if r := a.OPAQUE; r != nil {
		d.OPAQUE = &opaqueRecordDoc{ID: r.ID, Suite: r.Suite, Record: r.Record, CreatedAt: r.CreatedAt}
	}
	raw, err := encode(d)
	return raw, out, err
}

// releaseClaim ends an acceptance whose user was certainly not inserted, so that
// the next call need not wait. If this fails, the claim runs out by itself.
//
// The claim is dropped only if it is known that no earlier claim has a user
// (noEarlier). Otherwise it is made to run out at once: the next call then
// settles it, as after a crash.
//
// It also takes the user's ID out of claimed_user_ids, unless an earlier claim
// had the same one. Otherwise, if the insert failed because someone else has that
// ID, they would be taken for the user of this invitation. All of this happens
// only while the claim is still there.
func (s *Store) releaseClaim(ctx context.Context, a store.InvitationAcceptance, before *claimedInvitationDoc, token string, noEarlier bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTimeout)
	defer cancel()
	change := set(eq("claim_until", a.At))
	if noEarlier {
		change = bson.D{dropClaim()}
	}
	if !slices.Contains(before.ClaimedUserIDs, a.User.ID) {
		change = append(change, eq("$pull", bson.D{eq("claimed_user_ids", a.User.ID)}))
	}
	_ = update(ctx, s.invitations, append(owned(a.User.TenantID, a.InvitationID), eq("claim_token", token)), change)
}

var errInvitationGone = errors.New("mongodb: the invitation was deleted while it was being accepted; its user was kept")

// withdrawUser ends an acceptance that inserted its user but had lost its claim.
// It returns nil if somebody has closed the invitation as accepted with that
// user, and otherwise removes the user and returns domain.ErrNotFound. If the
// invitation is gone, it returns another error and leaves the user alone.
//
// Somebody can be about to close the invitation with this user. So the user's
// ID is taken out of claimed_user_ids first, which closeAsAccepted checks: of
// the two writes, the first one decides.
func (s *Store) withdrawUser(ctx context.Context, a store.InvitationAcceptance) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transactionTimeout)
	defer cancel()
	tenantID, userID := a.User.TenantID, a.User.ID
	accepted := bson.D{eq("status", domain.InvitationAccepted), eq("user_id", userID)}
	err := update(ctx, s.invitations, append(owned(tenantID, a.InvitationID), eq("$nor", bson.A{accepted})),
		bson.D{eq("$pull", bson.D{eq("claimed_user_ids", userID)})})
	if errors.Is(err, domain.ErrNotFound) {
		// It is accepted with this user, or it was purged. In that case nobody
		// can tell whether it had been accepted, long ago, with this user, who
		// may have used the account since. So they stay.
		err = exists(ctx, newestData(s.invitations), owned(tenantID, a.InvitationID))
		if errors.Is(err, domain.ErrNotFound) {
			return errInvitationGone
		}
		return err
	}
	if err != nil {
		return err
	}
	// The person may have signed in already, so the sessions must go too.
	if err := s.DeleteUser(ctx, tenantID, userID); err != nil {
		return err
	}
	return domain.ErrNotFound
}

// stoppedInvitations reads the invitations that filter matches. One that cannot
// be decoded is left out and named in unreadable, by its ID only: the error of
// the decoder may quote the document. err means that the list is not complete.
func (s *Store) stoppedInvitations(ctx context.Context, filter bson.D) (docs []claimedInvitationDoc, unreadable, err error) {
	cur, err := s.invitations.Find(ctx, filter)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d claimedInvitationDoc
		if cur.Decode(&d) != nil {
			id, _ := cur.Current.Lookup("_id").StringValueOK()
			unreadable = errors.Join(unreadable, fmt.Errorf("read invitation %s: cannot decode the document", id))
			continue
		}
		docs = append(docs, d)
	}
	return docs, unreadable, mapErr(cur.Err())
}

// PurgeInvitations first settles every pending invitation that had a claim, so that
// one whose user exists is closed as accepted. It leaves alone what is being
// accepted; the next purge takes care of that. It deletes before it clears the
// fields. An invitation that cannot be read or settled is kept, because it may be
// the only sign of its user, but it does not stop the rest.
func (s *Store) PurgeInvitations(ctx context.Context, now time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	due := bson.D{eq("$lte", now)}
	// Claimed user IDs of any type but an empty list, so that damaged ones are
	// reported too.
	someClaimed := bson.D{eq("$exists", true), eq("$not", bson.D{eq("$size", 0)})}
	stopped, failed, err := s.stoppedInvitations(ctx, bson.D{eq("status", domain.InvitationPending),
		eq("$or", bson.A{bson.D{eq("claim_until", due)},
			bson.D{eq("claim_token", nil), eq("claimed_user_ids", someClaimed)}})})
	if err != nil {
		return 0, err
	}
	noUser := bson.A{}
	for i := range stopped {
		none, err := s.settle(ctx, &stopped[i])
		if err != nil {
			failed = errors.Join(failed, err)
		} else if none {
			noUser = append(noUser, stopped[i].Invitation.ID)
		}
	}
	// Only what cannot be the only sign of a user is deleted: a closed
	// invitation, one that never had a claim, and one just settled as without a
	// user. This also keeps what was not read above, or has changed since.
	res, err := s.invitations.DeleteMany(ctx, bson.D{eq("delete_at", due), eq("claim_token", nil),
		eq("$or", bson.A{
			bson.D{eq("status", bson.D{eq("$in", bson.A{domain.InvitationAccepted, domain.InvitationRevoked})})},
			bson.D{eq("claimed_user_ids", bson.D{eq("$exists", false)})},
			bson.D{eq("claimed_user_ids", bson.D{eq("$size", 0)})},
			bson.D{eq("_id", bson.D{eq("$in", noUser)})},
		})})
	if err != nil {
		return 0, errors.Join(failed, mapErr(err))
	}
	_, err = s.invitations.UpdateMany(ctx, bson.D{eq("status", domain.InvitationPending), eq("expires_at", due),
		eq("claim_token", nil), eq("fields", bson.D{eq("$ne", nil)})}, set(eq("fields", nil)))
	return int(res.DeletedCount), errors.Join(failed, mapErr(err))
}
