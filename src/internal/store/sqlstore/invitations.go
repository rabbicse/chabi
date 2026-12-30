package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Invitations = (*Store)(nil)

const invitationCols = "id, tenant_id, email, name, token_hash, role_ids, group_ids, fields, status, invited_by_type, invited_by, mailed, user_id, expires_at, created_at, updated_at, closed_at, delete_at"

// scanInvitation returns a scan that leaves out the fields of an invitation
// that has expired at now, and of every invitation if now is not set.
func scanInvitation(now time.Time) func(scanner) (*domain.Invitation, error) {
	return func(r scanner) (*domain.Invitation, error) {
		var i domain.Invitation
		var roles, groups string
		var fields sql.NullString
		var expires, created, updated, deletes int64
		var closed sql.NullInt64
		if err := r.Scan(&i.ID, &i.TenantID, &i.Email, &i.Name, &i.TokenHash, &roles, &groups, &fields, &i.Status,
			&i.InvitedByType, &i.InvitedBy, &i.Mailed, &i.UserID, &expires, &created, &updated, &closed, &deletes); err != nil {
			return nil, mapErr(err)
		}
		i.RoleIDs, i.GroupIDs = listFromJSON(roles), listFromJSON(groups)
		i.ExpiresAt, i.CreatedAt, i.UpdatedAt = fromMs(expires), fromMs(created), fromMs(updated)
		i.ClosedAt, i.DeleteAt = fromNullMs(closed), fromMs(deletes)
		if now.IsZero() || i.StatusAt(now) == domain.InvitationExpired {
			return &i, nil
		}
		var err error
		if i.Fields, err = valuesFromJSON(fields); err != nil {
			return nil, errors.New("invitations.fields is not a JSON object")
		}
		return &i, nil
	}
}

// maxRestarts limits how often a transaction starts again because another one
// changed what it depends on. This is apart from deadlocks, which inTx handles.
const maxRestarts = 3

// errRestart ends a transaction that should start again. It never leaves this
// file.
var errRestart = errors.New("sqlstore: start the transaction again")

// closeInvitation is the part of an UPDATE that closes a pending invitation.
// Its arguments are closeArgs. Every use adds "AND status = 'pending'".
const closeInvitation = `UPDATE invitations SET status = ?, user_id = ?, fields = '{}', open_key = id,
	closed_at = ?, updated_at = ?, delete_at = ? WHERE `

func closeArgs(status, userID string, at time.Time, where ...any) []any {
	return append([]any{status, userID, ms(at), ms(at), ms(at.Add(domain.InvitationRetention))}, where...)
}

func (s *Store) CreateInvitation(ctx context.Context, inv *domain.Invitation) (string, error) {
	values, err := valuesToJSON(inv.Fields)
	if err != nil {
		return "", err
	}
	for restarts := 0; ; restarts++ {
		var replaced string
		err := s.inTx(ctx, func(tx *sql.Tx) error {
			replaced = ""
			err := tx.QueryRowContext(ctx, s.q("SELECT id FROM invitations WHERE tenant_id = ? AND open_key = ?"),
				inv.TenantID, inv.Email).Scan(&replaced)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if replaced != "" {
				res, err := tx.ExecContext(ctx, s.q(closeInvitation+"id = ? AND status = 'pending'"),
					closeArgs(domain.InvitationRevoked, "", inv.CreatedAt, replaced)...)
				if err != nil {
					return err
				}
				if n, err := res.RowsAffected(); err != nil {
					return err
				} else if n == 0 {
					return errRestart // someone else has closed it since
				}
			}
			_, err = tx.ExecContext(ctx, s.q("INSERT INTO invitations ("+invitationCols+", open_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"),
				inv.ID, inv.TenantID, inv.Email, inv.Name, inv.TokenHash, listToJSON(inv.RoleIDs), listToJSON(inv.GroupIDs), values,
				domain.InvitationPending, inv.InvitedByType, inv.InvitedBy, inv.Mailed, "", ms(inv.ExpiresAt), ms(inv.CreatedAt),
				ms(inv.UpdatedAt), nil, ms(inv.ExpiresAt.Add(domain.InvitationRetention)), inv.Email)
			return err
		})
		if err == nil {
			return replaced, nil
		}
		// A conflict can be on the address, which someone else has just invited.
		if !errors.Is(err, errRestart) && !errors.Is(err, domain.ErrConflict) {
			return "", err
		}
		if restarts == maxRestarts {
			return "", domain.ErrConflict
		}
	}
}

func (s *Store) GetInvitation(ctx context.Context, tenantID, id string, now time.Time) (*domain.Invitation, error) {
	return scanInvitation(now)(s.db.QueryRowContext(ctx, s.q("SELECT "+invitationCols+" FROM invitations WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, hash string, at time.Time) (*domain.Invitation, error) {
	return scanInvitation(at)(s.db.QueryRowContext(ctx,
		s.q("SELECT "+invitationCols+" FROM invitations WHERE token_hash = ? AND status = 'pending' AND expires_at > ?"), hash, ms(at)))
}

func (s *Store) ListInvitations(ctx context.Context, tenantID string, f store.InvitationFilter, p store.Page) ([]*domain.Invitation, int, error) {
	where, args := "tenant_id = ?", []any{tenantID}
	switch f.Status {
	case "":
	case domain.InvitationPending:
		where, args = where+" AND status = 'pending' AND expires_at > ?", append(args, ms(f.Now))
	case domain.InvitationExpired:
		where, args = where+" AND status = 'pending' AND expires_at <= ?", append(args, ms(f.Now))
	default:
		where, args = where+" AND status = ?", append(args, f.Status)
	}
	return list(ctx, s, invitationCols, "invitations", where, args, p, scanInvitation(f.Now))
}

func (s *Store) ResendInvitation(ctx context.Context, inv *domain.Invitation, oldHash string) error {
	// fields comes before expires_at: MySQL assigns from left to right, and the
	// condition is on the old expiry.
	return s.execOne(ctx, `UPDATE invitations SET fields = CASE WHEN expires_at <= ? THEN '{}' ELSE fields END,
		token_hash = ?, expires_at = ?, delete_at = ?, mailed = ?, invited_by_type = ?, invited_by = ?, updated_at = ?
		WHERE tenant_id = ? AND id = ? AND token_hash = ? AND status = 'pending'`,
		ms(inv.UpdatedAt), inv.TokenHash, ms(inv.ExpiresAt), ms(inv.ExpiresAt.Add(domain.InvitationRetention)), inv.Mailed,
		inv.InvitedByType, inv.InvitedBy, ms(inv.UpdatedAt), inv.TenantID, inv.ID, oldHash)
}

func (s *Store) RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error {
	return s.execOne(ctx, closeInvitation+"tenant_id = ? AND id = ? AND status = 'pending'",
		closeArgs(domain.InvitationRevoked, "", at, tenantID, id)...)
}

func (s *Store) AcceptInvitation(ctx context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	roleIDs, groupIDs, err := a.Rights()
	if err != nil {
		return store.InvitationOutcome{}, err
	}
	values, err := valuesToJSON(a.User.Fields)
	if err != nil {
		return store.InvitationOutcome{}, err
	}
	for restarts := 0; ; restarts++ {
		var out store.InvitationOutcome
		err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
			out, err = s.acceptInvitation(ctx, tx, a, roleIDs, groupIDs, values)
			return err
		})
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, errRestart) {
			return store.InvitationOutcome{}, err
		}
		if restarts == maxRestarts {
			// Not ErrNotFound, which would look like a bad token.
			return store.InvitationOutcome{}, errors.New("roles or groups were deleted each time the invitation was accepted")
		}
	}
}

func (s *Store) acceptInvitation(ctx context.Context, tx *sql.Tx, a store.InvitationAcceptance, roleIDs, groupIDs []string, values string) (out store.InvitationOutcome, err error) {
	u := a.User
	// This comes first: its row lock makes another acceptance, a revoke or a
	// resend wait for the end of this transaction, and then match nothing.
	res, err := tx.ExecContext(ctx, s.q(closeInvitation+"id = ? AND tenant_id = ? AND email = ? AND token_hash = ? AND status = 'pending' AND expires_at > ?"),
		closeArgs(domain.InvitationAccepted, u.ID, a.At, a.InvitationID, u.TenantID, u.Email, a.TokenHash, ms(a.At))...)
	if err != nil {
		return out, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return out, err
	} else if n == 0 {
		return out, domain.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, s.q(insertUser), userArgs(u, values)...); err != nil {
		return out, err
	}
	if out.SkippedRoles, err = s.giveExisting(ctx, tx, "roles", "user_roles", "role_id", u, roleIDs, a.At); err != nil {
		return out, err
	}
	if out.SkippedGroups, err = s.giveExisting(ctx, tx, "user_groups", "user_group_members", "group_id", u, groupIDs, a.At); err != nil {
		return out, err
	}
	if a.OPAQUE != nil {
		_, err = tx.ExecContext(ctx, s.q(insertOPAQUERecord), opaqueArgs(a.OPAQUE)...)
	}
	return out, err
}

// giveExisting links the new user to those of the IDs that table has in the
// user's tenant, and returns the others. It returns errRestart if one was
// deleted before its link was written.
func (s *Store) giveExisting(ctx context.Context, tx *sql.Tx, table, links, col string, u *domain.User, ids []string, at time.Time) (skipped []string, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := []any{u.TenantID}
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := tx.QueryContext(ctx, s.q("SELECT id FROM "+table+" WHERE tenant_id = ? AND id IN ("+placeholders(len(ids))+")"), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	exists := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		exists[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil { // before the next statement of the transaction
		return nil, err
	}
	for _, id := range ids {
		if !exists[id] {
			skipped = append(skipped, id)
			continue
		}
		_, err := tx.ExecContext(ctx, s.q("INSERT INTO "+links+" (user_id, "+col+", created_at) VALUES (?, ?, ?)"), u.ID, id, ms(at))
		if errors.Is(mapErr(err), domain.ErrNotFound) { // the foreign key
			return nil, errRestart
		}
		if err != nil {
			return nil, err
		}
	}
	return skipped, nil
}

func (s *Store) PurgeInvitations(ctx context.Context, now time.Time) (int, error) {
	// The deletion comes first, so that a failing update does not stop it.
	n, err := s.exec(ctx, "DELETE FROM invitations WHERE delete_at <= ?", ms(now))
	if err != nil {
		return 0, err
	}
	_, err = s.exec(ctx, "UPDATE invitations SET fields = '{}' WHERE status = 'pending' AND expires_at <= ? AND fields <> '{}'", ms(now))
	return int(n), err
}
