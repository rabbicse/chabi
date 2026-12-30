package sqlstore

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Invitations = (*Store)(nil)

var errNoInvitations = errors.New("sqlstore: invitations are not built yet (Task 4b)")

func (s *Store) CreateInvitation(context.Context, *domain.Invitation) (string, error) {
	return "", errNoInvitations
}

func (s *Store) GetInvitation(context.Context, string, string, time.Time) (*domain.Invitation, error) {
	return nil, errNoInvitations
}

func (s *Store) GetInvitationByTokenHash(context.Context, string, time.Time) (*domain.Invitation, error) {
	return nil, errNoInvitations
}

func (s *Store) ListInvitations(context.Context, string, store.InvitationFilter, store.Page) ([]*domain.Invitation, int, error) {
	return nil, 0, errNoInvitations
}

func (s *Store) ResendInvitation(context.Context, *domain.Invitation, string) error {
	return errNoInvitations
}

func (s *Store) RevokeInvitation(context.Context, string, string, time.Time) error {
	return errNoInvitations
}

func (s *Store) AcceptInvitation(context.Context, store.InvitationAcceptance) (store.InvitationOutcome, error) {
	return store.InvitationOutcome{}, errNoInvitations
}

func (s *Store) PurgeInvitations(context.Context, time.Time) (int, error) {
	return 0, errNoInvitations
}
