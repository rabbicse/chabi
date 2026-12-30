package service

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// checkSignUpOpen returns domain.ErrSignUpClosed unless the tenant lets
// people create accounts by themselves. It reads the tenant from the main
// database, never the cached lookup, so closing sign-up works at once; an
// error reading it is returned, never taken as open.
//
// Every self-service way to create a user calls it, before the address is
// looked up, so that the answer says nothing about who has an account:
// Register, OPAQUESignUpStart and OPAQUESignUpFinish, externalSignIn and
// LegacyRegister. AcceptInvitation does not, as an invitation is the way in, nor
// does AdminCreateUser: administrators can always create
// users.
//
// A sign-up that has passed the check when the setting changes may still
// finish.
func (s *Service) checkSignUpOpen(ctx context.Context, tenantID string) error {
	p, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return err
	}
	if p.SignUp != domain.SignUpOpen {
		return domain.ErrSignUpClosed
	}
	return nil
}
