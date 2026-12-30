package service

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/social"
)

// Linking: a signed-in user links their own account at Google, GitHub or a
// generic OpenID Connect provider the tenant named, lists their links and
// removes them. A link keeps the issuer of a generic provider: see
// linkedSignIn.
//
// A link starts only after the caller's password (or, for a user without
// one, a recent sign-in) and is finished by the same user at the same
// application. A provider account links to one user only, and a user has at
// most one account per provider. Nothing is ever linked by email. A link is
// not a sign-in: the finish records no sign-in and does not change the count of
// wrong passwords. The password at the start is checked as for a password
// change: a wrong one counts and a right one clears the count.

// ExternalIdentityView is a provider account linked to the caller. The
// provider's subject is not shown.
type ExternalIdentityView struct {
	ID         string     `json:"id"`
	Provider   string     `json:"provider"`
	Email      string     `json:"email"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

func externalIdentityView(x *domain.ExternalIdentity) ExternalIdentityView {
	return ExternalIdentityView{ID: x.ID, Provider: x.Provider, Email: x.Email, CreatedAt: x.CreatedAt, LastUsedAt: x.LastUsedAt}
}

// StartExternalLink starts linking the caller's account to one at provider.
// It needs the caller's password, as a password change does. A provider the
// caller has already linked is ErrConflict, before anything is stored.
func (s *Service) StartExternalLink(ctx context.Context, p *Principal, provider, redirectURI, password string, m Meta) (*ExternalStart, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return nil, err
	}
	app, err := s.callerApp(ctx, p)
	if err != nil {
		return nil, err
	}
	ids, err := s.store.ListExternalIdentities(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	for _, x := range ids {
		if x.Provider == provider {
			return nil, domain.ErrConflict
		}
	}
	return s.startExternal(ctx, app, provider, redirectURI, u.ID, nil, m)
}

// FinishExternalLink finishes a link from StartExternalLink with the code
// the provider sent back. The provider account must not be linked to anyone
// (ErrExternalIdentityInUse if another user has it), and the caller must not
// have linked this provider since the start (ErrConflict).
func (s *Service) FinishExternalLink(ctx context.Context, p *Principal, provider, state, code string, m Meta) (*ExternalIdentityView, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	// A sign-in's state is bound to no user, so a caller without one would
	// match it.
	if p.Root || p.UserID == "" {
		return nil, domain.ErrForbidden
	}
	app, err := s.callerApp(ctx, p)
	if err != nil {
		return nil, err
	}
	id, idp, m, err := s.finishExternal(ctx, app, provider, state, code, p.UserID, nil, m)
	if err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	x := &domain.ExternalIdentity{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Provider: idp.Provider,
		Subject: id.Subject, Issuer: idp.Issuer, Email: id.Email, CreatedAt: s.now()}
	err = s.store.CreateExternalIdentity(ctx, x)
	if errors.Is(err, domain.ErrConflict) {
		// The store refuses both a provider account linked to anyone and
		// a second account of this provider for the user: tell them apart.
		holder, gerr := s.store.GetExternalIdentity(ctx, u.TenantID, idp.Provider, id.Subject)
		if gerr != nil && !errors.Is(gerr, domain.ErrNotFound) {
			return nil, gerr
		}
		if gerr == nil && holder.UserID != u.ID {
			s.externalFailed(ctx, app, m, u.ID, "identity_in_use")
			return nil, domain.ErrExternalIdentityInUse
		}
		s.externalFailed(ctx, app, m, u.ID, "already_linked")
		return nil, domain.ErrConflict
	}
	if err != nil {
		return nil, err
	}
	s.audit(ctx, u.TenantID, "user.external.linked", m, u.ID, map[string]string{"provider": x.Provider, "identity_id": x.ID})
	s.notifyExternal(ctx, u, x.Provider, "linked to")
	v := externalIdentityView(x)
	return &v, nil
}

// ListExternalIdentities lists the caller's linked provider accounts, oldest
// first, whether or not their providers are still configured.
func (s *Service) ListExternalIdentities(ctx context.Context, p *Principal) ([]ExternalIdentityView, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	ids, err := s.store.ListExternalIdentities(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	out := make([]ExternalIdentityView, 0, len(ids))
	for _, x := range ids {
		out = append(out, externalIdentityView(x))
	}
	return out, nil
}

// UnlinkExternalIdentity removes one of the caller's linked accounts, whether
// or not its provider is still configured. It needs the caller's password,
// and refuses to remove the only way a user without a password signs in
// (ErrLastSignInMethod). An OPAQUE record is a password.
func (s *Service) UnlinkExternalIdentity(ctx context.Context, p *Principal, id, password string, m Meta) error {
	if !s.SocialEnabled() {
		return domain.ErrNotFound
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return err
	}
	ids, err := s.store.ListExternalIdentities(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	var x *domain.ExternalIdentity
	for _, y := range ids {
		if y.ID == id {
			x = y
			break
		}
	}
	if x == nil {
		return domain.ErrNotFound
	}
	if u.PasswordHash == "" && len(ids) == 1 {
		return domain.ErrLastSignInMethod
	}
	if err := s.store.DeleteExternalIdentity(ctx, u.TenantID, u.ID, x.ID); err != nil {
		return err
	}
	// Another unlink may have run since the list. Check again after the
	// delete, and put the link back if nothing is left to sign in with.
	if err := s.keepLastSignInMethod(ctx, u, x, m); err != nil {
		return err
	}
	s.audit(ctx, u.TenantID, "user.external.unlinked", m, u.ID, map[string]string{"provider": x.Provider, "identity_id": x.ID})
	s.notifyExternal(ctx, u, x.Provider, "unlinked from")
	return nil
}

// callerApp is the application the caller signed in at, which must be in the
// caller's tenant.
func (s *Service) callerApp(ctx context.Context, p *Principal) (*domain.Application, error) {
	app, err := s.lookup.GetApplicationByClientID(ctx, p.ClientID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && app.TenantID != p.TenantID) {
		return nil, domain.ErrInvalidClient
	}
	return app, err
}

// notifyExternal tells the user a provider account was linked or unlinked,
// in case someone else did it. A provider that is gone, or cannot be read, is
// called by the name it had in the link.
func (s *Service) notifyExternal(ctx context.Context, u *domain.User, provider, change string) {
	name := displayNameOf(provider, "")
	if !social.Supported(provider) {
		if p, err := s.store.GetIdentityProvider(ctx, u.TenantID, provider); err == nil {
			name = displayNameOf(provider, p.DisplayName)
		}
	}
	what := "A " + name + " account was " + change + " your account"
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: what,
		Body: what + ".\n\nIf this was not you, reset your password and contact support.\n"})
}

// notifyExternalSignUp tells the address that the generic provider p asserted
// that an account was made for it. A tenant administrator chose the provider,
// so the owner of the mailbox may know nothing of it.
func (s *Service) notifyExternalSignUp(ctx context.Context, u *domain.User, p *domain.IdentityProvider) {
	what := "An account was created with " + displayNameOf(p.Provider, p.DisplayName)
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: what,
		Body: what + " for this email address.\n\nIf this was not you, reset your password and contact support.\n"})
}

// removeAllLinks deletes every provider account linked to u, whether or not
// social sign-in is switched on, and audits each. Someone else may have linked
// one, or made the account through one, and it would still sign them in. No
// email is sent: the reset that calls it has already said so.
func (s *Service) removeAllLinks(ctx context.Context, u *domain.User, reason string, m Meta) error {
	failed := func(err error) error {
		s.log.Error("external identities not removed", "user_id", u.ID, "reason", reason, "error", err)
		return err
	}
	ids, err := s.store.ListExternalIdentities(ctx, u.TenantID, u.ID)
	if err != nil {
		return failed(err)
	}
	for _, x := range ids {
		err := s.store.DeleteExternalIdentity(ctx, u.TenantID, u.ID, x.ID)
		if errors.Is(err, domain.ErrNotFound) {
			continue // removed meanwhile
		}
		if err != nil {
			return failed(err)
		}
		s.audit(ctx, u.TenantID, "user.external.unlinked", m, u.ID,
			map[string]string{"provider": x.Provider, "identity_id": x.ID, "reason": reason})
	}
	return nil
}

// keepLastSignInMethod restores x, the identity just deleted, if the user has
// no password and no identity left, and returns ErrLastSignInMethod. Two
// unlinks that both listed the same identities can each pass the first check;
// the one that finds nothing left undoes its delete.
func (s *Service) keepLastSignInMethod(ctx context.Context, u *domain.User, x *domain.ExternalIdentity, m Meta) error {
	ctx = context.WithoutCancel(ctx)
	// If the check or the restore fails, the delete stands: say so in the log
	// and the audit trail, with fixed fields only.
	stands := func(step string, err error) error {
		s.log.Error("unlinked identity not restored", "step", step, "user_id", u.ID, "provider", x.Provider, "identity_id", x.ID, "error", err)
		s.audit(ctx, u.TenantID, "user.external.unlinked", m, u.ID, map[string]string{"provider": x.Provider, "identity_id": x.ID})
		return err
	}
	cur, err := s.store.GetUser(ctx, u.TenantID, u.ID)
	if err != nil {
		return stands("read_user", err)
	}
	if cur.PasswordHash != "" {
		return nil
	}
	left, err := s.store.ListExternalIdentities(ctx, u.TenantID, u.ID)
	if err != nil {
		return stands("list_identities", err)
	}
	if len(left) > 0 {
		return nil
	}
	// A password reset may have run since the user was read: it sets a password
	// and removes every link, and must not get one back. Only a reset that does
	// both between this read and the restore is missed.
	if cur, err = s.store.GetUser(ctx, u.TenantID, u.ID); err != nil {
		return stands("read_user", err)
	}
	if cur.PasswordHash != "" {
		return nil
	}
	if err := s.store.CreateExternalIdentity(ctx, x); err != nil {
		return stands("restore", err)
	}
	return domain.ErrLastSignInMethod
}
