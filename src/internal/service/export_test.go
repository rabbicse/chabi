package service

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/jwt"
)

// ProviderSettings exposes providerSettings to the external tests.
func ProviderSettings(s *Service, ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, social.Settings, error) {
	return s.providerSettings(ctx, tenantID, provider)
}

// KnownDevice exposes knownDevice to the tests in package service_test.
var KnownDevice = (*Service).knownDevice

// WriteCAS and ErrPreconditionFailed expose the retry loop to the tests.
var (
	WriteCAS              = writeCAS
	ErrPreconditionFailed = errPreconditionFailed
)

// AMROf exposes amrOf to the tests in package service_test.
var AMROf = amrOf

// FirstFactorClearsPasswordCount exposes clearsPasswordCount of the named
// first factor ("password", "opaque", "external" or "passkey").
func FirstFactorClearsPasswordCount(name string) bool {
	f := map[string]firstFactor{"password": passwordFactor, "opaque": opaqueFactor,
		"external": externalFactor, "passkey": passkeyFactor}[name]
	return f.clearsPasswordCount()
}

// ErrSSOFirstStep is the answer of single sign-on to a token whose first
// step was not the password.
var ErrSSOFirstStep = errSSOFirstStep

// EnrollmentTokenFor returns an enrollment_token for u sealed for app, as a
// password first step would. Unlike a real one, u need not be in app's
// tenant, so that the tenant check is reached.
func EnrollmentTokenFor(s *Service, app *domain.Application, u *domain.User) string {
	var de *domain.Error
	if err := s.requireEnrollment(app, u, passwordFactor); errors.As(err, &de) {
		return de.Details["enrollment_token"]
	}
	return ""
}

// SealTOTPSecret seals a TOTP secret for rec as BeginTOTP does, so that a
// test can give a user a secret it chose.
func SealTOTPSecret(s *Service, rec *domain.MFA, secret []byte) string {
	return s.vault.Seal(sealTOTP, mfaOwner(rec), secret)
}

// WebhookJitter applies the service's retry jitter to d.
func WebhookJitter(s *Service, d time.Duration) time.Duration { return s.opt.WebhookJitter(d) }

// OpenWebhookSecret opens a sealed signing secret as the service's vault does.
func OpenWebhookSecret(s *Service, purpose, endpointID, sealed string) ([]byte, error) {
	return s.webhookVault.Open(purpose, endpointID, sealed)
}

// ValidWebhookFilters and WebhookMatches expose the filter rules.
var (
	ValidWebhookFilters = validWebhookFilters
	WebhookMatches      = webhookMatches
)

// AuditWebhook exposes auditWebhook.
var AuditWebhook = (*Service).auditWebhook

// SealProviderSecret seals a provider's client secret as SetIdentityProvider
// does, for records a test writes into the store itself.
func SealProviderSecret(s *Service, tenantID, provider, secret string) string {
	return s.socialVault.Seal(secretPurpose, secretOwner(tenantID, provider), []byte(secret))
}

// DiscoverySlots is the number of creates reading a discovery document, and of
// tenants that the limit keeps in memory.
func (s *Service) DiscoverySlots() (total, tenants int) {
	s.discoveries.mu.Lock()
	defer s.discoveries.mu.Unlock()
	return s.discoveries.total, len(s.discoveries.tenants)
}

// ExternalNonceOpensWith reports whether the sealed nonce of l opens for owner.
func (s *Service) ExternalNonceOpensWith(l *domain.ExternalLogin, owner string) bool {
	_, err := s.socialVault.Open(sealExternalNonce, owner, l.Nonce)
	return err == nil
}

// ProofForTest exposes proof to the tests in package service_test.
func (s *Service) ProofForTest(ctx context.Context, d *DPoP) (*jwt.DPoPProof, error) {
	return s.proof(ctx, d)
}

// CheckProofForTest exposes checkProof, which verifies without recording.
func (s *Service) CheckProofForTest(d *DPoP) error { return s.checkProof(d) }

// UserViewOf, AdminUserViewOf, AdminUserViewsOf and ApplicationViewsOf expose
// the functions that make the views.
var (
	UserViewOf         = (*Service).userView
	AdminUserViewOf    = (*Service).adminUserView
	AdminUserViewsOf   = (*Service).adminUserViews
	ApplicationViewsOf = (*Service).applicationViews
)

// InvitationGrantsAdmin and SenderIsAdmin expose the two checks behind an
// invitation that gives chabi:admin.
var (
	InvitationGrantsAdmin = (*Service).invitationGrantsAdmin
	SenderIsAdmin         = (*Service).senderIsAdmin
)
