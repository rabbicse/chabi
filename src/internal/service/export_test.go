package service

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/social"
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

// FirstFactorClearsPasswordCount exposes clearsPasswordCount of the named
// first factor ("password", "opaque", "external" or "passkey").
func FirstFactorClearsPasswordCount(name string) bool {
	f := map[string]firstFactor{"password": passwordFactor, "opaque": opaqueFactor,
		"external": externalFactor, "passkey": passkeyFactor}[name]
	return f.clearsPasswordCount()
}

// SealTOTPSecret seals a TOTP secret for rec as BeginTOTP does, so that a
// test can give a user a secret it chose.
func SealTOTPSecret(s *Service, rec *domain.MFA, secret []byte) string {
	return s.vault.Seal(sealTOTP, mfaOwner(rec), secret)
}
