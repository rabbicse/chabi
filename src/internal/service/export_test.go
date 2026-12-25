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

// AMROf exposes amrOf to the tests in package service_test.
var AMROf = amrOf

// FirstFactorClearsPasswordCount exposes clearsPasswordCount of the named
// first factor ("password", "opaque", "external" or "passkey").
func FirstFactorClearsPasswordCount(name string) bool {
	f := map[string]firstFactor{"password": passwordFactor, "opaque": opaqueFactor,
		"external": externalFactor, "passkey": passkeyFactor}[name]
	return f.clearsPasswordCount()
}
