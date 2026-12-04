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
