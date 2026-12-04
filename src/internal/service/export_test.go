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

// StartExternal exposes startExternal, so tests can start a link before the
// link API exists.
func StartExternal(s *Service, ctx context.Context, app *domain.Application, provider, redirectURI, linkUserID string) (*ExternalStart, error) {
	return s.startExternal(ctx, app, provider, redirectURI, linkUserID, nil)
}
