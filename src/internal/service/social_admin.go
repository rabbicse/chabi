package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/store"
)

const (
	maxClientIDLen     = 255
	maxClientSecretLen = 512
	maxAllowedDomains  = 20
)

// SocialEnabled reports whether CHABI_SOCIAL_KEY is set, which turns social
// sign-in on.
func (s *Service) SocialEnabled() bool { return s.socialVault != nil }

// IdentityProviderInput changes a tenant's configuration of one provider.
// Nil fields keep what is stored; creating needs ClientID and ClientSecret.
type IdentityProviderInput struct {
	ClientID, ClientSecret *string
	Enabled, AllowSignUp   *bool
	AllowedDomains         *[]string
}

// IdentityProviderView is what administrators see of a provider. The client
// secret is write-only: only whether it is set is shown.
type IdentityProviderView struct {
	Provider        string    `json:"provider"`
	ClientID        string    `json:"client_id"`
	ClientSecretSet bool      `json:"client_secret_set"`
	Enabled         bool      `json:"enabled"`
	AllowSignUp     bool      `json:"allow_sign_up"`
	AllowedDomains  []string  `json:"allowed_domains"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func viewOf(p *domain.IdentityProvider) IdentityProviderView {
	d := p.AllowedDomains
	if d == nil {
		d = []string{}
	}
	return IdentityProviderView{Provider: p.Provider, ClientID: p.ClientID, ClientSecretSet: p.ClientSecret != "",
		Enabled: p.Enabled, AllowSignUp: p.AllowSignUp, AllowedDomains: slices.Clone(d),
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

const secretPurpose = "idp client secret"

func secretOwner(tenantID, provider string) string { return tenantID + "/" + provider }

// SetIdentityProvider creates or changes a tenant's provider configuration.
func (s *Service) SetIdentityProvider(ctx context.Context, tenantID, provider string, in IdentityProviderInput, m Meta) (*IdentityProviderView, error) {
	if s.socialVault == nil {
		return nil, domain.ErrSocialLoginUnavailable
	}
	if !social.Supported(provider) {
		return nil, domain.Invalid("provider", "must be google or github")
	}
	// The preconditions are parsed before the read, unlike the other writes,
	// because this one creates or updates: a missing record is a 412 case
	// (If-Match), not not_found.
	if m.IfNoneMatch != "" && strings.TrimSpace(m.IfNoneMatch) != "*" {
		return nil, domain.Invalid("if_none_match", "must be *")
	}
	if m.IfMatch != "" {
		if _, _, err := ParseETags(m.IfMatch); err != nil {
			return nil, domain.Invalid("if_match", err.Error())
		}
	}
	if _, err := s.store.GetTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	var p domain.IdentityProvider
	err := writeCAS(m.IfMatch != "" || m.IfNoneMatch != "", func() error {
		cur, err := s.store.GetIdentityProvider(ctx, tenantID, provider)
		creating := errors.Is(err, domain.ErrNotFound)
		if err != nil && !creating {
			return err
		}
		// If-Match needs the provider to exist; If-None-Match: * needs it not
		// to. Either way the write is a compare-and-swap on what was read: a
		// create must not replace a provider created meanwhile, an update
		// must find the updated_at it read.
		if (creating && m.IfMatch != "") || (!creating && m.IfNoneMatch != "") {
			return errPreconditionFailed
		}
		var cond store.PutCondition
		if creating {
			now := s.now()
			p = domain.IdentityProvider{TenantID: tenantID, Provider: provider, Enabled: true, CreatedAt: now, UpdatedAt: now}
			cond.MustNotExist = true
		} else {
			if err := checkIfMatch(m.IfMatch, viewOf(cur)); err != nil {
				return err
			}
			p = *cur
			p.AllowedDomains = slices.Clone(cur.AllowedDomains)
			p.UpdatedAt = s.touch(cur.UpdatedAt)
			cond.Expect = cur.UpdatedAt
		}

		if in.ClientID != nil {
			if err := validateProviderText("client_id", *in.ClientID, maxClientIDLen); err != nil {
				return err
			}
			p.ClientID = *in.ClientID
		} else if creating {
			return domain.Invalid("client_id", "is required")
		}
		if in.ClientSecret != nil {
			if err := validateProviderText("client_secret", *in.ClientSecret, maxClientSecretLen); err != nil {
				return err
			}
			p.ClientSecret = s.socialVault.Seal(secretPurpose, secretOwner(tenantID, provider), []byte(*in.ClientSecret))
		} else if creating {
			return domain.Invalid("client_secret", "is required")
		}
		if in.Enabled != nil {
			p.Enabled = *in.Enabled
		}
		if in.AllowSignUp != nil {
			p.AllowSignUp = *in.AllowSignUp
		}
		if in.AllowedDomains != nil {
			d, err := validateAllowedDomains(provider, *in.AllowedDomains)
			if err != nil {
				return err
			}
			p.AllowedDomains = d
		}
		return s.store.PutIdentityProvider(ctx, &p, cond)
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "identity_provider.updated", m, provider, map[string]string{"provider": provider})
	v := viewOf(&p)
	return &v, nil
}

// ListIdentityProviders lists a tenant's providers by name; empty when none.
func (s *Service) ListIdentityProviders(ctx context.Context, tenantID string) ([]IdentityProviderView, error) {
	if s.socialVault == nil {
		return nil, domain.ErrSocialLoginUnavailable
	}
	ps, err := s.store.ListIdentityProviders(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]IdentityProviderView, 0, len(ps))
	for _, p := range ps {
		out = append(out, viewOf(p))
	}
	return out, nil
}

// DeleteIdentityProvider removes a tenant's provider configuration.
func (s *Service) DeleteIdentityProvider(ctx context.Context, tenantID, provider string, m Meta) error {
	if s.socialVault == nil {
		return domain.ErrSocialLoginUnavailable
	}
	if err := s.store.DeleteIdentityProvider(ctx, tenantID, provider); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "identity_provider.deleted", m, provider, map[string]string{"provider": provider})
	return nil
}

// providerSettings returns a tenant's enabled provider with its secret
// opened. Anything else (unsupported name, not configured, turned off) is
// ErrProviderNotConfigured.
func (s *Service) providerSettings(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, social.Settings, error) {
	if s.socialVault == nil {
		return nil, social.Settings{}, domain.ErrSocialLoginUnavailable
	}
	if !social.Supported(provider) {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	p, err := s.store.GetIdentityProvider(ctx, tenantID, provider)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	if err != nil {
		return nil, social.Settings{}, err
	}
	if !p.Enabled {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	secret, err := s.socialVault.Open(secretPurpose, secretOwner(tenantID, provider), p.ClientSecret)
	if err != nil {
		return nil, social.Settings{}, errors.New("service: cannot open the sealed client secret (was CHABI_SOCIAL_KEY changed?)")
	}
	return p, social.Settings{ClientID: p.ClientID, ClientSecret: string(secret), AllowedDomains: slices.Clone(p.AllowedDomains)}, nil
}

func validateProviderText(field, v string, max int) error {
	if v == "" {
		return domain.Invalid(field, "must not be empty")
	}
	if len(v) > max {
		return domain.Invalid(field, "must be at most "+itoa(max)+" bytes")
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return domain.Invalid(field, "must not contain control characters or invalid UTF-8")
		}
	}
	return nil
}

func validateAllowedDomains(provider string, in []string) ([]string, error) {
	if provider != domain.ProviderGoogle {
		if len(in) > 0 {
			return nil, domain.Invalid("allowed_domains", "only google supports allowed domains")
		}
		return []string{}, nil
	}
	if len(in) > maxAllowedDomains {
		return nil, domain.Invalid("allowed_domains", "at most "+itoa(maxAllowedDomains)+" domains")
	}
	out := []string{}
	for _, d := range in {
		d = strings.ToLower(d)
		if !validHostName(d) {
			return nil, domain.Invalid("allowed_domains", "each domain must be a host name such as example.com")
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// validHostName accepts dotted names of letters, digits and inner hyphens.
func validHostName(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
