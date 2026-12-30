package service

import (
	"cmp"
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

	// Limits of a tenant's generic providers. The stored values must fit the
	// MySQL columns.
	maxProvidersPerTenant  = 20
	maxScopes              = 20 // openid included
	maxScopeLen            = 64
	maxClaimNameLen        = 64
	maxProviderDisplayName = 64 // characters
)

// SocialEnabled reports whether CHABI_SOCIAL_KEY is set, which turns social
// sign-in on.
func (s *Service) SocialEnabled() bool { return s.socialVault != nil }

// OIDCProvidersEnabled reports whether CHABI_SOCIAL_OIDC is on, which lets a
// tenant name its own OpenID Connect providers.
func (s *Service) OIDCProvidersEnabled() bool { return s.socialOIDC }

// IdentityProviderInput changes a tenant's configuration of one provider.
// Nil fields keep what is stored; creating needs ClientID and ClientSecret.
type IdentityProviderInput struct {
	ClientID, ClientSecret *string
	Enabled, AllowSignUp   *bool
	AllowedDomains         *[]string

	// The rest is for generic providers only. Creating one needs Issuer, which
	// cannot be changed afterwards.
	Issuer *string
	// Scopes get openid added if it is missing.
	Scopes *[]string
	// ClaimMapping replaces the whole mapping; an empty name is the default.
	ClaimMapping *domain.ClaimMapping
	// TrustEmailVerified believes the provider's email_verified. AllowSignUp
	// needs it.
	TrustEmailVerified *bool
	// DisplayName is the provider's name when empty.
	DisplayName *string
}

// genericField is the first field set that only a generic provider has, or "".
func (in *IdentityProviderInput) genericField() string {
	switch {
	case in.Issuer != nil:
		return "issuer"
	case in.Scopes != nil:
		return "scopes"
	case in.ClaimMapping != nil:
		return "claim_mapping"
	case in.TrustEmailVerified != nil:
		return "trust_email_verified"
	case in.DisplayName != nil:
		return "display_name"
	}
	return ""
}

// IdentityProviderView is what administrators see of a provider. The client
// secret is write-only: only whether it is set is shown.
type IdentityProviderView struct {
	Provider        string   `json:"provider"`
	ClientID        string   `json:"client_id"`
	ClientSecretSet bool     `json:"client_secret_set"`
	Enabled         bool     `json:"enabled"`
	AllowSignUp     bool     `json:"allow_sign_up"`
	AllowedDomains  []string `json:"allowed_domains"`
	// Issuer, Scopes, ClaimMapping and TrustEmailVerified are empty for the
	// built-in providers. Scopes is never nil.
	Issuer             string              `json:"issuer"`
	Scopes             []string            `json:"scopes"`
	ClaimMapping       domain.ClaimMapping `json:"claim_mapping"`
	TrustEmailVerified bool                `json:"trust_email_verified"`
	DisplayName        string              `json:"display_name"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

func viewOf(p *domain.IdentityProvider) IdentityProviderView {
	d := p.AllowedDomains
	if d == nil {
		d = []string{}
	}
	return IdentityProviderView{Provider: p.Provider, ClientID: p.ClientID, ClientSecretSet: p.ClientSecret != "",
		Enabled: p.Enabled, AllowSignUp: p.AllowSignUp, AllowedDomains: slices.Clone(d),
		Issuer: p.Issuer, Scopes: append([]string{}, p.Scopes...), ClaimMapping: p.ClaimMapping,
		TrustEmailVerified: p.TrustEmailVerified, DisplayName: displayNameOf(p.Provider, p.DisplayName),
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

// builtInNames are the display names of the built-in providers.
var builtInNames = map[string]string{domain.ProviderGoogle: "Google", domain.ProviderGitHub: "GitHub"}

// displayNameOf is what people call provider: stored is the display name of its
// record, if any.
func displayNameOf(provider, stored string) string {
	return cmp.Or(builtInNames[provider], stored, provider)
}

const secretPurpose = "idp client secret"

func secretOwner(tenantID, provider string) string { return tenantID + "/" + provider }

// SetIdentityProvider creates or changes a tenant's provider configuration. A
// name other than the built-in ones is a generic OpenID Connect provider. Its
// issuer is checked, and its discovery document read, when it is created; it
// cannot be changed afterwards, because a link is found by the provider's name
// and the subject, which means nothing at another issuer.
func (s *Service) SetIdentityProvider(ctx context.Context, tenantID, provider string, in IdentityProviderInput, m Meta) (*IdentityProviderView, error) {
	if s.socialVault == nil {
		return nil, domain.ErrSocialLoginUnavailable
	}
	generic := !social.Supported(provider)
	switch {
	case !generic:
		if f := in.genericField(); f != "" {
			return nil, domain.Invalid(f, "is for generic providers only")
		}
	case !s.socialOIDC:
		return nil, domain.Invalid("provider", "must be google or github")
	case !validProviderName(provider):
		return nil, domain.Invalid("provider", "must be google, github, or 3 to 32 lowercase letters, digits and hyphens")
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
	// first is the issuer of the record this call read first.
	var first *string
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
			p = domain.IdentityProvider{TenantID: tenantID, Provider: provider, Enabled: true}
			cond.MustNotExist = true
			if generic {
				if in.Issuer == nil {
					return domain.Invalid("issuer", "is required")
				}
				p.Issuer = *in.Issuer
				p.Scopes = []string{"openid", "email", "profile"}
				p.ClaimMapping, _ = validateClaimMapping(domain.ClaimMapping{})
				p.DisplayName = provider
			}
		} else {
			if err := checkIfMatch(m.IfMatch, viewOf(cur)); err != nil {
				return err
			}
			if in.Issuer != nil && *in.Issuer != cur.Issuer {
				return domain.Invalid("issuer", "cannot be changed; delete the provider and create it under another name")
			}
			// Deleted and created again at another issuer since the first
			// attempt: this change, perhaps with a new client secret, was not
			// meant for that one.
			if first != nil && *first != cur.Issuer {
				return errKeptChanging
			}
			first = &cur.Issuer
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
		if in.Scopes != nil {
			if p.Scopes, err = validateScopes(*in.Scopes); err != nil {
				return err
			}
		}
		if in.ClaimMapping != nil {
			if p.ClaimMapping, err = validateClaimMapping(*in.ClaimMapping); err != nil {
				return err
			}
		}
		if in.TrustEmailVerified != nil {
			p.TrustEmailVerified = *in.TrustEmailVerified
		}
		if in.DisplayName != nil {
			if p.DisplayName, err = validateProviderDisplayName(provider, *in.DisplayName); err != nil {
				return err
			}
		}
		if generic && p.AllowSignUp && !p.TrustEmailVerified {
			return domain.Invalid("allow_sign_up", "needs trust_email_verified")
		}
		// In the attempt, and last: a provider that this call first found can
		// be gone at the next attempt, which then creates it, and a request
		// that is refused anyway causes no fetch. A second attempt uses the
		// document the first one cached. No lock or transaction is held.
		if generic && creating {
			if err := s.checkNewProvider(ctx, &p); err != nil {
				return err
			}
		}
		if creating {
			p.CreatedAt = s.now() // the check above can take seconds
			p.UpdatedAt = p.CreatedAt
		}
		return s.store.PutIdentityProvider(ctx, &p, cond)
	})
	if err != nil {
		return nil, err
	}
	md := map[string]string{"provider": provider}
	if p.Generic() {
		md["issuer"] = p.Issuer
	}
	s.audit(ctx, tenantID, "identity_provider.updated", m, provider, md)
	v := viewOf(&p)
	return &v, nil
}

// checkNewProvider checks what is checked once, when the generic provider p is
// created: its issuer, the number of providers and the discovery document.
//
// The limit is approximate: creates that run at the same moment can each count
// the providers before the others are stored, and pass it by as many. It only
// has to keep one tenant from storing providers without end. How many documents
// are read at the same time is limited strictly, by discoverySlots.
func (s *Service) checkNewProvider(ctx context.Context, p *domain.IdentityProvider) error {
	if s.social.CheckIssuer(p.Issuer) != nil {
		return domain.Invalid("issuer", "must be an https URL without query or fragment, at most 255 bytes")
	}
	ps, err := s.store.ListIdentityProviders(ctx, p.TenantID)
	if err != nil {
		return err
	}
	if len(ps) >= maxProvidersPerTenant {
		return domain.Invalid("provider", "at most "+itoa(maxProvidersPerTenant)+" providers per tenant")
	}
	release, err := s.discoveries.take(p.TenantID)
	if err != nil {
		return err
	}
	defer release()
	if err := s.social.Discover(ctx, p.Issuer, s.now()); err != nil {
		reason := failureReason(err)
		s.log.Warn("identity provider refused: discovery failed", "provider", p.Provider, "reason", reason,
			"tenant_id", p.TenantID, "issuer", p.Issuer)
		e := *domain.ErrProviderDiscoveryFailed
		e.Details = map[string]string{"reason": publicReason(reason)}
		return &e
	}
	return nil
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
// opened. Anything else (unsupported name, not configured, turned off, or a
// generic provider while those are off) is ErrProviderNotConfigured.
func (s *Service) providerSettings(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, social.Settings, error) {
	if s.socialVault == nil {
		return nil, social.Settings{}, domain.ErrSocialLoginUnavailable
	}
	builtIn := social.Supported(provider)
	if !builtIn && (!s.socialOIDC || !validProviderName(provider)) {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	p, err := s.store.GetIdentityProvider(ctx, tenantID, provider)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	if err != nil {
		return nil, social.Settings{}, err
	}
	// The record's kind must be its name's, as SetIdentityProvider stores it.
	if !p.Enabled || p.Generic() == builtIn {
		return nil, social.Settings{}, domain.ErrProviderNotConfigured
	}
	secret, err := s.socialVault.Open(secretPurpose, secretOwner(tenantID, provider), p.ClientSecret)
	if err != nil {
		return nil, social.Settings{}, errors.New("service: cannot open the sealed client secret (was CHABI_SOCIAL_KEY changed?)")
	}
	return p, social.Settings{ClientID: p.ClientID, ClientSecret: string(secret), AllowedDomains: slices.Clone(p.AllowedDomains)}, nil
}

// oidcProvider is the generic provider p, with its opened settings, as the
// provider client takes it.
func oidcProvider(p *domain.IdentityProvider, s social.Settings) social.OIDCProvider {
	return social.OIDCProvider{Issuer: p.Issuer, ClientID: s.ClientID, ClientSecret: s.ClientSecret, Scopes: p.Scopes,
		EmailClaim: p.ClaimMapping.Email, EmailVerifiedClaim: p.ClaimMapping.EmailVerified, NameClaim: p.ClaimMapping.Name}
}

// validProviderName reports whether a generic provider may have this name: 3
// to 32 lowercase letters, digits and hyphens, from a letter to a letter or
// digit. It goes into paths and into a column of 32 characters.
func validProviderName(name string) bool {
	if len(name) < 3 || len(name) > 32 || social.Supported(name) || name[0] < 'a' || name[0] > 'z' || name[len(name)-1] == '-' {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// validateScopes returns the scopes to store: openid first, without duplicates.
func validateScopes(in []string) ([]string, error) {
	out := []string{"openid"}
	for _, v := range in {
		// An RFC 6749 scope-token.
		if !printable(v, maxScopeLen) || strings.ContainsAny(v, `"\`) {
			return nil, domain.Invalid("scopes", "each must be 1 to "+itoa(maxScopeLen)+" printable ASCII characters without space, quote or backslash")
		}
		if slices.Contains(out, v) {
			continue
		}
		if len(out) == maxScopes {
			return nil, domain.Invalid("scopes", "at most "+itoa(maxScopes)+" scopes, openid included")
		}
		out = append(out, v)
	}
	return out, nil
}

// protocolClaims are the ID token members with a meaning of their own, which a
// mapping cannot name. Above all sub: the subject is always sub.
var protocolClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp", "at_hash", "c_hash",
	"acr", "amr", "auth_time"}

// validateClaimMapping returns the mapping to store, with the default of each
// empty name. Printable ASCII only: anything else can take six bytes in the
// stored JSON, and so not fit the MySQL column.
func validateClaimMapping(in domain.ClaimMapping) (domain.ClaimMapping, error) {
	out := domain.ClaimMapping{Email: cmp.Or(in.Email, "email"), EmailVerified: cmp.Or(in.EmailVerified, "email_verified"),
		Name: cmp.Or(in.Name, "name")}
	for _, name := range []string{out.Email, out.EmailVerified, out.Name} {
		if !printable(name, maxClaimNameLen) {
			return out, domain.Invalid("claim_mapping", "each name must be at most "+itoa(maxClaimNameLen)+" printable ASCII characters without space")
		}
		if slices.Contains(protocolClaims, name) {
			return out, domain.Invalid("claim_mapping", "cannot name the protocol claim "+name)
		}
	}
	return out, nil
}

// printable reports whether v is 1 to max bytes of printable ASCII without
// space.
func printable(v string, max int) bool {
	return v != "" && len(v) <= max && !strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}

func validateProviderDisplayName(provider, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return provider, nil
	}
	if utf8.RuneCountInString(v) > maxProviderDisplayName {
		return "", domain.Invalid("display_name", "must be at most "+itoa(maxProviderDisplayName)+" characters")
	}
	// It goes into the subject and body of emails: no link, and nothing a mail
	// program would decode.
	if strings.Contains(v, "://") || strings.Contains(v, "=?") {
		return "", domain.Invalid("display_name", `must not contain "://" or "=?"`)
	}
	return v, validateProviderText("display_name", v, maxProviderDisplayName*utf8.UTFMax)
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
