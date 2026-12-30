// Package access decides who is calling. Every transport (REST, GraphQL,
// gRPC) identifies its callers through a Gate, so the rules about who may
// manage which tenant, and the limit on credential guessing, exist exactly
// once and cannot drift apart between transports.
package access

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Limiter decides whether a key may proceed and, if not, how long to wait.
type Limiter interface {
	Allow(key string) (ok bool, wait time.Duration)
}

type Gate struct {
	svc          *service.Service
	adminKeyHash string
	limiter      Limiter
}

// New builds a Gate. An empty adminKey disables root access; a nil limiter
// disables throttling.
func New(svc *service.Service, adminKey string, limiter Limiter) *Gate {
	g := &Gate{svc: svc, limiter: limiter}
	if adminKey != "" {
		g.adminKeyHash = security.HashToken(adminKey)
	}
	return g
}

// Service is the service the gate protects.
func (g *Gate) Service() *service.Service { return g.svc }

// Credential splits an Authorization value into its token and whether the
// scheme was DPoP. The schemes Bearer and DPoP are accepted, without regard to
// case; for anything else the token is "".
func Credential(authorization string) (token string, dpop bool) {
	scheme, rest, _ := strings.Cut(authorization, " ")
	token = strings.TrimSpace(rest)
	switch {
	case token == "":
		return "", false
	case strings.EqualFold(scheme, "Bearer"):
		return token, false
	case strings.EqualFold(scheme, "DPoP"):
		return token, true
	}
	return "", false
}

// Principal authenticates a credential: the root admin key or a user's access
// token. A token bound to a key needs the DPoP proof in m. The returned Meta
// names the actor for the audit log.
func (g *Gate) Principal(ctx context.Context, token string, m service.Meta) (*service.Principal, service.Meta, error) {
	if token == "" {
		return nil, m, domain.ErrUnauthenticated
	}
	if g.adminKeyHash != "" && security.ConstantTimeEqual(security.HashToken(token), g.adminKeyHash) {
		m.ActorType, m.ActorID = "root", "admin-key"
		return &service.Principal{Root: true}, m, nil
	}
	p, err := g.svc.AuthenticateRequest(ctx, token, m)
	if err != nil {
		return nil, m, err
	}
	m.ActorType, m.ActorID = "user", p.UserID
	return p, m, nil
}

// User requires an end-user access token (the root key has no user identity).
func (g *Gate) User(ctx context.Context, token string, m service.Meta) (*service.Principal, service.Meta, error) {
	p, m, err := g.Principal(ctx, token, m)
	if err != nil {
		return nil, m, err
	}
	if p.Root {
		return nil, m, domain.E(domain.KindForbidden, "forbidden", "this operation requires a user access token")
	}
	return p, m, nil
}

// Root requires the root admin key.
func (g *Gate) Root(ctx context.Context, token string, m service.Meta) (service.Meta, error) {
	p, m, err := g.Principal(ctx, token, m)
	if err != nil {
		return m, err
	}
	if !p.Root {
		return m, domain.ErrForbidden
	}
	return m, nil
}

// TenantAdmin authorises management of one tenant. This one check is the
// cross-tenant boundary for the entire management API, on every transport.
func (g *Gate) TenantAdmin(ctx context.Context, token, tenantID string, m service.Meta) (service.Meta, error) {
	p, m, err := g.Principal(ctx, token, m)
	if err != nil {
		return m, err
	}
	if tenantID == "" || !p.CanManage(tenantID) {
		return m, domain.ErrForbidden
	}
	return m, nil
}

// WebhookAdmin authorises management of webhook endpoints and returns the
// tenant ID to give to the service. A nil tenantID names the server-wide
// endpoints, which only the root key manages; the service knows them as "". An
// empty tenant ID in a request is a mistake of the caller and must not mean the
// whole server, so it is refused. The order of the checks is part of the
// contract: the same caller gets the same error on every transport.
func (g *Gate) WebhookAdmin(ctx context.Context, token string, tenantID *string, m service.Meta) (string, service.Meta, error) {
	p, m, err := g.Principal(ctx, token, m)
	if err != nil {
		return "", m, err
	}
	id := ""
	if tenantID != nil {
		if id = *tenantID; id == "" {
			return "", m, domain.Invalid("tenant_id", "must not be empty")
		}
	}
	if !p.Root && (tenantID == nil || !p.CanManage(id)) {
		return "", m, domain.ErrForbidden
	}
	if !g.svc.WebhooksEnabled() {
		return "", m, domain.ErrWebhooksUnavailable // whatever else the request holds
	}
	return id, m, nil
}

// Client authenticates the calling application. origin is the browser's
// Origin header, empty for other callers.
func (g *Gate) Client(ctx context.Context, clientID, secret, origin string, requireConfidential bool) (*domain.Application, error) {
	return g.svc.AuthenticateClient(ctx, clientID, secret, origin, requireConfidential)
}

// OAuthClient is Client for the OAuth endpoints: every application that
// cannot be identified gets the same answer, invalid_client, so the caller
// does not learn which check refused it. A failure that is not about the
// caller (the store, say) is returned as it is.
func (g *Gate) OAuthClient(ctx context.Context, clientID, secret, origin string, requireConfidential bool) (*domain.Application, error) {
	app, err := g.Client(ctx, clientID, secret, origin, requireConfidential)
	if err != nil {
		var de *domain.Error
		if errors.As(err, &de) && de.Kind != domain.KindInternal {
			return nil, domain.ErrInvalidClient
		}
		return nil, err
	}
	return app, nil
}

// SSOClient authenticates the sign-in application of single sign-on against
// the database. A call with an origin is refused before any read.
func (g *Gate) SSOClient(ctx context.Context, clientID, secret, origin string) (*domain.Application, error) {
	return g.svc.AuthenticateSSOClient(ctx, clientID, secret, origin)
}

// Throttle applies the per-address limit that protects the operations taking
// credentials (sign-in, registration, token and code requests). Transports
// call it before any such operation; all of them share one budget per address.
func (g *Gate) Throttle(ip string) error {
	if g.limiter == nil {
		return nil
	}
	ok, wait := g.limiter.Allow(ip)
	if ok {
		return nil
	}
	e := *domain.ErrRateLimited
	e.Details = map[string]string{"retry_after_seconds": strconv.Itoa(int(wait.Seconds()) + 1)}
	return &e
}
