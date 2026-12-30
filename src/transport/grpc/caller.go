package grpcapi

import (
	"context"
	"net/http"

	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// This file reads the caller's credentials from the request metadata and
// hands them to the access gate, which makes every decision.

// meta describes the caller for the audit trail and carries the call's DPoP
// proof.
func meta(ctx context.Context) service.Meta {
	c := callFrom(ctx)
	return service.Meta{IP: c.ip, UserAgent: header(ctx, "user-agent"), RequestID: c.requestID, DPoP: c.dpop}
}

// dpop is what a call says about proof of possession. identifyCall builds it
// once per call: a proof is spent by the first use, and the later ones in the
// same call must find the same object. gRPC has no URL for a client to sign,
// so a proof names POST and the issuer followed by the full method name, never
// the address the call went to.
func (a *api) dpop(ctx context.Context, fullMethod, requestID string) *service.DPoP {
	_, scheme := access.Credential(header(ctx, "authorization"))
	d := service.NewDPoP(metadata.ValueFromIncomingContext(ctx, "dpop"), http.MethodPost, a.svc.Issuer()+fullMethod, scheme)
	d.RequestID = requestID
	return d
}

// bearer extracts the credential of a call sent under the Bearer or DPoP
// scheme, or "". The scheme is in meta.
func bearer(ctx context.Context) string {
	token, _ := access.Credential(header(ctx, "authorization"))
	return token
}

// basicAuth extracts HTTP Basic credentials from the authorization metadata.
// The standard library parses them, so they are read exactly as the REST API
// reads them.
func basicAuth(ctx context.Context) (id, secret string, ok bool) {
	r := http.Request{Header: http.Header{"Authorization": {header(ctx, "authorization")}}}
	return r.BasicAuth()
}

// user requires an end-user access token (the root key has no user identity).
func (a *api) user(ctx context.Context) (*service.Principal, service.Meta, error) {
	return a.gate.User(ctx, bearer(ctx), meta(ctx))
}

func (a *api) root(ctx context.Context) (service.Meta, error) {
	return a.gate.Root(ctx, bearer(ctx), meta(ctx))
}

// tenantAdmin authorises management of the tenant named in the request.
func (a *api) tenantAdmin(ctx context.Context, tenantID string) (service.Meta, error) {
	return a.gate.TenantAdmin(ctx, bearer(ctx), tenantID, meta(ctx))
}

// clientCredentials is implemented by every request that names the calling
// application in its fields.
type clientCredentials interface {
	GetClientId() string
	GetClientSecret() string
}

// client authenticates the calling application from Basic credentials in the
// metadata or, failing that, from client_id / client_secret in the request.
func (a *api) client(ctx context.Context, req clientCredentials, requireConfidential bool) (*domain.Application, error) {
	id, secret := req.GetClientId(), req.GetClientSecret()
	if u, p, ok := basicAuth(ctx); ok {
		id, secret = u, p
	}
	return a.gate.Client(ctx, id, secret, header(ctx, "origin"), requireConfidential)
}

// oauthClient is client for the OAuth RPCs that give every application that
// cannot be identified the same answer, invalid_client. The gate decides
// which failures those are.
func (a *api) oauthClient(ctx context.Context, req clientCredentials, requireConfidential bool) (*domain.Application, error) {
	id, secret := req.GetClientId(), req.GetClientSecret()
	if u, p, ok := basicAuth(ctx); ok {
		id, secret = u, p
	}
	return a.gate.OAuthClient(ctx, id, secret, header(ctx, "origin"), requireConfidential)
}

// paged is implemented by every list request.
type paged interface {
	GetLimit() int32
	GetOffset() int32
	GetCursor() string
}

// pageOf reads the page of a list request. A limit of 0 selects the default.
func pageOf(req paged) (service.PageRequest, error) {
	p := service.PageRequest{Limit: 20, Offset: int(req.GetOffset()), Cursor: req.GetCursor()}
	if l := req.GetLimit(); l != 0 {
		if l < 1 || l > 100 {
			return p, domain.Invalid("limit", "must be an integer between 1 and 100")
		}
		p.Limit = int(l)
	}
	if p.Offset < 0 {
		return p, domain.Invalid("offset", "must be a non-negative integer")
	}
	// A cursor field that is present but empty is refused, never read as absent.
	if c, ok := req.(interface{ ProtoReflect() protoreflect.Message }); ok {
		m := c.ProtoReflect()
		if f := m.Descriptor().Fields().ByName("cursor"); f != nil && m.Has(f) && p.Cursor == "" {
			return p, domain.Invalid("cursor", "must not be empty")
		}
	}
	return p, nil
}
