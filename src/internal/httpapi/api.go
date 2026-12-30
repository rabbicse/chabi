// Package httpapi exposes the service over a versioned REST API using only
// net/http. It contains no business rules.
package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

type Config struct {
	// AdminKey is the root management credential. Empty disables root access.
	AdminKey           string
	TrustProxyHeaders  bool
	CORSAllowedOrigins []string
	Limiter            access.Limiter
	MetricsEnabled     bool
	// ExtraMetrics writes more metrics, in the Prometheus text format, after
	// the API's own. It may be nil.
	ExtraMetrics func(io.Writer)
	HSTS         bool
	Version      string
	OpenAPI      []byte
	// LegacyClientID, when set, enables the tutorial-compatibility API. It
	// names the application whose tenant legacy registrations and logins use.
	LegacyClientID string
	// LegacySunset, when not zero, is sent as the compatibility API's Sunset
	// date (RFC 8594).
	LegacySunset time.Time
}

type API struct {
	svc      *service.Service
	gate     *access.Gate
	cfg      Config
	log      *slog.Logger
	mux      *http.ServeMux
	metrics  *metrics
	origins  originCache
	patterns []string
}

// Gate is the caller identification shared with the other transports.
func (a *API) Gate() *access.Gate { return a.gate }

// Mount serves h for a ServeMux pattern ("POST /graphql") behind the same
// middleware as the REST routes: request ID, security headers, CORS, panic
// recovery, metrics and access logging. It must be called before the server
// starts. Handlers that take credentials call Gate().Throttle themselves.
func (a *API) Mount(pattern string, h http.Handler) {
	a.patterns = append(a.patterns, pattern)
	a.mux.Handle(pattern, h)
}

// RequestMeta describes the caller of a request that came through the API's
// middleware: resolved client address, user agent, request ID and DPoP proof. It
// never carries the REST conditional or idempotency headers: other transports
// take those as arguments.
func RequestMeta(r *http.Request) service.Meta { return callerMeta(r) }

// BearerToken extracts the credential of a request sent under the Bearer or DPoP
// scheme, or "". Which scheme it was is in RequestMeta.
func BearerToken(r *http.Request) string { return bearer(r) }

// Routes lists every registered "METHOD /path" pattern.
func (a *API) Routes() []string { return append([]string{}, a.patterns...) }

type handlerFunc func(w http.ResponseWriter, r *http.Request) error

func New(svc *service.Service, cfg Config, log *slog.Logger) *API {
	a := &API{svc: svc, gate: access.New(svc, cfg.AdminKey, cfg.Limiter), cfg: cfg, log: log, mux: http.NewServeMux(), metrics: newMetrics()}
	a.origins.static = map[string]bool{}
	for _, o := range cfg.CORSAllowedOrigins {
		a.origins.static[o] = true
	}
	a.routes()
	return a
}

func (a *API) handle(pattern string, fn handlerFunc) {
	a.patterns = append(a.patterns, pattern)
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			a.respondError(w, r, err)
		}
	})
}

func (a *API) routes() {
	// Operations
	a.handle("GET /livez", a.livez)
	a.handle("GET /readyz", a.readyz)
	a.handle("GET /healthz", a.readyz)
	if a.cfg.MetricsEnabled {
		a.handle("GET /metrics", func(w http.ResponseWriter, _ *http.Request) error {
			a.metrics.write(w)
			if a.cfg.ExtraMetrics != nil {
				a.cfg.ExtraMetrics(w)
			}
			return nil
		})
	}
	a.handle("GET /.well-known/jwks.json", a.jwks)
	a.handle("GET /api/v1/openapi.yaml", a.openapi)

	// Authentication (identified by application credentials)
	a.handle("POST /api/v1/auth/register", a.register)
	a.handle("POST /api/v1/auth/login", a.login)
	a.handle("POST /api/v1/auth/login/mfa", a.loginMFA)
	// Enrolment at sign-in, for a tenant whose policy requires MFA.
	a.handle("POST /api/v1/auth/login/mfa/enroll", a.beginMFAEnrollment)
	// Security keys (WebAuthn): not_found while no verifier is wired.
	a.handle("POST /api/v1/auth/login/mfa/webauthn", a.beginKeyLogin)
	// Passkeys (new, not independently reviewed): not_found unless CHABI_PASSKEYS is set.
	a.handle("POST /api/v1/auth/passkey/start", a.passkeyLoginStart)
	a.handle("POST /api/v1/auth/passkey/finish", a.passkeyLoginFinish)
	a.handle("POST /api/v1/auth/refresh", a.refresh)
	a.handle("POST /api/v1/auth/logout", a.logout)
	a.handle("POST /api/v1/auth/introspect", a.introspect)
	a.handle("POST /api/v1/auth/email-verification/request", a.requestEmailVerification)
	a.handle("POST /api/v1/auth/email-verification/confirm", a.confirmEmail)
	a.handle("POST /api/v1/auth/password/forgot", a.forgotPassword)
	a.handle("POST /api/v1/auth/password/reset", a.resetPassword)
	// Custom user fields (new, not independently reviewed): what a sign-up form asks for.
	a.handle("GET /api/v1/auth/sign-up-fields", a.signUpFields)
	// OPAQUE (RFC 9807; experimental): not_found while CHABI_OPAQUE_KEY is unset.
	a.handle("POST /api/v1/auth/opaque/login/start", a.opaqueLoginStart)
	a.handle("POST /api/v1/auth/opaque/login/finish", a.opaqueLoginFinish)
	a.handle("POST /api/v1/auth/opaque/register/start", a.opaqueSignUpStart)
	a.handle("POST /api/v1/auth/opaque/register/finish", a.opaqueSignUpFinish)
	a.handle("POST /api/v1/auth/opaque/reset/start", a.opaqueResetStart)
	a.handle("POST /api/v1/auth/opaque/reset/finish", a.opaqueResetFinish)
	// Invitations (new, not independently reviewed). They work while sign-up is
	// closed. The OPAQUE pair is not_found while CHABI_OPAQUE_KEY is unset.
	a.handle("POST /api/v1/auth/invitations/inspect", a.inspectInvitation)
	a.handle("POST /api/v1/auth/invitations/accept", a.acceptInvitation)
	a.handle("POST /api/v1/auth/opaque/invitation/start", a.opaqueInvitationStart)
	a.handle("POST /api/v1/auth/opaque/invitation/finish", a.opaqueInvitationFinish)
	// Social sign-in (Google, GitHub, generic OpenID Connect providers):
	// not_found while CHABI_SOCIAL_KEY is unset.
	a.handle("POST /api/v1/auth/external/{provider}/start", a.startExternal)
	a.handle("POST /api/v1/auth/external/{provider}/finish", a.finishExternal)
	a.handle("POST /api/v1/oauth/authorize", a.authorize)
	a.handle("POST /api/v1/oauth/token", a.oauthToken)
	a.handle("POST /api/v1/oauth/revoke", a.oauthRevoke)
	a.handle("POST /api/v1/oauth/introspect", a.oauthIntrospect)
	// Single sign-on: not ready to use, not independently reviewed.
	a.handle("POST /api/v1/sso/authorize", a.ssoAuthorize)
	a.handle("POST /api/v1/sso/logout", a.ssoLogout)
	a.handle("GET /api/v1/oauth/userinfo", a.userinfo)
	a.handle("GET /.well-known/oauth-authorization-server", a.oauthMetadata)
	a.handle("GET /.well-known/openid-configuration", a.oidcDiscovery)

	if a.cfg.LegacyClientID != "" {
		a.legacyRoutes()
	}

	// Self-service (bearer access token)
	a.handle("GET /api/v1/users/me", a.me)
	a.handle("PATCH /api/v1/users/me", a.updateMe)
	a.handle("POST /api/v1/users/me/password", a.changePassword)
	a.handle("POST /api/v1/users/me/opaque/start", a.opaqueSwitchStart)
	a.handle("POST /api/v1/users/me/opaque/finish", a.opaqueSwitchFinish)
	a.handle("GET /api/v1/users/me/mfa", a.mfaStatus)
	a.handle("POST /api/v1/users/me/mfa/totp", a.beginTOTP)
	a.handle("POST /api/v1/users/me/mfa/totp/confirm", a.confirmTOTP)
	a.handle("POST /api/v1/users/me/mfa/recovery-codes", a.regenerateRecoveryCodes)
	a.handle("POST /api/v1/users/me/mfa/disable", a.disableMFA)
	a.handle("POST /api/v1/users/me/mfa/webauthn", a.beginKey)
	a.handle("POST /api/v1/users/me/mfa/webauthn/confirm", a.confirmKey)
	a.handle("GET /api/v1/users/me/mfa/webauthn", a.listKeys)
	a.handle("POST /api/v1/users/me/mfa/webauthn/{id}/remove", a.removeKey)
	a.handle("POST /api/v1/users/me/passkeys", a.beginPasskey)
	a.handle("POST /api/v1/users/me/passkeys/confirm", a.confirmPasskey)
	a.handle("GET /api/v1/users/me/passkeys", a.listPasskeys)
	a.handle("POST /api/v1/users/me/passkeys/{id}/remove", a.removePasskey)
	a.handle("GET /api/v1/users/me/external-identities", a.listExternalIdentities)
	a.handle("POST /api/v1/users/me/external-identities/{provider}/start", a.startExternalLink)
	a.handle("POST /api/v1/users/me/external-identities/{provider}/finish", a.finishExternalLink)
	a.handle("POST /api/v1/users/me/external-identities/{id}/remove", a.removeExternalIdentity)
	a.handle("GET /api/v1/users/me/sessions", a.mySessions)
	a.handle("DELETE /api/v1/users/me/sessions/{session_id}", a.revokeMySession)
	a.handle("GET /api/v1/users/me/devices", a.myDevices)
	a.handle("PATCH /api/v1/users/me/devices/{device_id}", a.renameMyDevice)
	a.handle("DELETE /api/v1/users/me/devices/{device_id}", a.removeMyDevice)
	a.handle("POST /api/v1/users/me/devices/forget-remembered", a.forgetRememberedDevices)

	// Management (root admin key, or a tenant administrator's access token)
	a.handle("POST /api/v1/tenants", a.createTenant)
	a.handle("GET /api/v1/tenants", a.listTenants)
	a.handle("GET /api/v1/tenants/{tenant_id}", a.getTenant)
	a.handle("PATCH /api/v1/tenants/{tenant_id}", a.updateTenant)
	a.handle("PUT /api/v1/tenants/{tenant_id}/sso-application", a.setTenantSSOApplication)
	// The policy, unlike the tenant itself, is the tenant administrators' too.
	a.handle("GET /api/v1/tenants/{tenant_id}/policy", a.getTenantPolicy)
	a.handle("PATCH /api/v1/tenants/{tenant_id}/policy", a.updateTenantPolicy)

	const t = "/api/v1/tenants/{tenant_id}"
	a.handle("POST "+t+"/applications", a.createApplication)
	a.handle("GET "+t+"/applications", a.listApplications)
	a.handle("GET "+t+"/applications/{id}", a.getApplication)
	a.handle("PATCH "+t+"/applications/{id}", a.updateApplication)
	a.handle("DELETE "+t+"/applications/{id}", a.deleteApplication)
	a.handle("POST "+t+"/applications/{id}/rotate-secret", a.rotateSecret)
	a.handle("PUT "+t+"/applications/{id}/sso", a.setApplicationSSO)
	a.handle("GET "+t+"/applications/{id}/roles", a.listApplicationRoles)
	a.handle("GET "+t+"/applications/{id}/effective-permissions", a.listApplicationEffectivePermissions)
	a.handle("PUT "+t+"/applications/{id}/roles/{role_id}", a.assignApplicationRole)
	a.handle("DELETE "+t+"/applications/{id}/roles/{role_id}", a.unassignApplicationRole)

	a.handle("POST "+t+"/users", a.createUser)
	a.handle("GET "+t+"/users", a.listUsers)
	a.handle("GET "+t+"/users/{id}", a.getUser)
	a.handle("PATCH "+t+"/users/{id}", a.updateUser)
	a.handle("DELETE "+t+"/users/{id}", a.deleteUser)
	a.handle("POST "+t+"/users/{id}/unlock", a.unlockUser)
	a.handle("DELETE "+t+"/users/{id}/mfa", a.resetUserMFA)
	a.handle("DELETE "+t+"/users/{id}/sso-sessions", a.endUserSSO)
	a.handle("GET "+t+"/users/{id}/devices", a.listUserDevices)
	a.handle("DELETE "+t+"/users/{id}/devices/{device_id}", a.removeUserDevice)
	a.handle("GET "+t+"/users/{id}/passkeys", a.listUserPasskeys)
	a.handle("DELETE "+t+"/users/{id}/passkeys/{passkey_id}", a.removeUserPasskey)
	a.handle("GET "+t+"/users/{id}/roles", a.listUserRoles)
	a.handle("GET "+t+"/users/{id}/effective-permissions", a.listEffectivePermissions)
	a.handle("PUT "+t+"/users/{id}/roles/{role_id}", a.assignRole)
	a.handle("DELETE "+t+"/users/{id}/roles/{role_id}", a.unassignRole)

	a.handle("POST "+t+"/permissions", a.createPermission)
	a.handle("GET "+t+"/permissions", a.listPermissions)
	a.handle("DELETE "+t+"/permissions/{id}", a.deletePermission)

	a.handle("POST "+t+"/roles", a.createRole)
	a.handle("GET "+t+"/roles", a.listRoles)
	a.handle("GET "+t+"/roles/{id}", a.getRole)
	a.handle("PATCH "+t+"/roles/{id}", a.updateRole)
	a.handle("DELETE "+t+"/roles/{id}", a.deleteRole)
	a.handle("PUT "+t+"/roles/{id}/permissions", a.setRolePermissions)

	// Groups (new, not independently reviewed).
	a.handle("POST "+t+"/groups", a.createGroup)
	a.handle("GET "+t+"/groups", a.listGroups)
	a.handle("GET "+t+"/groups/{id}", a.getGroup)
	a.handle("PATCH "+t+"/groups/{id}", a.updateGroup)
	a.handle("DELETE "+t+"/groups/{id}", a.deleteGroup)
	a.handle("GET "+t+"/groups/{id}/roles", a.listGroupRoles)
	a.handle("PUT "+t+"/groups/{id}/roles/{role_id}", a.assignGroupRole)
	a.handle("DELETE "+t+"/groups/{id}/roles/{role_id}", a.unassignGroupRole)
	a.handle("GET "+t+"/groups/{id}/members", a.listGroupMembers)
	a.handle("PUT "+t+"/groups/{id}/members/{user_id}", a.addGroupMember)
	a.handle("DELETE "+t+"/groups/{id}/members/{user_id}", a.removeGroupMember)
	a.handle("GET "+t+"/users/{id}/groups", a.listUserGroups)

	// Custom user fields (new, not independently reviewed).
	a.handle("POST "+t+"/user-fields", a.createUserField)
	a.handle("GET "+t+"/user-fields", a.listUserFields)
	a.handle("GET "+t+"/user-fields/{id}", a.getUserField)
	a.handle("PATCH "+t+"/user-fields/{id}", a.updateUserField)
	a.handle("DELETE "+t+"/user-fields/{id}", a.deleteUserField)

	// Invitations (new, not independently reviewed).
	a.handle("POST "+t+"/invitations", a.createInvitation)
	a.handle("GET "+t+"/invitations", a.listInvitations)
	a.handle("GET "+t+"/invitations/{id}", a.getInvitation)
	a.handle("POST "+t+"/invitations/{id}/resend", a.resendInvitation)
	a.handle("DELETE "+t+"/invitations/{id}", a.revokeInvitation)

	a.handle("GET "+t+"/sessions", a.listSessions)
	a.handle("DELETE "+t+"/sessions/{id}", a.revokeSession)
	a.handle("GET "+t+"/audit-events", a.listAuditEvents)
	a.handle("GET "+t+"/audit-events/export", a.exportAuditEvents)

	a.handle("PUT "+t+"/identity-providers/{provider}", a.setIdentityProvider)
	a.handle("GET "+t+"/identity-providers", a.listIdentityProviders)
	a.handle("DELETE "+t+"/identity-providers/{provider}", a.deleteIdentityProvider)

	// Webhooks (new, not independently reviewed): webhooks_unavailable while
	// CHABI_WEBHOOK_KEY is unset. The server-wide ones need the root key.
	a.webhookRoutes(t + "/webhooks")
	a.webhookRoutes(serverWebhooks)
}

// ---- operations ----

func (a *API) livez(w http.ResponseWriter, _ *http.Request) error {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (a *API) readyz(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.svc.Store().Ping(ctx); err != nil {
		a.log.Error("readiness check failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "database": "down"})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "up", "version": a.cfg.Version})
	return nil
}

func (a *API) jwks(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, a.svc.Keys().JWKS())
	return nil
}

func (a *API) openapi(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	_, _ = w.Write(a.cfg.OpenAPI)
	return nil
}

// ---- caller identification ----

func bearer(r *http.Request) string {
	token, _ := access.Credential(r.Header.Get("Authorization"))
	return token
}

// principal authenticates the caller of a self-service or management endpoint.
func (a *API) principal(r *http.Request) (*service.Principal, service.Meta, error) {
	return a.gate.Principal(r.Context(), bearer(r), metaFrom(r))
}

// user requires an end-user access token (the root key has no user identity).
func (a *API) user(r *http.Request) (*service.Principal, service.Meta, error) {
	return a.gate.User(r.Context(), bearer(r), metaFrom(r))
}

func (a *API) root(r *http.Request) (service.Meta, error) {
	return a.gate.Root(r.Context(), bearer(r), metaFrom(r))
}

// tenantAdmin authorises management of the tenant named in the path.
func (a *API) tenantAdmin(r *http.Request) (string, service.Meta, error) {
	tenantID := r.PathValue("tenant_id")
	m, err := a.gate.TenantAdmin(r.Context(), bearer(r), tenantID, metaFrom(r))
	return tenantID, m, err
}

// client authenticates the calling application from HTTP Basic credentials
// or, failing that, from client_id / client_secret in the request body.
func (a *API) client(r *http.Request, bodyID, bodySecret string, requireConfidential bool) (*domain.Application, error) {
	id, secret := bodyID, bodySecret
	if u, p, ok := r.BasicAuth(); ok {
		id, secret = u, p
	}
	return a.gate.Client(r.Context(), id, secret, r.Header.Get("Origin"), requireConfidential)
}
