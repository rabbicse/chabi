package grpcapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/jwt"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

const (
	redirectURI = "https://app.example.com/callback"
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636 appendix B
)

func challengeFor(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pkceSetup creates a tenant with a confidential application, a public
// single-page application and a registered user. It returns the tenant ID,
// the confidential application and the public application's client ID.
func pkceSetup(t *testing.T) (h *harness, tenantID string, backend client, spa string) {
	h = newHarness(t, nil)
	tenantID, backend = h.tenant("acme")
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{
		TenantId: tenantID, Name: "Acme SPA", Type: "public",
		RedirectUris: []string{redirectURI}, AllowedOrigins: []string{"https://app.example.com"},
	}))(t)
	must(h.auth.Register(h.basic(backend), &chabipb.RegisterRequest{Email: "ada@example.com", Password: password, Name: "Ada"}))(t)
	return h, tenantID, backend, app.GetApplication().GetClientId()
}

// authorizeRequest is an authorization request together with the user's
// credentials.
func authorizeRequest(clientID string) *chabipb.AuthorizeRequest {
	return &chabipb.AuthorizeRequest{
		ClientId: clientID, RedirectUri: redirectURI, ResponseType: "code", State: "xyz-state", Scope: "profile",
		CodeChallenge: challengeFor(verifier), CodeChallengeMethod: "S256",
		Email: "ada@example.com", Password: password,
	}
}

func exchange(clientID, code string) *chabipb.TokenRequest {
	return &chabipb.TokenRequest{GrantType: "authorization_code", ClientId: clientID, Code: code,
		RedirectUri: redirectURI, CodeVerifier: verifier}
}

// signIn obtains an authorization code for ada.
func signIn(t *testing.T, h *harness, clientID string) string {
	t.Helper()
	code := must(h.oauth.Authorize(h.ctx(), authorizeRequest(clientID)))(t).GetCode()
	if code == "" {
		t.Fatal("authorization succeeded without a code")
	}
	return code
}

func TestAuthorizationCodeFlowWithPKCE(t *testing.T) {
	h, tid, _, spa := pkceSetup(t)

	res := must(h.oauth.Authorize(h.ctx("origin", "https://app.example.com"), authorizeRequest(spa)))(t)
	if res.GetCode() == "" || res.GetState() != "xyz-state" || res.GetRedirectUri() != redirectURI ||
		res.GetExpiresIn() != 60 || res.GetIss() != "https://id.test" {
		t.Fatalf("authorization response: %v", res)
	}
	to, err := url.Parse(res.GetRedirectTo())
	if err != nil || !strings.HasPrefix(res.GetRedirectTo(), redirectURI+"?") || to.Query().Get("code") != res.GetCode() ||
		to.Query().Get("state") != "xyz-state" || to.Query().Get("iss") != "https://id.test" {
		t.Fatalf("redirect_to: %q", res.GetRedirectTo())
	}

	tok := must(h.oauth.Token(h.ctx(), exchange(spa, res.GetCode())))(t)
	if tok.GetScope() != "profile" || tok.GetTokens().GetTokenType() != "Bearer" || tok.GetTokens().GetRefreshToken() == "" ||
		tok.GetTokens().GetIdToken() != "" {
		t.Fatalf("token response: %v", tok)
	}
	me := must(h.account.GetMe(h.bearer(tok.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(t)
	if me.GetUser().GetEmail() != "ada@example.com" || me.GetUser().GetTenantId() != tid {
		t.Fatalf("the access token is not ada's: %v", me)
	}

	// The refresh_token grant rotates the token like AuthService.Refresh.
	next := must(h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: spa,
		RefreshToken: tok.GetTokens().GetRefreshToken()}))(t)
	if next.GetTokens().GetSessionId() != tok.GetTokens().GetSessionId() || next.GetTokens().GetRefreshToken() == tok.GetTokens().GetRefreshToken() {
		t.Fatalf("refresh grant: %v", next)
	}
	_, unknown := h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: spa, RefreshToken: "chr_unknown"})
	expect(t, unknown, codes.InvalidArgument, "invalid_grant")

	// The Token RPC gives no hint about why a grant is unusable: a reused
	// refresh token is answered exactly like an unknown one (and still
	// revokes the session), while AuthService.Refresh names the reason.
	_, reused := h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: spa,
		RefreshToken: tok.GetTokens().GetRefreshToken()})
	md := expect(t, reused, codes.InvalidArgument, "invalid_grant")
	if status.Convert(reused).Message() != status.Convert(unknown).Message() || len(md) != 1 || md["request_id"] == "" {
		t.Fatalf("a reused refresh token is distinguishable from an unknown one: %v (%v) vs %v", reused, md, unknown)
	}
	_, err = h.account.GetMe(h.bearer(next.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.auth.Refresh(h.ctx(), &chabipb.RefreshRequest{ClientId: spa, RefreshToken: tok.GetTokens().GetRefreshToken()})
	expect(t, err, codes.Unauthenticated, "refresh_token_reused")
}

func TestPKCEVerifierIsEnforced(t *testing.T) {
	h, _, _, spa := pkceSetup(t)
	for name, v := range map[string]string{
		"wrong":     strings.Repeat("v", 43),
		"missing":   "",
		"too short": "abc",
		"challenge": challengeFor(verifier), // the challenge itself is not the proof
	} {
		t.Run(name, func(t *testing.T) {
			code := signIn(t, h, spa)
			req := exchange(spa, code)
			req.CodeVerifier = v
			_, err := h.oauth.Token(h.ctx(), req)
			expect(t, err, codes.InvalidArgument, "invalid_grant")
			// The code is spent: the right verifier does not get a second try.
			_, err = h.oauth.Token(h.ctx(), exchange(spa, code))
			expect(t, err, codes.InvalidArgument, "invalid_grant")
		})
	}
}

func TestAuthorizationCodeIsSingleUseAndShortLived(t *testing.T) {
	h, _, _, spa := pkceSetup(t)

	code := signIn(t, h, spa)
	tok := must(h.oauth.Token(h.ctx(), exchange(spa, code)))(t).GetTokens()
	must(h.account.GetMe(h.bearer(tok.GetAccessToken()), &chabipb.GetMeRequest{}))(t)
	// Replaying the code fails and revokes the session it opened.
	_, err := h.oauth.Token(h.ctx(), exchange(spa, code))
	expect(t, err, codes.InvalidArgument, "invalid_grant")
	_, err = h.account.GetMe(h.bearer(tok.GetAccessToken()), &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")

	code = signIn(t, h, spa)
	h.env.Clock.Advance(61 * time.Second)
	_, err = h.oauth.Token(h.ctx(), exchange(spa, code))
	expect(t, err, codes.InvalidArgument, "invalid_grant")

	// The redirect URI of the token request must be the one the code was issued for.
	req := exchange(spa, signIn(t, h, spa))
	req.RedirectUri = "https://app.example.com/other"
	_, err = h.oauth.Token(h.ctx(), req)
	expect(t, err, codes.InvalidArgument, "invalid_grant")
	_, err = h.oauth.Token(h.ctx(), exchange(spa, "chc_unknown"))
	expect(t, err, codes.InvalidArgument, "invalid_grant")
}

func TestAuthorizationCodeIsBoundToItsClient(t *testing.T) {
	h, tid, backend, spa := pkceSetup(t)
	other := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "Other SPA", Type: "public",
		RedirectUris: []string{redirectURI}}))(t).GetApplication().GetClientId()

	_, err := h.oauth.Token(h.ctx(), exchange(other, signIn(t, h, spa)))
	expect(t, err, codes.InvalidArgument, "invalid_grant")
	_, err = h.oauth.Token(h.basic(backend), exchange("", signIn(t, h, spa)))
	expect(t, err, codes.InvalidArgument, "invalid_grant")

	// A confidential application must authenticate to redeem its own code.
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: appID(t, h, tid, backend.id),
		RedirectUris: &chabipb.StringList{Values: []string{redirectURI}}}))(t)
	_, err = h.oauth.Token(h.ctx(), exchange(backend.id, signIn(t, h, backend.id)))
	expect(t, err, codes.Unauthenticated, "invalid_client")
	must(h.oauth.Token(h.basic(backend), exchange("", signIn(t, h, backend.id))))(t)
}

// appID looks up an application's id by its client_id.
func appID(t *testing.T, h *harness, tenantID, clientID string) string {
	t.Helper()
	for _, a := range must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tenantID, Limit: 100}))(t).GetApplications() {
		if a.GetClientId() == clientID {
			return a.GetId()
		}
	}
	t.Fatalf("no application with client_id %s", clientID)
	return ""
}

func TestAuthorizeRequestValidation(t *testing.T) {
	h, tid, _, spa := pkceSetup(t)
	cases := []struct {
		name   string
		change func(*chabipb.AuthorizeRequest)
		code   codes.Code
		reason string
	}{
		{"unknown client", func(r *chabipb.AuthorizeRequest) { r.ClientId = "app_unknown" }, codes.InvalidArgument, "invalid_client"},
		{"no client", func(r *chabipb.AuthorizeRequest) { r.ClientId = "" }, codes.InvalidArgument, "invalid_client"},
		{"unregistered redirect", func(r *chabipb.AuthorizeRequest) { r.RedirectUri = "https://evil.example/cb" }, codes.InvalidArgument, "invalid_redirect_uri"},
		{"redirect prefix", func(r *chabipb.AuthorizeRequest) { r.RedirectUri = redirectURI + "/more" }, codes.InvalidArgument, "invalid_redirect_uri"},
		{"implicit flow", func(r *chabipb.AuthorizeRequest) { r.ResponseType = "token" }, codes.InvalidArgument, "unsupported_response_type"},
		{"no challenge", func(r *chabipb.AuthorizeRequest) { r.CodeChallenge = "" }, codes.InvalidArgument, "invalid_request"},
		{"plain method", func(r *chabipb.AuthorizeRequest) { r.CodeChallengeMethod = "plain" }, codes.InvalidArgument, "invalid_request"},
		{"malformed challenge", func(r *chabipb.AuthorizeRequest) { r.CodeChallenge = "short" }, codes.InvalidArgument, "invalid_request"},
		{"oversized state", func(r *chabipb.AuthorizeRequest) { r.State = strings.Repeat("s", 513) }, codes.InvalidArgument, "invalid_request"},
		{"prompt none", func(r *chabipb.AuthorizeRequest) { r.Prompt = "none" }, codes.InvalidArgument, "login_required"},
		{"prompt consent", func(r *chabipb.AuthorizeRequest) { r.Prompt = "consent" }, codes.InvalidArgument, "consent_required"},
		{"negative max_age", func(r *chabipb.AuthorizeRequest) { r.MaxAge = new(int64); *r.MaxAge = -1 }, codes.InvalidArgument, "invalid_request"},
		{"wrong password", func(r *chabipb.AuthorizeRequest) { r.Password = "not the password" }, codes.Unauthenticated, "invalid_credentials"},
		{"unknown user", func(r *chabipb.AuthorizeRequest) { r.Email = "nobody@example.com" }, codes.Unauthenticated, "invalid_credentials"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := authorizeRequest(spa)
			tc.change(req)
			res, err := h.oauth.Authorize(h.ctx(), req)
			expect(t, err, tc.code, tc.reason)
			if res.GetCode() != "" {
				t.Fatal("a code was issued for a refused request")
			}
		})
	}

	// response_type defaults to "code". A max_age of 0 is allowed.
	req := authorizeRequest(spa)
	req.ResponseType, req.Prompt, req.MaxAge = "", "login", new(int64)
	must(h.oauth.Authorize(h.ctx(), req))(t)

	// A page on another site cannot use a visitor's browser to try passwords.
	_, err := h.oauth.Authorize(h.ctx("origin", "https://evil.example"), authorizeRequest(spa))
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")

	// A disabled application cannot start the flow.
	disabled := "disabled"
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: appID(t, h, tid, spa), Status: &disabled}))(t)
	_, err = h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
	expect(t, err, codes.InvalidArgument, "invalid_client")
}

func TestClientCredentialsGrant(t *testing.T) {
	h, _, backend, spa := pkceSetup(t)
	grant := &chabipb.TokenRequest{GrantType: "client_credentials"}

	tok := must(h.oauth.Token(h.basic(backend), grant))(t).GetTokens()
	if tok.GetTokenType() != "Bearer" || tok.GetAccessToken() == "" || tok.GetRefreshToken() != "" || tok.GetSessionId() != "" {
		t.Fatalf("token response: %v", tok)
	}
	must(h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "client_credentials", ClientId: backend.id, ClientSecret: backend.secret}))(t)
	if in := must(h.auth.Introspect(h.basic(backend), &chabipb.IntrospectRequest{Token: tok.GetAccessToken()}))(t); !in.GetActive() ||
		in.GetSubject() != backend.id || in.GetSessionId() != "" {
		t.Fatalf("introspecting an application token: %v", in)
	}
	// An application token has no user behind it.
	_, err := h.account.GetMe(h.bearer(tok.GetAccessToken()), &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")

	for name, tc := range map[string]struct {
		req    *chabipb.TokenRequest
		code   codes.Code
		reason string
	}{
		"bad secret":     {&chabipb.TokenRequest{GrantType: "client_credentials", ClientId: backend.id, ClientSecret: "nope"}, codes.Unauthenticated, "invalid_client"},
		"public client":  {&chabipb.TokenRequest{GrantType: "client_credentials", ClientId: spa}, codes.Unauthenticated, "invalid_client"},
		"no client":      {grant, codes.Unauthenticated, "invalid_client"},
		"password grant": {&chabipb.TokenRequest{GrantType: "password", ClientId: backend.id, ClientSecret: backend.secret}, codes.InvalidArgument, "unsupported_grant_type"},
		"no grant type":  {&chabipb.TokenRequest{ClientId: backend.id, ClientSecret: backend.secret}, codes.InvalidArgument, "unsupported_grant_type"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.oauth.Token(h.ctx(), tc.req)
			expect(t, err, tc.code, tc.reason)
		})
	}
}

func TestOpenIDConnect(t *testing.T) {
	h, _, _, spa := pkceSetup(t)
	req := authorizeRequest(spa)
	req.Scope, req.Nonce = "openid email profile", "n-0S6_WzA2Mj"
	tok := must(h.oauth.Token(h.ctx(), exchange(spa, must(h.oauth.Authorize(h.ctx(), req))(t).GetCode())))(t).GetTokens()
	if tok.GetIdToken() == "" {
		t.Fatalf("token response without id_token: %v", tok)
	}
	id, err := jwt.Verify(tok.GetIdToken(), h.env.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: spa, Now: h.env.Clock.Now})
	if err != nil {
		t.Fatalf("ID token does not verify: %v", err)
	}
	if id.Nonce != "n-0S6_WzA2Mj" || id.Email != "ada@example.com" || id.TokenUse != "id" || id.Subject == "" {
		t.Fatalf("ID token claims: %+v", id)
	}

	// An ID token is not an API credential, on any service.
	idToken := h.bearer(tok.GetIdToken())
	_, err = h.account.GetMe(idToken, &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.oauth.UserInfo(idToken, &chabipb.UserInfoRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.auth.Logout(idToken, &chabipb.LogoutRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	_, err = h.users.ListUsers(idToken, &chabipb.ListUsersRequest{TenantId: id.TenantID})
	expect(t, err, codes.Unauthenticated, "invalid_token")

	info := must(h.oauth.UserInfo(h.bearer(tok.GetAccessToken()), &chabipb.UserInfoRequest{}))(t)
	want := &chabipb.UserInfoResponse{Subject: id.Subject, Email: "ada@example.com", Name: "Ada"}
	if !proto.Equal(info, want) {
		t.Fatalf("userinfo: got %v, want %v", info, want)
	}
	_, err = h.oauth.UserInfo(h.ctx(), &chabipb.UserInfoRequest{})
	expect(t, err, codes.Unauthenticated, "unauthenticated")

	// No openid scope, no ID token.
	if tok := must(h.oauth.Token(h.ctx(), exchange(spa, signIn(t, h, spa))))(t).GetTokens(); tok.GetIdToken() != "" {
		t.Fatal("ID token issued without the openid scope")
	}
}

// Revoke ends the session behind a refresh token or an access token of the
// calling application, with the error codes REST and GraphQL give.
func TestRevoke(t *testing.T) {
	h, _, backend, spa := pkceSetup(t)
	signInBackend := func() *chabipb.Tokens {
		t.Helper()
		return must(h.auth.Login(h.basic(backend), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t).GetTokens()
	}
	me := func(access string) error {
		_, err := h.account.GetMe(h.bearer(access), &chabipb.GetMeRequest{})
		return err
	}
	// Every token this test sends to Revoke, for the log check at the end.
	var sent []string
	revoke := func(ctx context.Context, req *chabipb.RevokeRequest) (*chabipb.RevokeResponse, error) {
		if token := req.GetToken(); token != "" {
			sent = append(sent, token)
		}
		return h.oauth.Revoke(ctx, req)
	}
	revoked := func(ctx context.Context, req *chabipb.RevokeRequest) {
		t.Helper()
		if res := must(revoke(ctx, req))(t); !proto.Equal(res, &chabipb.RevokeResponse{}) {
			t.Fatalf("revoke answered %v, want an empty message", res)
		}
	}
	ended := func(tok *chabipb.Tokens) {
		t.Helper()
		_, err := h.auth.Refresh(h.basic(backend), &chabipb.RefreshRequest{RefreshToken: tok.GetRefreshToken()})
		expect(t, err, codes.Unauthenticated, "invalid_refresh_token")
		expect(t, me(tok.GetAccessToken()), codes.Unauthenticated, "invalid_token")
	}

	// By refresh token, by access token, and with a hint that means nothing.
	tok := signInBackend()
	if err := me(tok.GetAccessToken()); err != nil {
		t.Fatal(err)
	}
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: tok.GetRefreshToken()})
	ended(tok)

	tok = signInBackend()
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: tok.GetAccessToken()})
	ended(tok)

	tok = signInBackend()
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: tok.GetRefreshToken(), TokenTypeHint: "banana"})
	ended(tok)

	// The hint only orders the lookup: a wrong one changes nothing. Here the
	// credentials travel in the request, not in the metadata.
	tok = signInBackend()
	revoked(h.ctx(), &chabipb.RevokeRequest{ClientId: backend.id, ClientSecret: backend.secret,
		Token: tok.GetRefreshToken(), TokenTypeHint: "access_token"})
	ended(tok)

	// An unknown token is answered like a revoked one.
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: "chr_never-issued"})
	_, err := revoke(h.basic(backend), &chabipb.RevokeRequest{})
	expect(t, err, codes.InvalidArgument, "invalid_request")

	// A public application revokes its own tokens, identified by its client
	// ID alone, from an allowed origin or from no browser at all.
	spaTok := must(h.oauth.Token(h.ctx(), exchange(spa, signIn(t, h, spa))))(t).GetTokens()

	// Every application that cannot be identified gets the same answer, and
	// nothing is revoked for it.
	rt := spaTok.GetRefreshToken()
	message := ""
	for _, tc := range []struct {
		name string
		ctx  context.Context
		req  *chabipb.RevokeRequest
	}{
		{"no client", h.ctx(), &chabipb.RevokeRequest{Token: rt}},
		{"unknown client", h.ctx(), &chabipb.RevokeRequest{Token: rt, ClientId: "chc_unknown"}},
		{"wrong secret", h.ctx(), &chabipb.RevokeRequest{Token: rt, ClientId: backend.id, ClientSecret: "wrong"}},
		// Basic credentials win over the request fields, as everywhere else.
		{"wrong secret in Basic", h.basic(client{backend.id, "wrong"}), &chabipb.RevokeRequest{Token: rt, ClientId: backend.id, ClientSecret: backend.secret}},
		{"no secret", h.ctx(), &chabipb.RevokeRequest{Token: rt, ClientId: backend.id}},
		{"disallowed origin", h.ctx("origin", "https://evil.example"), &chabipb.RevokeRequest{Token: rt, ClientId: spa}},
		// The client is identified before the request is looked at.
		{"no client and no token", h.ctx(), &chabipb.RevokeRequest{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := revoke(tc.ctx, tc.req)
			md := expect(t, err, codes.Unauthenticated, "invalid_client")
			if res != nil || len(md) != 1 || md["request_id"] == "" {
				t.Fatalf("got %v with %v", res, md)
			}
			if message == "" {
				message = status.Convert(err).Message()
			}
			if got := status.Convert(err).Message(); got != message || got != "client authentication failed" {
				t.Fatalf("the message says which check refused: %q", got)
			}
		})
	}
	// A token of another application is not revoked, whoever asks.
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: rt})
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: spaTok.GetAccessToken()})
	revoked(h.basic(backend), &chabipb.RevokeRequest{Token: spaTok.GetAccessToken(), TokenTypeHint: "access_token"})
	if err := me(spaTok.GetAccessToken()); err != nil {
		t.Fatalf("another application ended the session: %v", err)
	}

	revoked(h.ctx("origin", "https://app.example.com"), &chabipb.RevokeRequest{Token: rt, ClientId: spa})
	expect(t, me(spaTok.GetAccessToken()), codes.Unauthenticated, "invalid_token")
	_, err = h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: spa, RefreshToken: rt})
	expect(t, err, codes.InvalidArgument, "invalid_grant")

	// A client-credentials token has no session to end. Only its own
	// application is told so.
	cc := must(h.oauth.Token(h.basic(backend), &chabipb.TokenRequest{GrantType: "client_credentials"}))(t).GetTokens().GetAccessToken()
	_, err = revoke(h.basic(backend), &chabipb.RevokeRequest{Token: cc})
	expect(t, err, codes.InvalidArgument, "unsupported_token_type")
	revoked(h.ctx(), &chabipb.RevokeRequest{Token: cc, ClientId: spa})

	// The log does not carry a token: none that was sent to Revoke, and
	// not the other token of the last session revoked above.
	if len(sent) < 10 {
		t.Fatalf("only %d tokens were collected; the log check would prove little", len(sent))
	}
	logs := h.logs.String()
	for _, token := range append(sent, tok.GetRefreshToken(), tok.GetAccessToken(), rt, spaTok.GetAccessToken(), cc) {
		if strings.Contains(logs, token) {
			t.Fatal("a token was logged")
		}
	}
}
