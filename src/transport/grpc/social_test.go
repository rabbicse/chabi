package grpcapi_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

const (
	socialCallback = "https://app.example.com/social"
	spaOrigin      = "https://app.example.com"
)

var (
	googleGrace = socialtest.GoogleUser{Sub: "g-grace", Email: "grace@example.com", Name: "Grace", EmailVerified: true}
	googleAda   = socialtest.GoogleUser{Sub: "g-ada", Email: "ada@example.com", Name: "Ada", EmailVerified: true}
	githubAda   = socialtest.GitHubUser{ID: 12345, Login: "ada",
		Emails: []socialtest.GitHubEmail{{Email: "ada@example.com", Primary: true, Verified: true}}}
)

var socialKeyBytes = []byte(strings.Repeat("s", 32))

// withSocialKey turns social sign-in on in a setup, next to whatever it
// already configures.
func withSocialKey(mod func(*setup)) func(*setup) {
	return func(s *setup) {
		if mod != nil {
			mod(s)
		}
		prev := s.service
		s.service = func(o *service.Options) {
			if prev != nil {
				prev(o)
			}
			o.SocialKey = socialKeyBytes
		}
	}
}

// socialHarness is a server with social sign-in on (or off), a fake Google
// and GitHub, and ada, a signed-in user with a password.
type socialHarness struct {
	*harness
	fake     *socialtest.Fake
	tenantID string
	client   client
	spa      string
	adaID    string
	access   string
	seen     []string             // values that must never reach the log
	oidc     *socialtest.OIDCFake // of newGenericHarness only
}

// checkSecrets wants none of secrets in an answer, and neither them nor what
// the harness has seen in the log.
func (h *socialHarness) checkSecrets(secrets ...string) {
	h.t.Helper()
	answers, logs := h.answers.String(), h.logs.String()
	if !strings.Contains(answers, "client_secret_set:true") || !strings.Contains(logs, "SetIdentityProvider") {
		h.t.Fatal("the answers or the log were not captured")
	}
	for _, s := range secrets {
		if s == "" || strings.Contains(answers, s) {
			h.t.Errorf("an answer contains a secret value (or it is empty) %q", s[:min(len(s), 8)]+"...")
		}
	}
	for _, s := range append(secrets, h.seen...) {
		if s != "" && strings.Contains(logs, s) {
			h.t.Errorf("the log contains a secret value %q", s[:min(len(s), 8)]+"...")
		}
	}
}

func newSocialHarness(t *testing.T, on bool, limiter *ratelimit.Limiter) *socialHarness {
	t.Helper()
	fake := socialtest.New(t)
	return socialHarnessOn(t, fake, func(o *service.Options) {
		if on {
			o.SocialKey, o.Social = socialKeyBytes, fake.Client(5*time.Second)
		}
	}, limiter)
}

// newGenericHarness is newSocialHarness with social sign-in on, a fake generic
// provider, and generic providers on or off.
func newGenericHarness(t *testing.T, on bool) *socialHarness {
	t.Helper()
	fake, oidc := socialtest.New(t), socialtest.NewOIDC(t)
	h := socialHarnessOn(t, fake, func(o *service.Options) {
		o.SocialKey, o.SocialOIDC, o.Social = socialKeyBytes, on, fake.ClientWith(oidc, 5*time.Second)
	}, nil)
	h.oidc, oidc.Now = oidc, h.env.Clock.Now
	return h
}

func socialHarnessOn(t *testing.T, fake *socialtest.Fake, opt func(*service.Options), limiter *ratelimit.Limiter) *socialHarness {
	t.Helper()
	h := newHarness(t, func(s *setup) { s.limiter, s.service = limiter, opt })
	fake.Now = h.env.Clock.Now
	s := &socialHarness{harness: h, fake: fake}
	s.tenantID, s.client = h.tenant("acme")
	// The callbacks are registered next to the usual one, on both applications.
	uris := []string{redirectURI, socialCallback}
	list := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: s.tenantID}))(t)
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: s.tenantID, Id: list.GetApplications()[0].GetId(),
		RedirectUris: &chabipb.StringList{Values: uris}}))(t)
	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: s.tenantID, Name: "Acme SPA", Type: "public",
		RedirectUris: uris, AllowedOrigins: []string{spaOrigin}}))(t)
	s.spa = spa.GetApplication().GetClientId()
	var tok *chabipb.Tokens
	s.adaID, tok = h.user(s.client, "ada@example.com")
	s.access = tok.GetAccessToken()
	return s
}

// configure sets up a provider with the fake's secret.
func (h *socialHarness) configure(provider string, allowSignUp bool) *chabipb.IdentityProvider {
	h.t.Helper()
	h.seen = append(h.seen, socialtest.DefaultClientSecret)
	id, secret, on := "cid-"+provider, socialtest.DefaultClientSecret, true
	res := must(h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: provider,
		ClientId: &id, ClientSecret: &secret, Enabled: &on, AllowSignUp: &allowSignUp}))(h.t)
	return res.GetIdentityProvider()
}

type start struct{ url, state string }

func (h *socialHarness) parseStart(url, state string, expires int64) start {
	h.t.Helper()
	if url == "" || !strings.HasPrefix(state, "chx_") || expires != 600 {
		h.t.Fatalf("not a start: %q %q %d", url, state, expires)
	}
	h.seen = append(h.seen, state)
	return start{url, state}
}

func (h *socialHarness) startSignIn(provider string) start {
	h.t.Helper()
	r := must(h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: provider, RedirectUri: socialCallback}))(h.t)
	return h.parseStart(r.GetAuthorizationUrl(), r.GetState(), r.GetExpiresIn())
}

func (h *socialHarness) consent(st start, user any) string {
	h.t.Helper()
	var code string
	switch u := user.(type) {
	case socialtest.GoogleUser:
		code, _ = h.fake.ConsentGoogle(st.url, u)
	case socialtest.GitHubUser:
		code, _ = h.fake.ConsentGitHub(st.url, u)
	case socialtest.OIDCUser:
		code, _ = h.oidc.Consent(st.url, u)
	}
	h.seen = append(h.seen, code)
	return code
}

func (h *socialHarness) finishSignIn(provider string, st start, code string) (*chabipb.FinishExternalLoginResponse, error) {
	return h.auth.FinishExternalLogin(h.basic(h.client), &chabipb.FinishExternalLoginRequest{Provider: provider, State: st.state, Code: code})
}

func (h *socialHarness) startLink(provider, pw string) (*chabipb.StartExternalLinkResponse, error) {
	return h.account.StartExternalLink(h.bearer(h.access), &chabipb.StartExternalLinkRequest{Provider: provider, RedirectUri: socialCallback, Password: pw})
}

func (h *socialHarness) identities(token string) []*chabipb.ExternalIdentity {
	h.t.Helper()
	return must(h.account.ListMyExternalIdentities(h.bearer(token), &chabipb.ListMyExternalIdentitiesRequest{}))(h.t).GetIdentities()
}

func TestSocial(t *testing.T) {
	h := newSocialHarness(t, true, nil)

	// Administration: the secret is write-only, and an update merges.
	put := h.configure("google", true)
	if put.GetProvider() != "google" || put.GetClientId() != "cid-google" || !put.GetClientSecretSet() || !put.GetEnabled() ||
		!put.GetAllowSignUp() || put.GetCreatedAt() == nil || put.GetUpdatedAt() == nil {
		t.Fatalf("provider view: %v", put)
	}
	list := must(h.idp.ListIdentityProviders(h.root(), &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID}))(t)
	if len(list.GetIdentityProviders()) != 1 || list.GetIdentityProviders()[0].GetProvider() != "google" ||
		strings.Contains(list.String()+put.String(), socialtest.DefaultClientSecret) {
		t.Fatalf("provider list: %v", list)
	}
	on := true
	merged := must(h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "google",
		Enabled: &on, AllowedDomains: &chabipb.StringList{Values: []string{"example.com"}}}))(t).GetIdentityProvider()
	if merged.GetClientId() != "cid-google" || !merged.GetClientSecretSet() || !merged.GetAllowSignUp() ||
		len(merged.GetAllowedDomains()) != 1 || merged.GetAllowedDomains()[0] != "example.com" {
		t.Fatalf("merge: %v", merged)
	}
	cleared := must(h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "google",
		AllowedDomains: &chabipb.StringList{}}))(t).GetIdentityProvider()
	if len(cleared.GetAllowedDomains()) != 0 || cleared.GetClientId() != "cid-google" {
		t.Fatalf("clearing the domains: %v", cleared)
	}

	// Start: the answer names the provider and carries the constraints.
	st := h.startSignIn("google")
	u, err := url.Parse(st.url)
	if err != nil || !strings.HasPrefix(st.url, h.fake.Endpoints.GoogleAuth+"?") || u.Query().Get("state") != st.state ||
		u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("redirect_uri") != socialCallback || u.Query().Get("nonce") == "" {
		t.Fatalf("authorization_url %q", st.url)
	}

	// A new Google account signs up and signs in: the answer is that of Login.
	in := must(h.finishSignIn("google", st, h.consent(st, googleGrace)))(t)
	graceAccess := in.GetTokens().GetAccessToken()
	if in.GetTokens().GetRefreshToken() == "" || in.GetUser().GetEmail() != "grace@example.com" {
		t.Fatalf("sign-in answer: %v", in)
	}
	h.seen = append(h.seen, graceAccess, in.GetTokens().GetRefreshToken())
	graces := h.identities(graceAccess)
	if len(graces) != 1 || graces[0].GetProvider() != "google" || graces[0].GetEmail() != "grace@example.com" || graces[0].GetCreatedAt() == nil {
		t.Fatalf("grace's identities: %v", graces)
	}
	// Her only way to sign in stays.
	_, err = h.account.UnlinkExternalIdentity(h.bearer(graceAccess), &chabipb.UnlinkExternalIdentityRequest{Id: graces[0].GetId()})
	expect(t, err, codes.AlreadyExists, "last_sign_in_method")

	// Linking: ada confirms her password, goes to GitHub and comes back.
	if len(h.identities(h.access)) != 0 {
		t.Fatal("ada has linked accounts before linking any")
	}
	h.configure("github", false)
	_, err = h.startLink("github", "wrong password")
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	l := must(h.startLink("github", password))(t)
	link := h.parseStart(l.GetAuthorizationUrl(), l.GetState(), l.GetExpiresIn())
	if !strings.HasPrefix(link.url, h.fake.Endpoints.GitHubAuth+"?") {
		t.Fatalf("link authorization_url %q", link.url)
	}
	code := h.consent(link, githubAda)
	finish := &chabipb.FinishExternalLinkRequest{Provider: "github", State: link.state, Code: code}
	_, err = h.account.FinishExternalLink(h.root(), finish) // the root key has no user identity
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.account.FinishExternalLink(h.ctx(), finish)
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	made := must(h.account.FinishExternalLink(h.bearer(h.access), finish))(t).GetIdentity()
	if made.GetId() == "" || made.GetProvider() != "github" || made.GetEmail() != "ada@example.com" || made.GetCreatedAt() == nil ||
		made.GetLastUsedAt() != nil || strings.Contains(made.String(), "12345") {
		t.Fatalf("link answer: %v", made)
	}
	if ids := h.identities(h.access); len(ids) != 1 || ids[0].GetId() != made.GetId() {
		t.Fatalf("ada's identities: %v", ids)
	}
	// Once only, and not another user's account.
	_, err = h.startLink("github", password)
	expect(t, err, codes.AlreadyExists, "conflict")
	g := must(h.startLink("google", password))(t)
	gs := h.parseStart(g.GetAuthorizationUrl(), g.GetState(), g.GetExpiresIn())
	_, err = h.account.FinishExternalLink(h.bearer(h.access), &chabipb.FinishExternalLinkRequest{Provider: "google", State: gs.state, Code: h.consent(gs, googleGrace)})
	expect(t, err, codes.AlreadyExists, "external_identity_in_use")

	// Ada signs in with GitHub: the linked account, not the email, finds her.
	st = h.startSignIn("github")
	h.env.Clock.Advance(time.Minute)
	gh := must(h.finishSignIn("github", st, h.consent(st, githubAda)))(t)
	h.seen = append(h.seen, gh.GetTokens().GetAccessToken(), gh.GetTokens().GetRefreshToken())
	if gh.GetUser().GetId() != h.adaID {
		t.Fatalf("signed in as another user: %v", gh)
	}
	if ids := h.identities(h.access); ids[0].GetLastUsedAt() == nil {
		t.Fatal("sign-in did not record the use")
	}

	// Unlinking needs the password and removes only the caller's own link.
	unlink := func(token, id, pw string) error {
		_, err := h.account.UnlinkExternalIdentity(h.bearer(token), &chabipb.UnlinkExternalIdentityRequest{Id: id, Password: pw})
		return err
	}
	expect(t, unlink(h.access, made.GetId(), "wrong password"), codes.Unauthenticated, "invalid_credentials")
	expect(t, unlink(graceAccess, made.GetId(), ""), codes.NotFound, "not_found")
	must(h.account.UnlinkExternalIdentity(h.bearer(h.access), &chabipb.UnlinkExternalIdentityRequest{Id: made.GetId(), Password: password}))(t)
	expect(t, unlink(h.access, made.GetId(), password), codes.NotFound, "not_found")
	if n := len(h.identities(h.access)); n != 0 {
		t.Fatalf("%d identities after unlinking", n)
	}

	// Deleting the configuration.
	must(h.idp.DeleteIdentityProvider(h.root(), &chabipb.DeleteIdentityProviderRequest{TenantId: h.tenantID, Provider: "github"}))(t)
	_, err = h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "github", RedirectUri: socialCallback})
	expect(t, err, codes.AlreadyExists, "provider_not_configured")

	// Nothing the flows handled is in the log.
	logs := h.logs.String()
	for _, s := range h.seen {
		if s != "" && strings.Contains(logs, s) {
			t.Errorf("the log contains a secret value %q", s[:min(len(s), 8)]+"...")
		}
	}
}

func TestSocialAuthorize(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	az := func() *chabipb.ExternalAuthorizeParams {
		return &chabipb.ExternalAuthorizeParams{RedirectUri: redirectURI, ResponseType: "code", State: "xyz-state", Scope: "openid profile",
			CodeChallenge: challengeFor(verifier), CodeChallengeMethod: "S256"}
	}
	begin := func(origin string) (*chabipb.StartExternalLoginResponse, error) {
		return h.auth.StartExternalLogin(h.ctx("origin", origin), &chabipb.StartExternalLoginRequest{ClientId: h.spa, Provider: "google",
			RedirectUri: socialCallback, Authorize: az()})
	}
	// A public client starts from its allowed origin, with no secret.
	_, err := begin("https://evil.example")
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	r := must(begin(spaOrigin))(t)
	st := h.parseStart(r.GetAuthorizationUrl(), r.GetState(), r.GetExpiresIn())
	code := h.consent(st, googleGrace)

	var issued string
	finish := func(mod func(*chabipb.AuthorizeRequest)) error {
		req := &chabipb.AuthorizeRequest{ClientId: h.spa, RedirectUri: redirectURI, ResponseType: "code", State: "xyz-state",
			Scope: "openid profile", CodeChallenge: challengeFor(verifier), CodeChallengeMethod: "S256",
			ExternalState: st.state, ExternalCode: code}
		mod(req)
		res, err := h.oauth.Authorize(h.ctx("origin", spaOrigin), req)
		if err == nil {
			issued = res.GetCode()
		}
		return err
	}
	// The same authorization request is sent again, or the state does not fit.
	expect(t, finish(func(r *chabipb.AuthorizeRequest) { r.State = "another" }), codes.InvalidArgument, "invalid_external_state")

	r = must(begin(spaOrigin))(t)
	st = h.parseStart(r.GetAuthorizationUrl(), r.GetState(), r.GetExpiresIn())
	code = h.consent(st, googleGrace)
	// External fields never mix with other credentials.
	expect(t, finish(func(r *chabipb.AuthorizeRequest) { r.Password = password }), codes.InvalidArgument, "invalid_request")
	expect(t, finish(func(r *chabipb.AuthorizeRequest) { r.Email = "ada@example.com" }), codes.InvalidArgument, "invalid_request")
	expect(t, finish(func(r *chabipb.AuthorizeRequest) { r.ExternalCode = "" }), codes.InvalidArgument, "invalid_request")
	expect(t, finish(func(r *chabipb.AuthorizeRequest) { r.MfaToken = "x" }), codes.InvalidArgument, "invalid_request")
	if err := finish(func(*chabipb.AuthorizeRequest) {}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issued, "chc_") {
		t.Fatalf("authorization code %q", issued)
	}
	// The code redeems at the token endpoint like any other.
	tok := must(h.oauth.Token(h.ctx(), exchange(h.spa, issued)))(t)
	if tok.GetTokens().GetAccessToken() == "" || tok.GetTokens().GetIdToken() == "" {
		t.Fatalf("token: %v", tok)
	}
	// The refused requests above never reached the state; the one that succeeded used it up.
	expect(t, finish(func(*chabipb.AuthorizeRequest) {}), codes.InvalidArgument, "invalid_external_state")
}

func TestSocialErrors(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	_, err := h.auth.FinishExternalLogin(h.basic(h.client), &chabipb.FinishExternalLoginRequest{Provider: "google", State: "chx_unknown", Code: "x"})
	expect(t, err, codes.InvalidArgument, "invalid_external_state")
	_, err = h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "github", RedirectUri: socialCallback})
	expect(t, err, codes.AlreadyExists, "provider_not_configured")
	_, err = h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "google", RedirectUri: "https://elsewhere.example/cb"})
	expect(t, err, codes.InvalidArgument, "invalid_redirect_uri")
	st := h.startSignIn("google")
	_, err = h.finishSignIn("google", st, "not-a-code")
	expect(t, err, codes.Unauthenticated, "external_sign_in_failed")
	_, err = h.finishSignIn("google", st, "not-a-code")
	expect(t, err, codes.InvalidArgument, "invalid_external_state") // used up by the first finish
	// Ada has an account with the same email, and the Google account is not linked to it.
	st = h.startSignIn("google")
	_, err = h.finishSignIn("google", st, h.consent(st, googleAda))
	expect(t, err, codes.PermissionDenied, "external_account_not_linked")
	// A link is for a signed-in user.
	_, err = h.account.StartExternalLink(h.ctx(), &chabipb.StartExternalLinkRequest{Provider: "google", RedirectUri: socialCallback, Password: password})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	_, err = h.account.ListMyExternalIdentities(h.ctx(), &chabipb.ListMyExternalIdentitiesRequest{})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	_, err = h.account.UnlinkExternalIdentity(h.ctx(), &chabipb.UnlinkExternalIdentityRequest{Id: "x"})
	expect(t, err, codes.Unauthenticated, "unauthenticated")

	// Administration needs an administrator of the tenant.
	x, y, on := "x", "y", true
	set := &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "google", ClientId: &x, ClientSecret: &y, Enabled: &on}
	otherTenant, otherClient := h.tenant("beta")
	otherAdmin, otherTok := h.user(otherClient, "boss@example.com")
	h.makeAdmin(otherTenant, otherAdmin)
	for _, token := range []string{h.access, otherTok.GetAccessToken()} { // a plain user, another tenant's admin
		ctx := h.bearer(token)
		_, err = h.idp.SetIdentityProvider(ctx, set)
		expect(t, err, codes.PermissionDenied, "forbidden")
		_, err = h.idp.ListIdentityProviders(ctx, &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID})
		expect(t, err, codes.PermissionDenied, "forbidden")
		_, err = h.idp.DeleteIdentityProvider(ctx, &chabipb.DeleteIdentityProviderRequest{TenantId: h.tenantID, Provider: "google"})
		expect(t, err, codes.PermissionDenied, "forbidden")
	}
	_, err = h.idp.SetIdentityProvider(h.ctx(), set)
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	// Nothing was written by the refused calls, and the tenant's own admin can.
	if l := must(h.idp.ListIdentityProviders(h.root(), &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID}))(t); l.GetIdentityProviders()[0].GetClientId() != "cid-google" {
		t.Fatalf("refused calls changed the provider: %v", l)
	}
	ownAdmin, ownTok := h.user(h.client, "boss2@example.com")
	h.makeAdmin(h.tenantID, ownAdmin)
	must(h.idp.SetIdentityProvider(h.bearer(ownTok.GetAccessToken()), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "google"}))(t)
}

func TestSocialOffWithoutKey(t *testing.T) {
	h := newSocialHarness(t, false, nil)
	az := authorizeRequest(h.spa)
	az.Email, az.Password, az.ExternalState, az.ExternalCode = "", "", "x", "y"
	calls := map[string]func(token string) error{
		"StartExternalLogin": func(string) error {
			_, err := h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "google", RedirectUri: socialCallback})
			return err
		},
		"FinishExternalLogin": func(string) error {
			_, err := h.auth.FinishExternalLogin(h.basic(h.client), &chabipb.FinishExternalLoginRequest{Provider: "google", State: "x", Code: "y"})
			return err
		},
		"ListMyExternalIdentities": func(tok string) error {
			_, err := h.account.ListMyExternalIdentities(h.bearer(tok), &chabipb.ListMyExternalIdentitiesRequest{})
			return err
		},
		"StartExternalLink": func(tok string) error {
			_, err := h.account.StartExternalLink(h.bearer(tok), &chabipb.StartExternalLinkRequest{Provider: "google", RedirectUri: socialCallback, Password: password})
			return err
		},
		"FinishExternalLink": func(tok string) error {
			_, err := h.account.FinishExternalLink(h.bearer(tok), &chabipb.FinishExternalLinkRequest{Provider: "google", State: "x", Code: "y"})
			return err
		},
		"UnlinkExternalIdentity": func(tok string) error {
			_, err := h.account.UnlinkExternalIdentity(h.bearer(tok), &chabipb.UnlinkExternalIdentityRequest{Id: "x"})
			return err
		},
		"Authorize": func(string) error {
			_, err := h.oauth.Authorize(h.ctx("origin", spaOrigin), az)
			return err
		},
	}
	for name, call := range calls {
		for _, token := range []string{h.access, "", adminKey, "garbage"} {
			if err := call(token); status.Code(err) != codes.NotFound {
				t.Errorf("%s with %q: %v, want not_found", name, token, err)
			} else {
				expect(t, err, codes.NotFound, "not_found")
			}
		}
	}
	// Not even the application is looked at: unknown credentials change nothing.
	nobody := h.basic(client{"nobody", "nothing"})
	_, err := h.auth.StartExternalLogin(nobody, &chabipb.StartExternalLoginRequest{Provider: "google", RedirectUri: socialCallback})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.auth.FinishExternalLogin(nobody, &chabipb.FinishExternalLoginRequest{Provider: "google", State: "x", Code: "y"})
	expect(t, err, codes.NotFound, "not_found")
	// The administrator is told why.
	x, y := "x", "y"
	_, err = h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "google", ClientId: &x, ClientSecret: &y})
	expect(t, err, codes.PermissionDenied, "social_login_unavailable")
	_, err = h.idp.ListIdentityProviders(h.root(), &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID})
	expect(t, err, codes.PermissionDenied, "social_login_unavailable")
	_, err = h.idp.DeleteIdentityProvider(h.root(), &chabipb.DeleteIdentityProviderRequest{TenantId: h.tenantID, Provider: "google"})
	expect(t, err, codes.PermissionDenied, "social_login_unavailable")
}

// Every social RPC that takes a credential is rate limited before anything
// is checked. The list is not, as on REST.
func TestSocialIsRateLimited(t *testing.T) {
	const burst = 3
	clock := testutil.NewClock() // stands still unless advanced
	limiter := ratelimit.New(60, burst)
	limiter.SetClock(clock.Now)
	h := newSocialHarness(t, true, limiter)
	calls := map[string]func() error{
		"StartExternalLogin": func() error {
			_, err := h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "google", RedirectUri: socialCallback})
			return err
		},
		"FinishExternalLogin": func() error {
			_, err := h.auth.FinishExternalLogin(h.basic(h.client), &chabipb.FinishExternalLoginRequest{Provider: "google", State: "x", Code: "y"})
			return err
		},
		"StartExternalLink": func() error {
			_, err := h.account.StartExternalLink(h.bearer(h.access), &chabipb.StartExternalLinkRequest{Provider: "google", RedirectUri: socialCallback, Password: "p"})
			return err
		},
		"FinishExternalLink": func() error {
			_, err := h.account.FinishExternalLink(h.bearer(h.access), &chabipb.FinishExternalLinkRequest{Provider: "google", State: "x", Code: "y"})
			return err
		},
		"UnlinkExternalIdentity": func() error {
			_, err := h.account.UnlinkExternalIdentity(h.bearer(h.access), &chabipb.UnlinkExternalIdentityRequest{Id: "x", Password: "p"})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			clock.Advance(time.Hour) // a full budget
			for range burst {
				if status.Code(call()) == codes.ResourceExhausted {
					t.Fatal("limited before the budget was spent")
				}
			}
			md := expect(t, call(), codes.ResourceExhausted, "rate_limited")
			if md["retry_after_seconds"] == "" {
				t.Fatalf("rate limit error has no retry_after_seconds: %v", md)
			}
		})
	}
	// The list takes no credential: it is not limited, even with the budget spent.
	for range 3 * burst {
		h.identities(h.access)
	}
}

// putOIDC creates or changes the generic provider name.
func (h *socialHarness) putOIDC(name string, req *chabipb.SetIdentityProviderRequest) (*chabipb.IdentityProvider, error) {
	h.t.Helper()
	req.TenantId, req.Provider = h.tenantID, name
	res, err := h.idp.SetIdentityProvider(h.root(), req)
	return res.GetIdentityProvider(), err
}

// oidcRequest is what creating a provider at the harness's fake needs.
func (h *socialHarness) oidcRequest() *chabipb.SetIdentityProviderRequest {
	return &chabipb.SetIdentityProviderRequest{ClientId: proto.String("cid-oidc"),
		ClientSecret: proto.String(socialtest.DefaultClientSecret), Issuer: proto.String(h.oidc.Issuer)}
}

func (h *socialHarness) providers() []*chabipb.IdentityProvider {
	h.t.Helper()
	return must(h.idp.ListIdentityProviders(h.root(), &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID}))(h.t).GetIdentityProviders()
}

// sameProvider compares everything but the times and the tag.
func sameProvider(got, want *chabipb.IdentityProvider) bool {
	g := proto.CloneOf(got)
	g.CreatedAt, g.UpdatedAt, g.Etag = nil, nil, ""
	return proto.Equal(g, want)
}

// The cases of TestGenericProviderOverHTTP.
func TestGenericProvider(t *testing.T) {
	h := newGenericHarness(t, true)
	const newSecret = "a-replacement-client-secret"
	type request = chabipb.SetIdentityProviderRequest
	refusedOn := func(name string, req *request, field string) {
		t.Helper()
		_, err := h.putOIDC(name, req)
		if md := expect(t, err, codes.InvalidArgument, "validation_failed"); len(md) != 2 || md[field] == "" { // and request_id
			t.Fatalf("details %v, want %s", md, field)
		}
	}

	// Creating: an issuer is needed, and its discovery document is read.
	refusedOn("acme-sso", &request{ClientId: proto.String("cid-oidc"), ClientSecret: proto.String(newSecret)}, "issuer")
	bad := h.oidcRequest()
	bad.Issuer = proto.String("https://id.example/?q=1")
	refusedOn("acme-sso", bad, "issuer")
	refusedOn("A B", h.oidcRequest(), "provider")
	broken := socialtest.NewOIDC(t)
	broken.Fail["discovery"] = 500
	bad.Issuer = proto.String(broken.Issuer)
	_, err := h.putOIDC("acme-sso", bad)
	if md := expect(t, err, codes.InvalidArgument, "provider_discovery_failed"); len(md) != 2 || md["reason"] != "provider_status" {
		t.Fatalf("details of a failed discovery: %v", md)
	}
	if n := len(h.providers()); n != 0 {
		t.Fatalf("%d refused providers were stored", n)
	}
	createOnly := func() (*chabipb.IdentityProvider, error) {
		req := h.oidcRequest()
		req.Scopes, req.ClaimMapping = &chabipb.StringList{Values: []string{"directory"}}, &chabipb.IdentityProviderClaims{Email: "upn", Name: "display"}
		req.TrustEmailVerified, req.AllowSignUp = proto.Bool(true), proto.Bool(true)
		req.DisplayName, req.IfNoneMatch = proto.String("Acme SSO"), proto.String("*")
		return h.putOIDC("acme-sso", req)
	}
	made := must(createOnly())(t)
	want := &chabipb.IdentityProvider{Provider: "acme-sso", ClientId: "cid-oidc", ClientSecretSet: true, Enabled: true, AllowSignUp: true,
		Issuer: h.oidc.Issuer, Scopes: []string{"openid", "directory"},
		ClaimMapping:       &chabipb.IdentityProviderClaims{Email: "upn", EmailVerified: "email_verified", Name: "display"},
		TrustEmailVerified: true, DisplayName: "Acme SSO"}
	if !sameProvider(made, want) {
		t.Fatalf("created %v, want %v", made, want)
	}
	if l := h.providers(); len(l) != 1 || made.GetEtag() == "" || !proto.Equal(l[0], made) {
		t.Fatalf("list %v, want %v", l, made)
	}
	_, err = createOnly()
	expect(t, err, codes.FailedPrecondition, "precondition_failed")

	// Updating: what is not set stays; empty is a value.
	for _, req := range []*request{{}, {Issuer: proto.String(h.oidc.Issuer)}} {
		if v := must(h.putOIDC("acme-sso", req))(t); !sameProvider(v, want) {
			t.Fatalf("the provider changed to %v", v)
		}
	}
	h.env.Clock.Advance(time.Second)
	upd := must(h.putOIDC("acme-sso", &request{ClientSecret: proto.String(newSecret), Scopes: &chabipb.StringList{},
		ClaimMapping: &chabipb.IdentityProviderClaims{}, DisplayName: proto.String("")}))(t)
	want.Scopes, want.DisplayName = []string{"openid"}, "acme-sso"
	want.ClaimMapping = &chabipb.IdentityProviderClaims{Email: "email", EmailVerified: "email_verified", Name: "name"}
	if !sameProvider(upd, want) {
		t.Fatalf("updated %v, want %v", upd, want)
	}
	_, err = h.putOIDC("acme-sso", &request{DisplayName: proto.String("Stale"), IfMatch: &made.Etag})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	upd = must(h.putOIDC("acme-sso", &request{ClientSecret: proto.String(socialtest.DefaultClientSecret),
		ClaimMapping: &chabipb.IdentityProviderClaims{Email: "upn"}, IfMatch: &upd.Etag}))(t)
	want.ClaimMapping.Email = "upn"
	if !sameProvider(upd, want) {
		t.Fatalf("updated %v, want %v", upd, want)
	}

	// Refused, each with the field, and nothing changes.
	for _, c := range []struct {
		provider, field string
		req             *request
	}{
		{"acme-sso", "issuer", &request{Issuer: proto.String(broken.Issuer), ClientSecret: proto.String(newSecret)}},
		{"acme-sso", "issuer", &request{Issuer: proto.String("")}},
		{"acme-sso", "allow_sign_up", &request{TrustEmailVerified: proto.Bool(false)}},
		{"acme-sso", "scopes", &request{Scopes: &chabipb.StringList{Values: []string{"two words"}}}},
		{"acme-sso", "claim_mapping", &request{ClaimMapping: &chabipb.IdentityProviderClaims{Email: "sub"}}},
		{"acme-sso", "display_name", &request{DisplayName: proto.String("see https://evil.example")}},
		{"acme-sso", "display_name", &request{DisplayName: proto.String("=?utf-8?q?x?=")}},
		{"acme-sso", "allowed_domains", &request{AllowedDomains: &chabipb.StringList{Values: []string{"example.com"}}}},
		{"acme-sso", "client_secret", &request{ClientSecret: proto.String(newSecret + "\n")}},
		{"google", "issuer", &request{ClientId: proto.String("x"), ClientSecret: proto.String(newSecret), Issuer: proto.String(h.oidc.Issuer)}},
		{"google", "scopes", &request{Scopes: &chabipb.StringList{}}},
		{"google", "claim_mapping", &request{ClaimMapping: &chabipb.IdentityProviderClaims{}}},
		{"google", "trust_email_verified", &request{TrustEmailVerified: proto.Bool(false)}},
	} {
		refusedOn(c.provider, c.req, c.field)
	}
	if l := h.providers(); len(l) != 1 || !proto.Equal(l[0], upd) {
		t.Fatalf("a refused change was stored: %v", l)
	}

	// Signing up and in.
	grace := socialtest.OIDCUser{Sub: "s-grace", Name: "Grace", EmailVerified: true, Extra: map[string]any{"upn": "grace@example.com"}}
	ada := socialtest.OIDCUser{Sub: "s-ada", Name: "Ada", EmailVerified: true, Extra: map[string]any{"upn": "ada@example.com"}}
	st := h.startSignIn("acme-sso")
	if !strings.HasPrefix(st.url, h.oidc.Issuer+"/auth?") {
		t.Fatalf("authorization_url %q", st.url)
	}
	signUp := must(h.finishSignIn("acme-sso", st, h.consent(st, grace)))(t)
	h.seen = append(h.seen, signUp.GetTokens().GetAccessToken(), signUp.GetTokens().GetRefreshToken())
	if signUp.GetUser().GetEmail() != "grace@example.com" {
		t.Fatalf("sign-in answer: %v", signUp.GetUser())
	}
	if ids := h.identities(signUp.GetTokens().GetAccessToken()); len(ids) != 1 || ids[0].GetProvider() != "acme-sso" || ids[0].GetEmail() != "grace@example.com" {
		t.Fatalf("grace's identities: %v", ids)
	}
	st = h.startSignIn("acme-sso")
	_, err = h.finishSignIn("acme-sso", st, "not-a-code")
	expect(t, err, codes.Unauthenticated, "external_sign_in_failed")
	_, err = h.finishSignIn("acme-sso", st, "not-a-code")
	expect(t, err, codes.InvalidArgument, "invalid_external_state")
	st = h.startSignIn("acme-sso")
	_, err = h.finishSignIn("acme-sso", st, h.consent(st, ada))
	expect(t, err, codes.PermissionDenied, "external_account_not_linked")

	// Linking, signing in with the link, and unlinking.
	l := must(h.startLink("acme-sso", password))(t)
	link := h.parseStart(l.GetAuthorizationUrl(), l.GetState(), l.GetExpiresIn())
	linked := must(h.account.FinishExternalLink(h.bearer(h.access), &chabipb.FinishExternalLinkRequest{Provider: "acme-sso",
		State: link.state, Code: h.consent(link, ada)}))(t).GetIdentity()
	if ids := h.identities(h.access); linked.GetProvider() != "acme-sso" || strings.Contains(linked.String(), "s-ada") ||
		len(ids) != 1 || ids[0].GetId() != linked.GetId() {
		t.Fatalf("linked %v, identities %v", linked, ids)
	}
	_, err = h.startLink("acme-sso", password)
	expect(t, err, codes.AlreadyExists, "conflict")
	st = h.startSignIn("acme-sso")
	in := must(h.finishSignIn("acme-sso", st, h.consent(st, ada)))(t)
	h.seen = append(h.seen, in.GetTokens().GetAccessToken(), in.GetTokens().GetRefreshToken())
	if in.GetUser().GetId() != h.adaID {
		t.Fatalf("signed in as another user: %v", in.GetUser())
	}
	must(h.account.UnlinkExternalIdentity(h.bearer(h.access), &chabipb.UnlinkExternalIdentityRequest{Id: linked.GetId(), Password: password}))(t)
	if n := len(h.identities(h.access)); n != 0 {
		t.Fatalf("%d identities after unlinking", n)
	}

	// A name nobody configured, and one that no provider can have.
	startAt := func(name string) error {
		_, err := h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: name, RedirectUri: socialCallback})
		return err
	}
	for _, name := range []string{"nope-idp", "A B"} {
		expect(t, startAt(name), codes.AlreadyExists, "provider_not_configured")
		_, err = h.startLink(name, password)
		expect(t, err, codes.AlreadyExists, "provider_not_configured")
	}

	// The provider goes away: a start needs its discovery document, which is kept for an hour.
	h.env.Clock.Advance(2 * time.Hour)
	h.oidc.Close()
	expect(t, startAt("acme-sso"), codes.Unauthenticated, "external_sign_in_failed")
	must(h.idp.DeleteIdentityProvider(h.root(), &chabipb.DeleteIdentityProviderRequest{TenantId: h.tenantID, Provider: "acme-sso"}))(t)
	expect(t, startAt("acme-sso"), codes.AlreadyExists, "provider_not_configured")

	// No secret, and nothing the provider issued, is in an answer or in the log.
	if len(h.oidc.Issued()) == 0 {
		t.Fatal("the provider issued nothing")
	}
	h.checkSecrets(append(h.oidc.Issued(), socialtest.DefaultClientSecret, newSecret)...)
}

func TestGenericProvidersOff(t *testing.T) {
	h := newGenericHarness(t, false)
	_, err := h.putOIDC("acme-sso", h.oidcRequest())
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["provider"] == "" {
		t.Fatalf("details %v, want provider", md)
	}
	_, err = h.auth.StartExternalLogin(h.basic(h.client), &chabipb.StartExternalLoginRequest{Provider: "acme-sso", RedirectUri: socialCallback})
	expect(t, err, codes.AlreadyExists, "provider_not_configured")
	if h.oidc.Hits("discovery") != 0 {
		t.Fatal("the issuer was contacted")
	}
	// Google still works. What only a generic provider has is empty.
	if v := h.configure("google", true); !sameProvider(v, &chabipb.IdentityProvider{Provider: "google", ClientId: "cid-google", ClientSecretSet: true,
		Enabled: true, AllowSignUp: true, ClaimMapping: &chabipb.IdentityProviderClaims{}, DisplayName: "Google"}) {
		t.Fatalf("google: %v", v)
	}
	st := h.startSignIn("google")
	must(h.finishSignIn("google", st, h.consent(st, googleGrace)))(t)
}

// No message a social RPC answers with has a field for a provider's client
// secret, a provider's own identifier, or anything sealed.
func TestIdentityProviderSecretNotExposed(t *testing.T) {
	var outputs []protoreflect.MessageDescriptor
	for _, name := range []protoreflect.FullName{protoreflect.FullName(chabipb.IdentityProviderService_ServiceDesc.ServiceName)} {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(name)
		if err != nil {
			t.Fatal(err)
		}
		ms := d.(protoreflect.ServiceDescriptor).Methods()
		for i := 0; i < ms.Len(); i++ {
			outputs = append(outputs, ms.Get(i).Output())
		}
	}
	account, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(chabipb.AccountService_ServiceDesc.ServiceName))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []protoreflect.Name{"ListMyExternalIdentities", "StartExternalLink", "FinishExternalLink", "UnlinkExternalIdentity"} {
		md := account.(protoreflect.ServiceDescriptor).Methods().ByName(m)
		if md == nil {
			t.Fatalf("AccountService has no %s", m)
		}
		outputs = append(outputs, md.Output())
	}
	auth, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(chabipb.AuthService_ServiceDesc.ServiceName))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []protoreflect.Name{"StartExternalLogin", "FinishExternalLogin"} {
		md := auth.(protoreflect.ServiceDescriptor).Methods().ByName(m)
		if md == nil {
			t.Fatalf("AuthService has no %s", m)
		}
		outputs = append(outputs, md.Output())
	}
	if len(outputs) != 9 {
		t.Fatalf("found %d social responses, want 9", len(outputs))
	}
	seen := map[protoreflect.FullName]bool{}
	var walk func(m protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		if seen[m.FullName()] {
			return
		}
		seen[m.FullName()] = true
		for i := 0; i < m.Fields().Len(); i++ {
			f := m.Fields().Get(i)
			n := string(f.Name())
			if strings.Contains(n, "secret") && n != "client_secret_set" || strings.Contains(n, "subject") || strings.Contains(n, "verifier") {
				t.Errorf("%s.%s: a social answer must not carry this", m.Name(), n)
			}
			if f.Message() != nil {
				walk(f.Message())
			}
		}
	}
	for _, m := range outputs {
		walk(m)
	}
	if !seen["chabi.v1.IdentityProvider"] || !seen["chabi.v1.IdentityProviderClaims"] || !seen["chabi.v1.ExternalIdentity"] {
		t.Fatal("the walk did not reach the provider and identity messages")
	}
	// And no answer did, over the wire either.
	h := newGenericHarness(t, true)
	h.configure("github", false)
	must(h.putOIDC("acme-sso", h.oidcRequest()))(t)
	if n := len(h.providers()); n != 2 {
		t.Fatalf("%d providers, want 2", n)
	}
	h.checkSecrets(socialtest.DefaultClientSecret)
}

// FinishExternalLogin takes a device_token and answers with the device, as
// Login does.
func TestSocialFinishTakesADeviceToken(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	st := h.startSignIn("google")
	first := must(h.finishSignIn("google", st, h.consent(st, googleGrace)))(t)
	id, token := first.GetDevice().GetId(), first.GetDevice().GetToken()
	if id == "" || token == "" {
		t.Fatalf("the first sign-in must return its new device: %v", first.GetDevice())
	}
	st = h.startSignIn("google")
	again := must(h.auth.FinishExternalLogin(h.basic(h.client), &chabipb.FinishExternalLoginRequest{Provider: "google",
		State: st.state, Code: h.consent(st, googleGrace), DeviceToken: token}))(t)
	if again.GetDevice().GetId() != id || again.GetDevice().GetToken() != "" {
		t.Fatalf("got device %v, want %q without its token", again.GetDevice(), id)
	}
}
