package graphqlapi_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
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

const (
	startExternalLogin = `mutation($p: String!, $r: String!, $c: String!, $s: String, $az: ExternalAuthorizeInput) {
		startExternalLogin(provider: $p, redirectUri: $r, clientId: $c, clientSecret: $s, authorize: $az) { authorizationUrl state expiresIn }
	}`
	finishExternalLogin = `mutation($p: String!, $st: String!, $code: String!, $c: String!, $s: String) {
		finishExternalLogin(provider: $p, state: $st, code: $code, clientId: $c, clientSecret: $s) {
			tokens { accessToken refreshToken } user { id email }
		}
	}`
	startExternalLink = `mutation($p: String!, $r: String!, $pw: String) {
		startExternalLink(provider: $p, redirectUri: $r, password: $pw) { authorizationUrl state expiresIn }
	}`
	finishExternalLink = `mutation($p: String!, $st: String!, $code: String!) {
		finishExternalLink(provider: $p, state: $st, code: $code) { id provider email createdAt lastUsedAt }
	}`
	unlinkExternalIdentity = `mutation($id: ID!, $pw: String) { unlinkExternalIdentity(id: $id, password: $pw) }`
	myExternalIdentities   = `{ myExternalIdentities { id provider email createdAt lastUsedAt } }`
	setIdentityProvider    = `mutation($t: ID!, $p: String!, $in: IdentityProviderInput!) {
		setIdentityProvider(tenantId: $t, provider: $p, input: $in) {
			provider clientId clientSecretSet enabled allowSignUp allowedDomains createdAt updatedAt
		}
	}`
	identityProviders      = `query($t: ID!) { identityProviders(tenantId: $t) { provider clientId clientSecretSet enabled allowSignUp allowedDomains } }`
	deleteIdentityProvider = `mutation($t: ID!, $p: String!) { deleteIdentityProvider(tenantId: $t, provider: $p) }`
)

// socialHarness is a server with social sign-in on (or off), a fake Google
// and GitHub, and ada, a signed-in user with a password.
type socialHarness struct {
	*harness
	fake                 *socialtest.Fake
	tenantID             string
	client, spa          string // "id:secret" of the confidential app, client ID of the public one
	adaID, access, adaRT string
	seen                 []string // values that must never reach the log
}

func newSocialHarness(t *testing.T, on bool, mod func(*setup)) *socialHarness {
	t.Helper()
	fake := socialtest.New(t)
	h := newHarness(t, func(s *setup) {
		if on {
			s.Service = func(o *service.Options) {
				o.SocialKey, o.Social = []byte(strings.Repeat("s", 32)), fake.Client(5*time.Second)
			}
		}
		if mod != nil {
			mod(s)
		}
	})
	fake.Now = h.env.Clock.Now
	s := &socialHarness{harness: h, fake: fake}
	tenant := h.ok(h.gql(adminKey, `mutation { createTenant(slug: "acme", name: "acme") { id } }`, nil))
	s.tenantID = tenant.str("createTenant.id")
	uris, origins := []string{redirectURI, socialCallback}, []string{spaOrigin}
	web := h.ok(h.gql(adminKey, `mutation($t: ID!, $u: [String!]) {
		createApplication(tenantId: $t, input: {name: "web", redirectUris: $u}) { application { clientId } clientSecret }
	}`, M{"t": s.tenantID, "u": uris}))
	s.client = web.str("createApplication.application.clientId") + ":" + web.str("createApplication.clientSecret")
	spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $u: [String!], $o: [String!]) {
		createApplication(tenantId: $t, input: {name: "Acme SPA", type: "public", redirectUris: $u, allowedOrigins: $o}) { application { clientId } }
	}`, M{"t": s.tenantID, "u": uris, "o": origins}))
	s.spa = spa.str("createApplication.application.clientId")
	s.adaID, s.access, s.adaRT = h.user(s.client, "ada@example.com")
	return s
}

func (h *socialHarness) clientID() string { id, _, _ := strings.Cut(h.client, ":"); return id }

// configure sets up a provider with the fake's secret.
func (h *socialHarness) configure(provider string, allowSignUp bool) result {
	h.t.Helper()
	h.seen = append(h.seen, socialtest.DefaultClientSecret)
	return h.ok(h.gql(adminKey, setIdentityProvider, M{"t": h.tenantID, "p": provider, "in": M{"clientId": "cid-" + provider,
		"clientSecret": socialtest.DefaultClientSecret, "enabled": true, "allowSignUp": allowSignUp}}))
}

type start struct{ url, state string }

func (h *socialHarness) parseStart(r result, field string) start {
	h.t.Helper()
	st := start{r.str(field + ".authorizationUrl"), r.str(field + ".state")}
	if !strings.HasPrefix(st.state, "chx_") || r.num(field+".expiresIn") != 600 {
		h.t.Fatalf("not a start: %s", r.Raw)
	}
	h.seen = append(h.seen, st.state)
	return st
}

func (h *socialHarness) startSignIn(provider string) start {
	h.t.Helper()
	return h.parseStart(h.ok(h.gql(h.client, startExternalLogin, M{"p": provider, "r": socialCallback, "c": h.clientID()})), "startExternalLogin")
}

func (h *socialHarness) consent(st start, user any) string {
	h.t.Helper()
	var code string
	switch u := user.(type) {
	case socialtest.GoogleUser:
		code, _ = h.fake.ConsentGoogle(st.url, u)
	case socialtest.GitHubUser:
		code, _ = h.fake.ConsentGitHub(st.url, u)
	}
	h.seen = append(h.seen, code)
	return code
}

func (h *socialHarness) finishSignIn(provider string, st start, code string) result {
	return h.gql(h.client, finishExternalLogin, M{"p": provider, "st": st.state, "code": code, "c": h.clientID()})
}

func (h *socialHarness) startLink(provider, pw string) result {
	return h.gql(h.access, startExternalLink, M{"p": provider, "r": socialCallback, "pw": pw})
}

func (h *socialHarness) identities(token string) []any {
	h.t.Helper()
	r := h.ok(h.gql(token, myExternalIdentities, nil))
	list, ok := r.at("myExternalIdentities").([]any)
	if !ok {
		h.t.Fatalf("the list is not an array: %s", r.Raw)
	}
	return list
}

func TestSocial(t *testing.T) {
	h := newSocialHarness(t, true, nil)

	// Administration: the secret is write-only.
	put := h.configure("google", true)
	if put.str("setIdentityProvider.provider") != "google" || put.str("setIdentityProvider.clientId") != "cid-google" ||
		put.at("setIdentityProvider.clientSecretSet") != true || put.at("setIdentityProvider.enabled") != true ||
		put.at("setIdentityProvider.allowSignUp") != true || put.at("setIdentityProvider.allowedDomains") == nil {
		t.Fatalf("provider view: %s", put.Raw)
	}
	list := h.ok(h.gql(adminKey, identityProviders, M{"t": h.tenantID}))
	if len(list.at("identityProviders").([]any)) != 1 || list.str("identityProviders.0.provider") != "google" ||
		strings.Contains(list.Raw+put.Raw, socialtest.DefaultClientSecret) {
		t.Fatalf("provider list: %s", list.Raw)
	}
	// An update merges: omitted fields keep their value.
	h.ok(h.gql(adminKey, setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": M{"enabled": true, "allowedDomains": []string{"example.com"}}}))
	if r := h.ok(h.gql(adminKey, identityProviders, M{"t": h.tenantID})); r.str("identityProviders.0.clientId") != "cid-google" ||
		r.at("identityProviders.0.clientSecretSet") != true || r.str("identityProviders.0.allowedDomains.0") != "example.com" {
		t.Fatalf("merge: %s", r.Raw)
	}
	h.ok(h.gql(adminKey, setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": M{"allowedDomains": []string{}}}))

	// Start: the answer names the provider and carries the constraints.
	st := h.startSignIn("google")
	u, err := url.Parse(st.url)
	if err != nil || !strings.HasPrefix(st.url, h.fake.Endpoints.GoogleAuth+"?") || u.Query().Get("state") != st.state ||
		u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("redirect_uri") != socialCallback || u.Query().Get("nonce") == "" {
		t.Fatalf("authorizationUrl %q", st.url)
	}

	// A new Google account signs up and signs in: the answer is that of login.
	in := h.ok(h.finishSignIn("google", st, h.consent(st, googleGrace)))
	graceAccess := in.str("finishExternalLogin.tokens.accessToken")
	if in.str("finishExternalLogin.tokens.refreshToken") == "" || in.str("finishExternalLogin.user.email") != "grace@example.com" {
		t.Fatalf("sign-in answer: %s", in.Raw)
	}
	h.seen = append(h.seen, graceAccess, in.str("finishExternalLogin.tokens.refreshToken"))
	graces := h.identities(graceAccess)
	if len(graces) != 1 || h.ok(h.gql(graceAccess, myExternalIdentities, nil)).str("myExternalIdentities.0.provider") != "google" {
		t.Fatalf("grace's identities: %v", graces)
	}
	graceID := h.ok(h.gql(graceAccess, myExternalIdentities, nil)).str("myExternalIdentities.0.id")
	// Her only way to sign in stays.
	h.fails(h.gql(graceAccess, unlinkExternalIdentity, M{"id": graceID}), "last_sign_in_method")

	// Linking: ada confirms her password, goes to GitHub and comes back.
	if len(h.identities(h.access)) != 0 {
		t.Fatal("ada has linked accounts before linking any")
	}
	h.configure("github", false)
	h.fails(h.startLink("github", "wrong password"), "invalid_credentials")
	link := h.parseStart(h.ok(h.startLink("github", password)), "startExternalLink")
	if !strings.HasPrefix(link.url, h.fake.Endpoints.GitHubAuth+"?") {
		t.Fatalf("link authorizationUrl %q", link.url)
	}
	code := h.consent(link, githubAda)
	vars := M{"p": "github", "st": link.state, "code": code}
	h.fails(h.gql(adminKey, finishExternalLink, vars), "forbidden") // the root key has no user identity
	h.fails(h.gql("", finishExternalLink, vars), "unauthenticated")
	made := h.ok(h.gql(h.access, finishExternalLink, vars))
	if made.str("finishExternalLink.id") == "" || made.str("finishExternalLink.provider") != "github" ||
		made.str("finishExternalLink.email") != "ada@example.com" || made.str("finishExternalLink.createdAt") == "" ||
		made.at("finishExternalLink.lastUsedAt") != nil || strings.Contains(made.Raw, "12345") {
		t.Fatalf("link answer: %s", made.Raw)
	}
	linkID := made.str("finishExternalLink.id")
	if ids := h.identities(h.access); len(ids) != 1 {
		t.Fatalf("ada's identities: %v", ids)
	}
	// Once only, and not another user's account.
	h.fails(h.startLink("github", password), "conflict")
	g := h.parseStart(h.ok(h.startLink("google", password)), "startExternalLink")
	h.fails(h.gql(h.access, finishExternalLink, M{"p": "google", "st": g.state, "code": h.consent(g, googleGrace)}), "external_identity_in_use")

	// Ada signs in with GitHub: the linked account, not the email, finds her.
	st = h.startSignIn("github")
	h.env.Clock.Advance(time.Minute)
	gh := h.ok(h.finishSignIn("github", st, h.consent(st, githubAda)))
	h.seen = append(h.seen, gh.str("finishExternalLogin.tokens.accessToken"), gh.str("finishExternalLogin.tokens.refreshToken"))
	if gh.str("finishExternalLogin.user.id") != h.adaID {
		t.Fatalf("signed in as another user: %s", gh.Raw)
	}
	if r := h.ok(h.gql(h.access, myExternalIdentities, nil)); r.at("myExternalIdentities.0.lastUsedAt") == nil {
		t.Fatal("sign-in did not record the use")
	}

	// Unlinking needs the password and removes only the caller's own link.
	h.fails(h.gql(h.access, unlinkExternalIdentity, M{"id": linkID, "pw": "wrong password"}), "invalid_credentials")
	h.fails(h.gql(graceAccess, unlinkExternalIdentity, M{"id": linkID}), "not_found")
	if r := h.ok(h.gql(h.access, unlinkExternalIdentity, M{"id": linkID, "pw": password})); r.at("unlinkExternalIdentity") != true {
		t.Fatalf("unlink: %s", r.Raw)
	}
	h.fails(h.gql(h.access, unlinkExternalIdentity, M{"id": linkID, "pw": password}), "not_found")
	if n := len(h.identities(h.access)); n != 0 {
		t.Fatalf("%d identities after unlinking", n)
	}

	// Deleting the configuration.
	h.ok(h.gql(adminKey, deleteIdentityProvider, M{"t": h.tenantID, "p": "github"}))
	h.fails(h.gql(h.client, startExternalLogin, M{"p": "github", "r": socialCallback, "c": h.clientID()}), "provider_not_configured")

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
	az := M{"redirectUri": redirectURI, "responseType": "code", "state": "xyz-state", "scope": "openid profile",
		"codeChallenge": challengeFor(verifier), "codeChallengeMethod": "S256"}
	begin := func() start {
		return h.parseStart(h.ok(h.gql("", startExternalLogin, M{"p": "google", "r": socialCallback, "c": h.spa, "az": az}, "Origin", spaOrigin)), "startExternalLogin")
	}
	// A public client starts from its allowed origin, with no secret.
	h.fails(h.gql("", startExternalLogin, M{"p": "google", "r": socialCallback, "c": h.spa, "az": az}, "Origin", "https://evil.example"), "origin_not_allowed")
	st := begin()
	code := h.consent(st, googleGrace)

	finish := func(mod func(M)) result {
		in := M{"clientId": h.spa, "externalState": st.state, "externalCode": code, "redirectUri": redirectURI, "responseType": "code",
			"state": "xyz-state", "scope": "openid profile", "codeChallenge": challengeFor(verifier), "codeChallengeMethod": "S256"}
		mod(in)
		return h.gql("", authorizeMutation, M{"in": in}, "Origin", spaOrigin)
	}
	// The same authorization request is sent again, or the state does not fit.
	h.fails(finish(func(in M) { in["state"] = "another" }), "invalid_external_state")

	st = begin()
	code = h.consent(st, googleGrace)
	// External fields never mix with other credentials.
	h.fails(finish(func(in M) { in["password"] = password }), "invalid_request")
	h.fails(finish(func(in M) { in["email"] = "ada@example.com" }), "invalid_request")
	h.fails(finish(func(in M) { delete(in, "externalCode") }), "invalid_request")
	h.fails(finish(func(in M) { in["mfaToken"] = "x" }), "invalid_request")
	res := h.ok(finish(func(M) {}))
	issued := res.str("authorize.code")
	if !strings.HasPrefix(issued, "chc_") || res.str("authorize.redirectUri") != redirectURI {
		t.Fatalf("authorization: %s", res.Raw)
	}
	// The code redeems at the token endpoint like any other.
	tok := h.ok(h.gql("", tokenMutation, M{"in": exchange(h.spa, issued)}))
	if tok.str("token.accessToken") == "" || tok.str("token.idToken") == "" {
		t.Fatalf("token: %s", tok.Raw)
	}
	// The refused requests above never reached the state; the one that succeeded used it up.
	h.fails(finish(func(M) {}), "invalid_external_state")
}

func TestSocialErrors(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)

	h.fails(h.gql(h.client, finishExternalLogin, M{"p": "google", "st": "chx_unknown", "code": "x", "c": h.clientID()}), "invalid_external_state")
	h.fails(h.gql(h.client, startExternalLogin, M{"p": "github", "r": socialCallback, "c": h.clientID()}), "provider_not_configured")
	h.fails(h.gql(h.client, startExternalLogin, M{"p": "google", "r": "https://elsewhere.example/cb", "c": h.clientID()}), "invalid_redirect_uri")
	st := h.startSignIn("google")
	h.fails(h.finishSignIn("google", st, "not-a-code"), "external_sign_in_failed")
	h.fails(h.finishSignIn("google", st, "not-a-code"), "invalid_external_state") // used up by the first finish
	// Ada has an account with the same email, and the Google account is not linked to it.
	st = h.startSignIn("google")
	h.fails(h.finishSignIn("google", st, h.consent(st, googleAda)), "external_account_not_linked")
	// A link is for a signed-in user.
	h.fails(h.gql("", startExternalLink, M{"p": "google", "r": socialCallback, "pw": password}), "unauthenticated")
	h.fails(h.gql("", myExternalIdentities, nil), "unauthenticated")
	h.fails(h.gql("", unlinkExternalIdentity, M{"id": "x"}), "unauthenticated")

	// Administration needs an administrator of the tenant.
	input := M{"clientId": "x", "clientSecret": "y", "enabled": true}
	otherTenant, otherClient := h.tenant("beta")
	otherAdmin, otherAccess, _ := h.user(otherClient, "boss@example.com")
	h.makeAdmin(otherTenant, otherAdmin)
	for _, token := range []string{h.access, otherAccess} { // a plain user, another tenant's admin
		h.fails(h.gql(token, setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": input}), "forbidden")
		h.fails(h.gql(token, identityProviders, M{"t": h.tenantID}), "forbidden")
		h.fails(h.gql(token, deleteIdentityProvider, M{"t": h.tenantID, "p": "google"}), "forbidden")
	}
	h.fails(h.gql("", setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": input}), "unauthenticated")
	// Nothing was written by the refused calls, and the tenant's own admin can.
	if r := h.ok(h.gql(adminKey, identityProviders, M{"t": h.tenantID})); r.str("identityProviders.0.clientId") != "cid-google" {
		t.Fatalf("refused calls changed the provider: %s", r.Raw)
	}
	ownAdmin, ownAccess, _ := h.user(h.client, "boss2@example.com")
	h.makeAdmin(h.tenantID, ownAdmin)
	h.ok(h.gql(ownAccess, setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": M{"enabled": false}}))
	h.ok(h.gql(ownAccess, identityProviders, M{"t": h.tenantID}))
}

func TestSocialOffWithoutKey(t *testing.T) {
	h := newSocialHarness(t, false, nil)
	authorize := authorizeInput(h.spa)
	delete(authorize, "email")
	delete(authorize, "password")
	authorize["externalState"], authorize["externalCode"] = "x", "y"
	for name, call := range map[string]func(token string) result{
		"startExternalLogin": func(string) result {
			return h.gql(h.client, startExternalLogin, M{"p": "google", "r": socialCallback, "c": h.clientID()})
		},
		"finishExternalLogin": func(string) result {
			return h.gql(h.client, finishExternalLogin, M{"p": "google", "st": "x", "code": "y", "c": h.clientID()})
		},
		"myExternalIdentities": func(tok string) result { return h.gql(tok, myExternalIdentities, nil) },
		"startExternalLink": func(tok string) result {
			return h.gql(tok, startExternalLink, M{"p": "google", "r": socialCallback, "pw": password})
		},
		"finishExternalLink": func(tok string) result {
			return h.gql(tok, finishExternalLink, M{"p": "google", "st": "x", "code": "y"})
		},
		"unlinkExternalIdentity": func(tok string) result { return h.gql(tok, unlinkExternalIdentity, M{"id": "x"}) },
		"authorize": func(string) result {
			return h.gql("", authorizeMutation, M{"in": authorize}, "Origin", spaOrigin)
		},
	} {
		for _, token := range []string{h.access, "", adminKey, "garbage"} {
			h.fails(call(token), "not_found")
		}
		_ = name
	}
	// Not even the application is looked at: unknown credentials change nothing.
	h.fails(h.gql("nobody:nothing", startExternalLogin, M{"p": "google", "r": socialCallback, "c": "nobody"}), "not_found")
	h.fails(h.gql("nobody:nothing", finishExternalLogin, M{"p": "google", "st": "x", "code": "y", "c": "nobody"}), "not_found")
	// The administrator is told why.
	h.fails(h.gql(adminKey, setIdentityProvider, M{"t": h.tenantID, "p": "google", "in": M{"clientId": "x", "clientSecret": "y"}}), "social_login_unavailable")
	h.fails(h.gql(adminKey, identityProviders, M{"t": h.tenantID}), "social_login_unavailable")
	h.fails(h.gql(adminKey, deleteIdentityProvider, M{"t": h.tenantID, "p": "google"}), "social_login_unavailable")
}

// Every social field that takes a credential is rate limited before
// anything is checked. The list is not, as on REST.
func TestSocialIsRateLimited(t *testing.T) {
	for name, doc := range map[string]struct {
		query string
		vars  M
	}{
		"startExternalLogin":     {startExternalLogin, M{"p": "google", "r": socialCallback, "c": "x"}},
		"finishExternalLogin":    {finishExternalLogin, M{"p": "google", "st": "x", "code": "y", "c": "x"}},
		"startExternalLink":      {startExternalLink, M{"p": "google", "r": socialCallback, "pw": "p"}},
		"finishExternalLink":     {finishExternalLink, M{"p": "google", "st": "x", "code": "y"}},
		"unlinkExternalIdentity": {unlinkExternalIdentity, M{"id": "x", "pw": "p"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSocialHarness(t, true, nil)
			// A fresh server on the same data whose budget is one unit, which the first call spends.
			h2 := &harness{t: t, env: h.env, logs: h.logs}
			h2.srv = h2.serve(func(s *setup) { s.API.Limiter = fixedLimiter(1) })
			h2.gql(h.access, doc.query, doc.vars)
			r := h2.gql(h.access, doc.query, doc.vars)
			if len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "rate_limited" || r.Errors[0].Extensions.Details["retry_after_seconds"] == "" {
				t.Fatalf("second call: %s", r.Raw)
			}
		})
	}
	// The list takes no credential: it is not limited.
	h := newSocialHarness(t, true, nil)
	h2 := &harness{t: t, env: h.env, logs: h.logs}
	h2.srv = h2.serve(func(s *setup) { s.API.Limiter = fixedLimiter(1) })
	for range 5 {
		h2.ok(h2.gql(h.access, myExternalIdentities, nil))
	}
}

// The schema has no field that could carry a provider's client secret, and
// no answer did.
func TestIdentityProviderSecretNotExposed(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	for _, name := range []string{"IdentityProvider", "ExternalIdentity", "ExternalLoginStart"} {
		r := h.ok(h.gql("", `query($n: String!) { __type(name: $n) { fields { name } } }`, M{"n": name}))
		fields, _ := r.at("__type.fields").([]any)
		if len(fields) == 0 {
			t.Fatalf("no type %s: %s", name, r.Raw)
		}
		for _, f := range fields {
			n := strings.ToLower(f.(map[string]any)["name"].(string))
			if strings.Contains(n, "secret") && n != "clientsecretset" || strings.Contains(n, "token") || strings.Contains(n, "subject") {
				t.Errorf("%s has a field %q", name, n)
			}
		}
	}
	// Only the input may carry the secret.
	r := h.ok(h.gql("", `{ __type(name: "IdentityProviderInput") { inputFields { name } } }`, nil))
	if !strings.Contains(r.Raw, "clientSecret") {
		t.Fatalf("IdentityProviderInput has no clientSecret: %s", r.Raw)
	}
	// And no answer does.
	set := h.configure("github", false)
	list := h.ok(h.gql(adminKey, identityProviders, M{"t": h.tenantID}))
	if strings.Contains(set.Raw+list.Raw+h.logs.String(), socialtest.DefaultClientSecret) {
		t.Fatal("the client secret reached a response or the log")
	}
}

// finishExternalLogin takes a deviceToken and answers with the device, as
// login does.
func TestSocialFinishTakesADeviceToken(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	app := h.ok(h.gql(adminKey, `mutation($t: ID!, $u: [String!]) {
		createApplication(tenantId: $t, input: {name: "tracking", redirectUris: $u, trackDevices: true}) { application { clientId } clientSecret }
	}`, M{"t": h.tenantID, "u": []string{socialCallback}}))
	h.client = app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret")
	const finish = `mutation($p: String!, $st: String!, $code: String!, $c: String!, $d: String) {
		finishExternalLogin(provider: $p, state: $st, code: $code, clientId: $c, deviceToken: $d) {
			tokens { accessToken } device { id token }
		}
	}`
	st := h.startSignIn("google")
	first := h.ok(h.gql(h.client, finish, M{"p": "google", "st": st.state, "code": h.consent(st, googleGrace), "c": h.clientID()}))
	id, token := first.str("finishExternalLogin.device.id"), first.str("finishExternalLogin.device.token")
	if id == "" || token == "" {
		t.Fatalf("the first sign-in must return its new device: %s", first.Raw)
	}
	h.seen = append(h.seen, token)
	st = h.startSignIn("google")
	again := h.ok(h.gql(h.client, finish, M{"p": "google", "st": st.state, "code": h.consent(st, googleGrace), "c": h.clientID(), "d": token}))
	if again.str("finishExternalLogin.device.id") != id || again.at("finishExternalLogin.device.token") != nil {
		t.Fatalf("want device %q without its token: %s", id, again.Raw)
	}
}
