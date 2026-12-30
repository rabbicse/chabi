package httpapi_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

const (
	socialCallback = "https://app.example.com/social"
	extPath        = "/api/v1/auth/external"
	meExtPath      = "/api/v1/users/me/external-identities"
	spaOrigin      = "https://app.example.com"
)

var (
	googleGrace = socialtest.GoogleUser{Sub: "g-grace", Email: "grace@example.com", Name: "Grace", EmailVerified: true}
	googleAda   = socialtest.GoogleUser{Sub: "g-ada", Email: "ada@example.com", Name: "Ada", EmailVerified: true}
	githubAda   = socialtest.GitHubUser{ID: 12345, Login: "ada",
		Emails: []socialtest.GitHubEmail{{Email: "ada@example.com", Primary: true, Verified: true}}}
)

var socialKeyBytes = []byte(strings.Repeat("s", 32))

// socialHarness is a server with social sign-in on (or off), a fake Google
// and GitHub, and ada, a signed-in user with a password.
type socialHarness struct {
	*mfaHarness
	fake    *socialtest.Fake
	oidc    *socialtest.OIDCFake // of newGenericHarness only
	answers strings.Builder      // every answer to do
}

// do is mfaHarness.do, and keeps the answer.
func (h *socialHarness) do(method, path, auth string, body any, headers ...string) response {
	h.t.Helper()
	r := h.mfaHarness.do(method, path, auth, body, headers...)
	fmt.Fprintln(&h.answers, r.Header, r.Raw)
	return r
}

// checkSecrets wants none of secrets in an answer, and neither them nor what
// the harness has seen in the log.
func (h *socialHarness) checkSecrets(secrets ...string) {
	h.t.Helper()
	answers, logs := h.answers.String(), h.logs.String()
	if !strings.Contains(answers, `"client_secret_set":true`) || !strings.Contains(logs, "/identity-providers/") {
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

// newGenericHarness is newSocialHarness with social sign-in on, a fake generic
// provider, and generic providers on or off.
func newGenericHarness(t *testing.T, on bool, mod func(*httpapi.Config)) *socialHarness {
	t.Helper()
	fake, oidc := socialtest.New(t), socialtest.NewOIDC(t)
	h := newMFAHarnessWith(t, func(o *service.Options) {
		o.SocialKey, o.SocialOIDC, o.Social = socialKeyBytes, on, fake.ClientWith(oidc, 5*time.Second)
	}, mod)
	fake.Now, oidc.Now = h.env.Clock.Now, h.env.Clock.Now
	return &socialHarness{mfaHarness: h, fake: fake, oidc: oidc}
}

func newSocialHarness(t *testing.T, on bool, mod func(*httpapi.Config)) *socialHarness {
	t.Helper()
	fake := socialtest.New(t)
	h := newMFAHarnessWith(t, func(o *service.Options) {
		if on {
			o.SocialKey, o.Social = socialKeyBytes, fake.Client(5*time.Second)
		}
	}, mod)
	fake.Now = h.env.Clock.Now
	return &socialHarness{mfaHarness: h, fake: fake}
}

func (h *socialHarness) idpPath(provider string) string {
	return "/api/v1/tenants/" + h.tenantID + "/identity-providers/" + provider
}

// allowCallbacks registers the social callback next to the usual one on both applications.
func (h *socialHarness) allowCallbacks() {
	h.t.Helper()
	for _, name := range []string{"web", "Acme <SPA>"} {
		h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/applications/"+h.appID(name), adminKey,
			M{"redirect_uris": []string{redirectURI, socialCallback}, "allowed_origins": []string{spaOrigin}}), 200, "")
	}
}

// configure sets up a provider with the fake's secret.
func (h *socialHarness) configure(provider string, allowSignUp bool) response {
	h.t.Helper()
	h.seen = append(h.seen, socialtest.DefaultClientSecret)
	return h.expect(h.do("PUT", h.idpPath(provider), adminKey, M{"client_id": "cid-" + provider,
		"client_secret": socialtest.DefaultClientSecret, "enabled": true, "allow_sign_up": allowSignUp}), 200, "")
}

type extStart struct {
	AuthorizationURL string `json:"authorization_url"`
	State            string `json:"state"`
	ExpiresIn        int    `json:"expires_in"`
}

func (h *socialHarness) parseStart(r response) extStart {
	h.t.Helper()
	var st extStart
	json.Unmarshal(r.Body.Data, &st)
	if st.AuthorizationURL == "" || !strings.HasPrefix(st.State, "chx_") || st.ExpiresIn != 600 {
		h.t.Fatalf("not a start: %s", r.Raw)
	}
	h.seen = append(h.seen, st.State)
	return st
}

// consent plays the user approving at the provider.
func (h *socialHarness) consent(st extStart, user any) string {
	h.t.Helper()
	var code string
	switch u := user.(type) {
	case socialtest.GoogleUser:
		code, _ = h.fake.ConsentGoogle(st.AuthorizationURL, u)
	case socialtest.GitHubUser:
		code, _ = h.fake.ConsentGitHub(st.AuthorizationURL, u)
	case socialtest.OIDCUser:
		code, _ = h.oidc.Consent(st.AuthorizationURL, u)
	}
	h.seen = append(h.seen, code)
	return code
}

func (h *socialHarness) startSignIn(provider string) extStart {
	h.t.Helper()
	return h.parseStart(h.expect(h.do("POST", extPath+"/"+provider+"/start", h.client,
		M{"redirect_uri": socialCallback}), 200, ""))
}

func (h *socialHarness) finishSignIn(provider string, st extStart, code string) response {
	return h.do("POST", extPath+"/"+provider+"/finish", h.client, M{"state": st.State, "code": code})
}

func (h *socialHarness) startLink(provider, pw string) response {
	return h.do("POST", meExtPath+"/"+provider+"/start", h.access, M{"redirect_uri": socialCallback, "password": pw})
}

type listedIdentity struct {
	ID         string     `json:"id"`
	Provider   string     `json:"provider"`
	Email      string     `json:"email"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (h *socialHarness) identities(token string) []listedIdentity {
	h.t.Helper()
	r := h.expect(h.do("GET", meExtPath, token, nil), 200, "")
	var out []listedIdentity
	if err := json.Unmarshal(r.Body.Data, &out); err != nil || out == nil {
		h.t.Fatalf("the list is not an array: %s", r.Raw)
	}
	return out
}

func TestSocialOverHTTP(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.allowCallbacks()

	// Administration: the secret is write-only.
	put := h.configure("google", true)
	var view struct {
		Provider        string   `json:"provider"`
		ClientID        string   `json:"client_id"`
		ClientSecretSet bool     `json:"client_secret_set"`
		Enabled         bool     `json:"enabled"`
		AllowSignUp     bool     `json:"allow_sign_up"`
		AllowedDomains  []string `json:"allowed_domains"`
	}
	json.Unmarshal(put.Body.Data, &view)
	if view.Provider != "google" || view.ClientID != "cid-google" || !view.ClientSecretSet || !view.Enabled ||
		!view.AllowSignUp || view.AllowedDomains == nil {
		t.Fatalf("provider view: %s", put.Raw)
	}
	// What only a generic provider has is empty, and present.
	if !strings.Contains(put.Raw, `"issuer":"","scopes":[],"claim_mapping":{"email":"","email_verified":"","name":""},`+
		`"trust_email_verified":false,"display_name":"Google"`) {
		t.Fatalf("generic members of google: %s", put.Raw)
	}
	list := h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", adminKey, nil), 200, "")
	var views []map[string]any
	json.Unmarshal(list.Body.Data, &views)
	if len(views) != 1 || views[0]["provider"] != "google" || strings.Contains(list.Raw+put.Raw, socialtest.DefaultClientSecret) {
		t.Fatalf("provider list: %s", list.Raw)
	}

	// Start: the answer names the provider and carries the constraints.
	st := h.startSignIn("google")
	u, err := url.Parse(st.AuthorizationURL)
	if err != nil || !strings.HasPrefix(st.AuthorizationURL, h.fake.Endpoints.GoogleAuth+"?") ||
		u.Query().Get("state") != st.State || u.Query().Get("code_challenge_method") != "S256" ||
		u.Query().Get("redirect_uri") != socialCallback || u.Query().Get("nonce") == "" {
		t.Fatalf("authorization_url %q", st.AuthorizationURL)
	}

	// A new Google account signs up and signs in: the answer is that of /auth/login.
	signUp := h.expect(h.finishSignIn("google", st, h.consent(st, googleGrace)), 200, "")
	graceAccess := signUp.get(t, "access_token")
	var out struct {
		RefreshToken string `json:"refresh_token"`
		User         struct{ Email string }
	}
	json.Unmarshal(signUp.Body.Data, &out)
	if graceAccess == "" || out.RefreshToken == "" || out.User.Email != "grace@example.com" {
		t.Fatalf("sign-in answer: %s", signUp.Raw)
	}
	h.seen = append(h.seen, graceAccess, out.RefreshToken)
	graces := h.identities(graceAccess)
	if len(graces) != 1 || graces[0].Provider != "google" || graces[0].Email != "grace@example.com" {
		t.Fatalf("grace's identities: %+v", graces)
	}
	// Her only way to sign in stays.
	h.expect(h.do("POST", meExtPath+"/"+graces[0].ID+"/remove", graceAccess, M{}), 409, "last_sign_in_method")

	// Refusals, with the statuses of the rulings.
	h.expect(h.do("POST", extPath+"/google/finish", h.client, M{"state": "chx_unknown", "code": "x"}), 400, "invalid_external_state")
	h.expect(h.do("POST", extPath+"/github/start", h.client, M{"redirect_uri": socialCallback}), 409, "provider_not_configured")
	st = h.startSignIn("google")
	h.expect(h.finishSignIn("google", st, "not-a-code"), 401, "external_sign_in_failed")
	h.expect(h.finishSignIn("google", st, "not-a-code"), 400, "invalid_external_state") // used up by the first finish
	// Ada has an account with the same email, and the Google account is not linked to it.
	st = h.startSignIn("google")
	h.expect(h.finishSignIn("google", st, h.consent(st, googleAda)), 403, "external_account_not_linked")

	// Linking: ada confirms her password, goes to GitHub and comes back.
	if len(h.identities(h.access)) != 0 {
		t.Fatal("ada has linked accounts before linking any")
	}
	h.configure("github", false)
	h.expect(h.startLink("github", "wrong password"), 401, "invalid_credentials")
	link := h.parseStart(h.expect(h.startLink("github", password), 200, ""))
	if !strings.HasPrefix(link.AuthorizationURL, h.fake.Endpoints.GitHubAuth+"?") {
		t.Fatalf("link authorization_url %q", link.AuthorizationURL)
	}
	// A link is finished by the signed-in user only.
	code := h.consent(link, githubAda)
	h.expect(h.do("POST", meExtPath+"/github/finish", adminKey, M{"state": link.State, "code": code}), 403, "forbidden")
	h.expect(h.do("POST", meExtPath+"/github/finish", "", M{"state": link.State, "code": code}), 401, "unauthenticated")
	linked := h.expect(h.do("POST", meExtPath+"/github/finish", h.access, M{"state": link.State, "code": code}), 201, "")
	var made listedIdentity
	json.Unmarshal(linked.Body.Data, &made)
	if made.ID == "" || made.Provider != "github" || made.Email != "ada@example.com" || made.CreatedAt.IsZero() ||
		strings.Contains(linked.Raw, "12345") {
		t.Fatalf("link answer: %s", linked.Raw)
	}
	ids := h.identities(h.access)
	if len(ids) != 1 || ids[0].ID != made.ID || ids[0].LastUsedAt != nil {
		t.Fatalf("ada's identities: %+v", ids)
	}
	// Once only, and not another user's account.
	h.expect(h.startLink("github", password), 409, "conflict")
	g := h.parseStart(h.expect(h.startLink("google", password), 200, ""))
	h.expect(h.do("POST", meExtPath+"/google/finish", h.access, M{"state": g.State, "code": h.consent(g, googleGrace)}), 409, "external_identity_in_use")

	// Ada signs in with GitHub: the linked account, not the email, finds her.
	st = h.startSignIn("github")
	h.env.Clock.Advance(time.Minute)
	in := h.expect(h.finishSignIn("github", st, h.consent(st, githubAda)), 200, "")
	if in.get(t, "access_token") == "" {
		t.Fatalf("no tokens: %s", in.Raw)
	}
	h.seen = append(h.seen, in.get(t, "access_token"), in.get(t, "refresh_token"))
	if ids = h.identities(h.access); ids[0].LastUsedAt == nil {
		t.Fatal("sign-in did not record the use")
	}

	// A redirect URI taken off the application before the finish is refused.
	pending := h.parseStart(h.expect(h.startLink("google", password), 200, ""))
	h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/applications/"+h.appID("web"), adminKey,
		M{"redirect_uris": []string{redirectURI}}), 200, "")
	h.expect(h.do("POST", meExtPath+"/google/finish", h.access, M{"state": pending.State, "code": h.consent(pending, googleAda)}),
		400, "invalid_redirect_uri")

	// Unlinking needs the password and removes only the caller's own link.
	h.expect(h.do("POST", meExtPath+"/"+made.ID+"/remove", h.access, M{"password": "wrong password"}), 401, "invalid_credentials")
	h.expect(h.do("POST", meExtPath+"/"+made.ID+"/remove", graceAccess, M{}), 404, "not_found")
	h.expect(h.do("POST", meExtPath+"/"+made.ID+"/remove", h.access, M{"password": password}), 204, "")
	h.expect(h.do("POST", meExtPath+"/"+made.ID+"/remove", h.access, M{"password": password}), 404, "not_found")
	if n := len(h.identities(h.access)); n != 0 {
		t.Fatalf("%d identities after unlinking", n)
	}

	// Deleting the configuration.
	h.expect(h.do("DELETE", h.idpPath("github"), adminKey, nil), 204, "")
	h.expect(h.do("POST", extPath+"/github/start", h.client, M{"redirect_uri": socialCallback}), 409, "provider_not_configured")

	// Nothing the flows handled is in the log, and no answer had the client secret.
	h.checkSecrets(socialtest.DefaultClientSecret)
}

func TestSocialAuthorizeOverHTTP(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.allowCallbacks()
	h.configure("google", true)
	spaID := h.spa
	az := M{"redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "openid profile",
		"code_challenge": challengeFor(verifier), "code_challenge_method": "S256"}
	startBody := M{"client_id": spaID, "redirect_uri": socialCallback, "authorize": az}

	// A public client starts from its allowed origin, with no secret.
	h.expect(h.do("POST", extPath+"/google/start", "", startBody, "Origin", "https://evil.example"), 403, "origin_not_allowed")
	st := h.parseStart(h.expect(h.do("POST", extPath+"/google/start", "", startBody, "Origin", spaOrigin), 200, ""))
	code := h.consent(st, googleGrace)

	finish := func(mod func(M)) response {
		body := M{"client_id": spaID, "external_state": st.State, "external_code": code}
		for k, v := range az {
			body[k] = v
		}
		mod(body)
		return h.authorize(body, "Origin", spaOrigin)
	}
	// The same authorization request is sent again, or the state does not fit.
	h.expect(finish(func(b M) { b["state"] = "another" }), 400, "invalid_external_state")

	st = h.parseStart(h.expect(h.do("POST", extPath+"/google/start", "", startBody, "Origin", spaOrigin), 200, ""))
	code = h.consent(st, googleGrace)
	// External fields never mix with other credentials.
	h.expect(finish(func(b M) { b["password"] = password }), 400, "invalid_request")
	h.expect(finish(func(b M) { b["email"] = "ada@example.com" }), 400, "invalid_request")
	h.expect(finish(func(b M) { delete(b, "external_code") }), 400, "invalid_request")
	res := h.expect(finish(func(M) {}), 200, "")
	issued := res.get(t, "code")
	if !strings.HasPrefix(issued, "chc_") || res.get(t, "redirect_uri") != redirectURI {
		t.Fatalf("authorization: %s", res.Raw)
	}
	// The code redeems at the token endpoint like any other.
	status, tok := h.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {spaID}, "code": {issued},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}}, "")
	if status != 200 || tok["access_token"] == "" || tok["id_token"] == "" {
		t.Fatalf("token: %d %v", status, tok)
	}
	// The refused requests above never reached the state; the one that succeeded used it up.
	h.expect(finish(func(M) {}), 400, "invalid_external_state")
}

func TestSocialOffWithoutKey(t *testing.T) {
	h := newSocialHarness(t, false, nil)
	bodies := []string{`{}`, `{"redirect_uri":"https://app.example.com/social"}`, `not json at all`}
	routes := [][2]string{
		{"POST", extPath + "/google/start"}, {"POST", extPath + "/google/finish"},
		{"GET", meExtPath}, {"POST", meExtPath + "/google/start"}, {"POST", meExtPath + "/google/finish"},
		{"POST", meExtPath + "/some-id/remove"},
	}
	for _, rt := range routes {
		for _, token := range []string{h.access, "", adminKey, "garbage"} {
			for _, body := range bodies {
				var b any
				if rt[0] == "POST" {
					b = body
				}
				r := h.do(rt[0], rt[1], token, b)
				if r.Status != 404 || r.code() != "not_found" {
					t.Errorf("%s %s: got %d %q, want 404 not_found", rt[0], rt[1], r.Status, r.code())
				}
			}
		}
	}
	// The authorization endpoint does not know the fields either.
	for _, f := range []M{{"external_state": "x"}, {"external_code": "x"}, {"external_state": "x", "external_code": "y"},
		{"external_state": "x", "external_code": "y", "password": "z"}} {
		body := authBody(h.spa, "ada@example.com", password)
		delete(body, "email")
		delete(body, "password")
		for k, v := range f {
			body[k] = v
		}
		h.expect(h.authorize(body, "Origin", spaOrigin), 404, "not_found")
	}
	// The administrator is told why.
	h.expect(h.do("PUT", h.idpPath("google"), adminKey, M{"client_id": "x", "client_secret": "y"}), 403, "social_login_unavailable")
	h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", adminKey, nil), 403, "social_login_unavailable")
	h.expect(h.do("DELETE", h.idpPath("google"), adminKey, nil), 403, "social_login_unavailable")
}

// Every social route that takes a credential is rate limited before anything is checked.
func TestSocialRoutesAreRateLimited(t *testing.T) {
	for _, rt := range [][2]string{
		{"POST", extPath + "/google/start"}, {"POST", extPath + "/google/finish"},
		{"POST", meExtPath + "/google/start"}, {"POST", meExtPath + "/google/finish"},
		{"POST", extPath + "/acme-sso/start"}, {"POST", extPath + "/acme-sso/finish"},
		{"POST", meExtPath + "/acme-sso/start"}, {"POST", meExtPath + "/acme-sso/finish"},
		{"POST", meExtPath + "/some-id/remove"},
	} {
		h := newGenericHarness(t, true, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
		limited := false
		for range 5 {
			r := h.do(rt[0], rt[1], h.access, M{})
			limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
		}
		if !limited {
			t.Errorf("%s %s is not rate limited", rt[0], rt[1])
		}
	}
}

func TestIdentityProvidersNeedTenantAdmin(t *testing.T) {
	h := newGenericHarness(t, true, nil)
	body := M{"client_id": "x", "client_secret": "y", "enabled": true}
	h.expect(h.putOIDC("acme-sso", h.oidcBody(nil)), 200, "")
	before := h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", adminKey, nil), 200, "")
	otherTenant, otherClient := h.tenant("beta")
	otherAdmin, otherAccess, _ := h.user(otherClient, "boss@example.com")
	h.makeAdmin(otherTenant, otherAdmin)
	for _, token := range []string{h.access, otherAccess} { // a plain user, another tenant's admin
		h.expect(h.do("PUT", h.idpPath("google"), token, body), 403, "forbidden")
		h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", token, nil), 403, "forbidden")
		h.expect(h.do("DELETE", h.idpPath("google"), token, nil), 403, "forbidden")
		h.expect(h.do("PUT", h.idpPath("acme-sso"), token, M{"enabled": false}), 403, "forbidden")
		h.expect(h.do("PUT", h.idpPath("other-sso"), token, h.oidcBody(nil)), 403, "forbidden")
		h.expect(h.do("DELETE", h.idpPath("acme-sso"), token, nil), 403, "forbidden")
	}
	h.expect(h.do("PUT", h.idpPath("google"), "", body), 401, "unauthenticated")
	h.expect(h.do("PUT", h.idpPath("google"), "garbage", body), 401, "invalid_token")
	// Nothing was written by the refused calls, and the tenant's own admin can.
	after := h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", adminKey, nil), 200, "")
	if string(after.Body.Data) != string(before.Body.Data) {
		t.Fatalf("refused calls changed %s to %s", before.Raw, after.Raw)
	}
	ownAdmin, ownAccess, _ := h.user(h.client, "boss2@example.com")
	h.makeAdmin(h.tenantID, ownAdmin)
	h.expect(h.do("PUT", h.idpPath("google"), ownAccess, body), 200, "")
	h.expect(h.do("PUT", h.idpPath("other-sso"), ownAccess, h.oidcBody(nil)), 200, "")
	views := h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/identity-providers", ownAccess, nil), 200, "")
	if !strings.Contains(views.Raw, `"provider":"google"`) {
		t.Fatalf("list: %s", views.Raw)
	}
}

// The finish takes a device_token and answers with the device, as
// /auth/login does.
func TestSocialFinishTakesADeviceToken(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.allowCallbacks()
	h.configure("google", true)
	device := func(r response) (id, token string) {
		var out struct {
			Device struct{ ID, Token string } `json:"device"`
		}
		json.Unmarshal(r.Body.Data, &out)
		return out.Device.ID, out.Device.Token
	}

	st := h.startSignIn("google")
	id, token := device(h.expect(h.finishSignIn("google", st, h.consent(st, googleGrace)), 200, ""))
	if id == "" || token == "" {
		t.Fatal("the first sign-in must return its new device")
	}
	h.seen = append(h.seen, token)
	st = h.startSignIn("google")
	again := h.expect(h.do("POST", extPath+"/google/finish", h.client,
		M{"state": st.State, "code": h.consent(st, googleGrace), "device_token": token}), 200, "")
	if gotID, gotToken := device(again); gotID != id || gotToken != "" {
		t.Fatalf("got device %q (token %q), want %q without its token: %s", gotID, gotToken, id, again.Raw)
	}
}

// putOIDC creates or changes the generic provider name.
func (h *socialHarness) putOIDC(name string, body M, headers ...string) response {
	return h.do("PUT", h.idpPath(name), adminKey, body, headers...)
}

// oidcBody is what creating a provider at the harness's fake needs, and extra.
func (h *socialHarness) oidcBody(extra M) M {
	body := M{"client_id": "cid-oidc", "client_secret": socialtest.DefaultClientSecret, "issuer": h.oidc.Issuer}
	maps.Copy(body, extra)
	return body
}

type providerView struct {
	Provider        string            `json:"provider"`
	ClientID        string            `json:"client_id"`
	ClientSecretSet bool              `json:"client_secret_set"`
	Enabled         bool              `json:"enabled"`
	AllowSignUp     bool              `json:"allow_sign_up"`
	AllowedDomains  []string          `json:"allowed_domains"`
	Issuer          string            `json:"issuer"`
	Scopes          []string          `json:"scopes"`
	ClaimMapping    map[string]string `json:"claim_mapping"`
	TrustEmail      bool              `json:"trust_email_verified"`
	DisplayName     string            `json:"display_name"`
}

func viewIn(t *testing.T, r response) providerView {
	t.Helper()
	var v providerView
	if err := json.Unmarshal(r.Body.Data, &v); err != nil || strings.Contains(r.Raw, `"client_secret"`) {
		t.Fatalf("not a provider, or it has a client_secret member: %s", r.Raw)
	}
	return v
}

// wantField wants a validation_failed about field.
func (h *socialHarness) wantField(r response, field string) {
	h.t.Helper()
	h.expect(r, 400, "validation_failed")
	if len(r.Body.Error.Details) != 1 || r.Body.Error.Details[field] == "" {
		h.t.Fatalf("details %v, want %s", r.Body.Error.Details, field)
	}
}

func TestGenericProviderOverHTTP(t *testing.T) {
	h := newGenericHarness(t, true, nil)
	h.allowCallbacks()
	list := "/api/v1/tenants/" + h.tenantID + "/identity-providers"
	const newSecret = "a-replacement-client-secret"
	secrets := []string{socialtest.DefaultClientSecret, newSecret}

	// Creating: an issuer is needed, and its discovery document is read.
	h.wantField(h.putOIDC("acme-sso", M{"client_id": "cid-oidc", "client_secret": newSecret}), "issuer")
	h.wantField(h.putOIDC("acme-sso", h.oidcBody(M{"issuer": "https://id.example/?q=1"})), "issuer")
	h.wantField(h.putOIDC("A%20B", h.oidcBody(nil)), "provider")
	broken := socialtest.NewOIDC(t)
	broken.Fail["discovery"] = 500
	if r := h.expect(h.putOIDC("acme-sso", h.oidcBody(M{"issuer": broken.Issuer})), 422, "provider_discovery_failed"); len(r.Body.Error.Details) != 1 ||
		r.Body.Error.Details["reason"] != "provider_status" {
		t.Fatalf("details of a failed discovery: %s", r.Raw)
	}
	if r := h.expect(h.do("GET", list, adminKey, nil), 200, ""); string(r.Body.Data) != "[]" {
		t.Fatalf("a refused provider was stored: %s", r.Raw)
	}
	made := h.expect(h.putOIDC("acme-sso", h.oidcBody(M{"scopes": []string{"directory"}, "claim_mapping": M{"email": "upn", "name": "display"},
		"trust_email_verified": true, "allow_sign_up": true, "display_name": "Acme SSO"}), "If-None-Match", "*"), 200, "")
	want := providerView{Provider: "acme-sso", ClientID: "cid-oidc", ClientSecretSet: true, Enabled: true, AllowSignUp: true,
		AllowedDomains: []string{}, Issuer: h.oidc.Issuer, Scopes: []string{"openid", "directory"},
		ClaimMapping: map[string]string{"email": "upn", "email_verified": "email_verified", "name": "display"}, TrustEmail: true, DisplayName: "Acme SSO"}
	if v := viewIn(t, made); !reflect.DeepEqual(v, want) {
		t.Fatalf("created %+v, want %+v", v, want)
	}
	tag := made.Header.Get("ETag")
	var views []struct {
		providerView
		ETag string `json:"etag"`
	}
	listed := h.expect(h.do("GET", list, adminKey, nil), 200, "")
	json.Unmarshal(listed.Body.Data, &views)
	if len(views) != 1 || !reflect.DeepEqual(views[0].providerView, want) || tag == "" || views[0].ETag != tag ||
		strings.Contains(listed.Raw, `"client_secret"`) {
		t.Fatalf("tag %q, list %s", tag, listed.Raw)
	}
	h.expect(h.putOIDC("acme-sso", h.oidcBody(nil), "If-None-Match", "*"), 412, "precondition_failed")

	// Updating: what is left out or null stays; empty is a value.
	for _, body := range []M{{}, {"issuer": nil, "scopes": nil, "claim_mapping": nil, "trust_email_verified": nil, "display_name": nil},
		{"issuer": h.oidc.Issuer}} {
		if v := viewIn(t, h.expect(h.putOIDC("acme-sso", body), 200, "")); !reflect.DeepEqual(v, want) {
			t.Fatalf("%v changed the provider to %+v", body, v)
		}
	}
	h.env.Clock.Advance(time.Second)
	upd := h.expect(h.putOIDC("acme-sso", M{"client_secret": newSecret, "scopes": []string{}, "claim_mapping": M{}, "display_name": ""}), 200, "")
	want.Scopes, want.DisplayName = []string{"openid"}, "acme-sso"
	want.ClaimMapping = map[string]string{"email": "email", "email_verified": "email_verified", "name": "name"}
	if v := viewIn(t, upd); !reflect.DeepEqual(v, want) {
		t.Fatalf("updated %+v, want %+v", v, want)
	}
	h.expect(h.putOIDC("acme-sso", M{"display_name": "Stale"}, "If-Match", tag), 412, "precondition_failed")
	upd = h.expect(h.putOIDC("acme-sso", M{"client_secret": socialtest.DefaultClientSecret, "claim_mapping": M{"email": "upn", "name": nil}},
		"If-Match", upd.Header.Get("ETag")), 200, "")
	want.ClaimMapping["email"] = "upn"
	if v := viewIn(t, upd); !reflect.DeepEqual(v, want) {
		t.Fatalf("updated %+v, want %+v", v, want)
	}

	// Refused, each with the field, and nothing changes.
	for _, c := range []struct {
		provider, field string
		body            M
	}{
		{"acme-sso", "issuer", M{"issuer": broken.Issuer, "client_secret": newSecret}},
		{"acme-sso", "issuer", M{"issuer": ""}},
		{"acme-sso", "allow_sign_up", M{"trust_email_verified": false}},
		{"acme-sso", "scopes", M{"scopes": []string{"two words"}}},
		{"acme-sso", "claim_mapping", M{"claim_mapping": M{"email": "sub"}}},
		{"acme-sso", "display_name", M{"display_name": "see https://evil.example"}},
		{"acme-sso", "display_name", M{"display_name": "=?utf-8?q?x?="}},
		{"acme-sso", "allowed_domains", M{"allowed_domains": []string{"example.com"}}},
		{"acme-sso", "client_secret", M{"client_secret": newSecret + "\n"}},
		{"google", "issuer", M{"client_id": "x", "client_secret": newSecret, "issuer": h.oidc.Issuer}},
		{"google", "trust_email_verified", M{"trust_email_verified": false}},
	} {
		h.wantField(h.putOIDC(c.provider, c.body), c.field)
	}
	h.expect(h.putOIDC("acme-sso", M{"claim_mapping": M{"sub": "email"}, "client_secret": newSecret}), 400, "invalid_json")
	h.expect(h.putOIDC("acme-sso", M{"scopes": "openid", "client_secret": newSecret}), 400, "invalid_json")
	listed = h.expect(h.do("GET", list, adminKey, nil), 200, "")
	json.Unmarshal(listed.Body.Data, &views)
	if len(views) != 1 || views[0].ETag != upd.Header.Get("ETag") {
		t.Fatalf("a refused change was stored: %s", listed.Raw)
	}

	// Signing up and in: the answers are those of /auth/login.
	grace := socialtest.OIDCUser{Sub: "s-grace", Name: "Grace", EmailVerified: true, Extra: map[string]any{"upn": "grace@example.com"}}
	ada := socialtest.OIDCUser{Sub: "s-ada", Name: "Ada", EmailVerified: true, Extra: map[string]any{"upn": "ada@example.com"}}
	st := h.startSignIn("acme-sso")
	if !strings.HasPrefix(st.AuthorizationURL, h.oidc.Issuer+"/auth?") {
		t.Fatalf("authorization_url %q", st.AuthorizationURL)
	}
	signUp := h.expect(h.finishSignIn("acme-sso", st, h.consent(st, grace)), 200, "")
	members := func(r response) []string {
		var m map[string]any
		json.Unmarshal(r.Body.Data, &m)
		return slices.Sorted(maps.Keys(m))
	}
	if got, login := members(signUp), members(h.expect(h.login(), 200, "")); !slices.Equal(got, login) {
		t.Fatalf("the finish answers %v, /auth/login %v", got, login)
	}
	graceAccess := signUp.get(t, "access_token")
	h.seen = append(h.seen, graceAccess, signUp.get(t, "refresh_token"))
	if ids := h.identities(graceAccess); len(ids) != 1 || ids[0].Provider != "acme-sso" || ids[0].Email != "grace@example.com" {
		t.Fatalf("grace's identities: %+v", ids)
	}
	st = h.startSignIn("acme-sso")
	h.expect(h.finishSignIn("acme-sso", st, "not-a-code"), 401, "external_sign_in_failed")
	h.expect(h.finishSignIn("acme-sso", st, "not-a-code"), 400, "invalid_external_state")
	st = h.startSignIn("acme-sso")
	h.expect(h.finishSignIn("acme-sso", st, h.consent(st, ada)), 403, "external_account_not_linked")

	// Linking, signing in with the link, and unlinking.
	link := h.parseStart(h.expect(h.startLink("acme-sso", password), 200, ""))
	linked := h.expect(h.do("POST", meExtPath+"/acme-sso/finish", h.access, M{"state": link.State, "code": h.consent(link, ada)}), 201, "")
	ids := h.identities(h.access)
	if len(ids) != 1 || ids[0].Provider != "acme-sso" || ids[0].ID != linked.get(t, "id") || strings.Contains(linked.Raw, "s-ada") {
		t.Fatalf("linked %s, identities %+v", linked.Raw, ids)
	}
	h.expect(h.startLink("acme-sso", password), 409, "conflict")
	st = h.startSignIn("acme-sso")
	in := h.expect(h.finishSignIn("acme-sso", st, h.consent(st, ada)), 200, "")
	h.seen = append(h.seen, in.get(t, "access_token"), in.get(t, "refresh_token"))
	h.expect(h.do("POST", meExtPath+"/"+ids[0].ID+"/remove", h.access, M{"password": password}), 204, "")
	if n := len(h.identities(h.access)); n != 0 {
		t.Fatalf("%d identities after unlinking", n)
	}

	// A name nobody configured, and one that no provider can have.
	for _, name := range []string{"nope-idp", "A%20B"} {
		h.expect(h.do("POST", extPath+"/"+name+"/start", h.client, M{"redirect_uri": socialCallback}), 409, "provider_not_configured")
		h.expect(h.startLink(name, password), 409, "provider_not_configured")
	}

	// The provider goes away: a start needs its discovery document, which is kept for an hour.
	h.env.Clock.Advance(2 * time.Hour)
	h.oidc.Close()
	h.expect(h.do("POST", extPath+"/acme-sso/start", h.client, M{"redirect_uri": socialCallback}), 401, "external_sign_in_failed")
	h.expect(h.do("DELETE", h.idpPath("acme-sso"), adminKey, nil), 204, "")
	h.expect(h.do("POST", extPath+"/acme-sso/start", h.client, M{"redirect_uri": socialCallback}), 409, "provider_not_configured")

	// No secret, and nothing the provider issued, is in an answer or in the log.
	if len(h.oidc.Issued()) == 0 {
		t.Fatal("the provider issued nothing")
	}
	h.seen = append(h.seen, h.oidc.Issued()...)
	h.checkSecrets(append(secrets, h.oidc.Issued()...)...)
}

func TestGenericProvidersOffOverHTTP(t *testing.T) {
	h := newGenericHarness(t, false, nil)
	h.allowCallbacks()
	h.wantField(h.putOIDC("acme-sso", h.oidcBody(nil)), "provider")
	h.expect(h.do("POST", extPath+"/acme-sso/start", h.client, M{"redirect_uri": socialCallback}), 409, "provider_not_configured")
	if h.oidc.Hits("discovery") != 0 {
		t.Fatal("the issuer was contacted")
	}
	h.configure("google", true)
	st := h.startSignIn("google")
	h.expect(h.finishSignIn("google", st, h.consent(st, googleGrace)), 200, "")
}
