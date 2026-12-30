//go:build live

// Package live has the tests of the SDK against a real Chabi. Without the build tag live they
// do not exist, so that no other run shows them as skipped.
//
// Chabi has to be started with CHABI_MFA_KEY (for the MFA step), with
// CHABI_ID_TOKEN_ALG=RS512 (the algorithm of access tokens, so that only token_use tells an
// ID token apart) and with a rate limit that leaves room for the run. The job sdk-go in
// .github/workflows/ci.yml has the settings. No test prints a token.
package live

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/chabi"
)

const callers = 50

func newUser() chabi.Credentials {
	return chabi.Credentials{
		Email: "sdk-go-" + strings.ToLower(rand.Text()) + "@example.com", Password: chabi.NewSecret("correct horse battery staple"),
	}
}

// registrar is either client.
type registrar interface {
	Register(context.Context, chabi.Registration) (*chabi.User, error)
}

func register(t *testing.T, client registrar) (chabi.Credentials, *chabi.User) {
	t.Helper()
	given := newUser()
	return given, must(client.Register(t.Context(), chabi.Registration{Email: given.Email, Password: given.Password, Name: "Ada"}))(t)
}

// signedUp is a new user of the application who has signed in.
func signedUp(t *testing.T, e environment) (chabi.Credentials, *chabi.User, *chabi.Tokens) {
	t.Helper()
	given, user := register(t, e.app)
	return given, user, must(e.app.Login(t.Context(), given))(t)
}

// refused checks that Chabi answered with this status and code.
func refused(t *testing.T, what string, err error, status int, code string) {
	t.Helper()
	var e *chabi.Error
	if !errors.As(err, &e) || !errors.Is(err, chabi.ErrAPI) || e.Status != status || e.Code != code {
		t.Fatalf("%s: got %v, want %d %s", what, err, status, code)
	}
}

// notAccepted checks that a verifier refused a token, and for this reason.
func notAccepted(t *testing.T, what string, v *chabi.Verifier, token, reason string) {
	t.Helper()
	_, err := v.Verify(t.Context(), token)
	var e *chabi.Error
	if !errors.As(err, &e) || !errors.Is(err, chabi.ErrToken) || e.Code != chabi.CodeInvalidToken || e.Reason() != reason {
		t.Fatalf("%s: got %v, want invalid_token because of %q", what, err, reason)
	}
}

// accepted verifies a token, which has to be for this user.
func accepted(t *testing.T, what string, v *chabi.Verifier, token chabi.Secret, user string) *chabi.Claims {
	t.Helper()
	claims, err := v.Verify(t.Context(), token.Reveal())
	if err != nil {
		t.Fatalf("%s: %v (%s)", what, err, reasonOf(err))
	}
	if claims.Subject != user {
		t.Fatalf("%s: the token is for %s, want %s", what, claims.Subject, user)
	}
	return claims
}

func reasonOf(err error) string {
	var e *chabi.Error
	if errors.As(err, &e) {
		return e.Reason()
	}
	return ""
}

// mfaOf is the token for the second step of a sign-in that needs one.
func mfaOf(t *testing.T, err error) chabi.Secret {
	t.Helper()
	var e *chabi.Error
	if !errors.Is(err, chabi.ErrMFARequired) || !errors.As(err, &e) {
		t.Fatalf("got %v, want ErrMFARequired", err)
	}
	token, expiresIn, ok := e.MFA()
	if !ok || token.Reveal() == "" || expiresIn <= 0 {
		t.Fatal("the answer has no MFA token, or no time for it")
	}
	return token
}

func same(a, b chabi.Secret) bool { return a.Reveal() == b.Reveal() }

func TestLiveRegisterAndSignIn(t *testing.T) {
	e := settings(t)
	given, user := register(t, e.app)
	if user.ID == "" || user.Email != given.Email || user.Name != "Ada" || user.EmailVerified {
		t.Errorf("the user is %+v", user)
	}
	_, err := e.app.Register(t.Context(), chabi.Registration{Email: given.Email, Password: given.Password})
	refused(t, "the same address again", err, 409, chabi.CodeEmailTaken)
	_, err = e.app.Login(t.Context(), chabi.Credentials{Email: given.Email, Password: chabi.NewSecret("not the password")})
	refused(t, "a wrong password", err, 401, chabi.CodeInvalidCredentials)

	tokens := must(e.app.Login(t.Context(), given))(t)
	if tokens.AccessToken.Reveal() == "" || tokens.RefreshToken.Reveal() == "" || tokens.SessionID == "" ||
		tokens.ExpiresIn <= 0 || !tokens.ExpiresAt.After(time.Now()) || tokens.User == nil || tokens.User.ID != user.ID || tokens.User.Email != given.Email {
		t.Errorf("the tokens are %v, for %+v", tokens, tokens.User)
	}
}

func TestLiveARealAccessTokenVerifies(t *testing.T) {
	e := settings(t)
	given, user, tokens := signedUp(t, e)
	v := e.verifier(t, e.clientID)
	claims := accepted(t, "the token", v, tokens.AccessToken, user.ID)
	if claims.Issuer != e.issuer || claims.Email != given.Email || len(claims.Audience) != 1 || claims.Audience[0] != e.clientID ||
		claims.ClientID != e.clientID || claims.SessionID != tokens.SessionID || claims.TenantID == "" || !claims.ExpiresAt.After(time.Now()) {
		t.Errorf("the claims are %+v", claims)
	}
	header := http.Header{"Authorization": {"Bearer " + tokens.AccessToken.Reveal()}}
	if claims := must(v.Authenticate(t.Context(), header))(t); claims.Subject != user.ID {
		t.Errorf("Authenticate gave the claims of %s", claims.Subject)
	}
}

func TestLiveATokenOfAnotherApplicationIsRefused(t *testing.T) {
	e := settings(t)
	// Both applications are of one tenant, so its users can sign in to either.
	given, user := register(t, e.app)
	foreign := must(e.other.Login(t.Context(), given))(t)
	accepted(t, "for the other one it is good", e.verifier(t, e.otherClientID), foreign.AccessToken, user.ID)
	notAccepted(t, "here", e.verifier(t, e.clientID), foreign.AccessToken.Reveal(), "aud")
}

func TestLiveARealIDTokenIsRefused(t *testing.T) {
	e := settings(t)
	given, user := register(t, e.app)
	pkce := chabi.NewPKCE()
	authorization := must(e.app.Authorize(t.Context(), chabi.AuthorizeRequest{
		RedirectURI: e.webRedirect, PKCE: pkce, Credentials: &given, Scope: "openid email",
	}))(t)
	tokens := must(e.app.ExchangeCode(t.Context(), chabi.CodeExchange{Code: authorization.Code, RedirectURI: e.webRedirect, Verifier: pkce.Verifier}))(t)
	if tokens.IDToken.Reveal() == "" {
		t.Fatal("there is no ID token")
	}
	v := e.verifier(t, e.clientID)
	accepted(t, "the access token", v, tokens.AccessToken, user.ID)
	notAccepted(t, "the ID token", v, tokens.IDToken.Reveal(), "token_use")
	// Were it another algorithm, a verifier for access tokens alone would refuse it for that.
	if id, access := algorithmOf(t, tokens.IDToken), algorithmOf(t, tokens.AccessToken); id != access {
		t.Errorf("the ID token is %s and the access token %s: start Chabi with CHABI_ID_TOKEN_ALG=%s", id, access, access)
	}
}

func algorithmOf(t *testing.T, token chabi.Secret) string {
	t.Helper()
	head, _, _ := strings.Cut(token.Reveal(), ".")
	var header struct{ Alg string }
	if text, err := base64.RawURLEncoding.DecodeString(head); err != nil || json.Unmarshal(text, &header) != nil {
		t.Fatal("the header of the token cannot be read")
	}
	return header.Alg
}

func TestLiveTamperedTokensAreRefused(t *testing.T) {
	e := settings(t)
	_, user, tokens := signedUp(t, e)
	v := e.verifier(t, e.clientID)
	accepted(t, "as it came", v, tokens.AccessToken, user.ID)
	parts := strings.Split(tokens.AccessToken.Reveal(), ".")
	signature := []byte(parts[2])
	if signature[10] == 'A' {
		signature[10] = 'B'
	} else {
		signature[10] = 'A'
	}
	notAccepted(t, "another signature", v, parts[0]+"."+parts[1]+"."+string(signature), "signature")
	// The signature of this token under the claims of another one.
	_, _, others := signedUp(t, e)
	notAccepted(t, "other claims", v, parts[0]+"."+strings.Split(others.AccessToken.Reveal(), ".")[1]+"."+parts[2], "signature")
	notAccepted(t, "no token at all", v, "not-a-token", "malformed")
}

func TestLiveRefreshRotatesAndReuseEndsTheSession(t *testing.T) {
	e := settings(t)
	_, _, tokens := signedUp(t, e)
	next := must(e.app.Refresh(t.Context(), tokens.RefreshToken))(t)
	if next.RefreshToken.Reveal() == "" || same(next.RefreshToken, tokens.RefreshToken) || same(next.AccessToken, tokens.AccessToken) || next.SessionID != tokens.SessionID {
		t.Error("the refresh did not give new tokens for the same session")
	}
	_, err := e.app.Refresh(t.Context(), tokens.RefreshToken)
	refused(t, "the old one again", err, 401, chabi.CodeRefreshTokenReused)
	// This one was never used. It is refused because the session is gone.
	_, err = e.app.Refresh(t.Context(), next.RefreshToken)
	refused(t, "the new one after that", err, 401, chabi.CodeInvalidRefreshToken)
}

func TestLiveIntrospectionSeesASignOut(t *testing.T) {
	e := settings(t)
	given, user, tokens := signedUp(t, e)
	now := must(e.app.Introspect(t.Context(), tokens.AccessToken))(t)
	if !now.Active || now.Subject != user.ID || now.Email != given.Email || now.ClientID != e.clientID || now.SessionID != tokens.SessionID {
		t.Errorf("before the sign-out: %+v", now)
	}
	// Active says nothing about the application. ClientID does.
	foreign := must(e.other.Login(t.Context(), given))(t)
	if about := must(e.app.Introspect(t.Context(), foreign.AccessToken))(t); !about.Active || about.ClientID != e.otherClientID {
		t.Errorf("a token of the other application: active %t, for %s", about.Active, about.ClientID)
	}

	if err := e.app.Logout(t.Context(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if must(e.app.Introspect(t.Context(), tokens.AccessToken))(t).Active {
		t.Error("the token is active after the sign-out")
	}
	accepted(t, "offline the sign-out is not seen", e.verifier(t, e.clientID), tokens.AccessToken, user.ID)
}

func TestLiveClientCredentials(t *testing.T) {
	e := settings(t)
	tokens := must(e.app.ClientCredentials(t.Context()))(t)
	if tokens.RefreshToken.Reveal() != "" {
		t.Error("there is a refresh token")
	}
	claims := accepted(t, "the application's own token", e.verifier(t, e.clientID), tokens.AccessToken, e.clientID)
	if claims.SessionID != "" || claims.Email != "" {
		t.Errorf("the token has the session %q and the email %q", claims.SessionID, claims.Email)
	}
}

// watched is a transport that notes the requests for new tokens.
type watched struct {
	mu        sync.Mutex
	refreshes []http.Header
}

func (w *watched) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/api/v1/auth/refresh" {
		w.mu.Lock()
		w.refreshes = append(w.refreshes, r.Header.Clone())
		w.mu.Unlock()
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (w *watched) are(t *testing.T, what string, want int) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.refreshes) != want {
		t.Fatalf("%s: Chabi was asked for new tokens %d times, want %d", what, len(w.refreshes), want)
	}
}

// pkceSignIn is a new user of the public application who has signed in with PKCE.
func pkceSignIn(t *testing.T, e environment, w *watched) (*chabi.PublicClient, chabi.Credentials, *chabi.User, *chabi.Tokens) {
	t.Helper()
	config := e.config(e.pkceClientID)
	config.HTTPClient = &http.Client{Transport: w}
	client := must(chabi.NewPublicClient(config))(t)
	given, user := register(t, client)
	return client, given, user, must(client.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, Credentials: &given}))(t)
}

func TestLivePKCESignIn(t *testing.T) {
	e := settings(t)
	client, given, user, tokens := pkceSignIn(t, e, &watched{})
	if tokens.RefreshToken.Reveal() == "" {
		t.Error("there is no refresh token")
	}
	claims := accepted(t, "the token", e.verifier(t, e.pkceClientID), tokens.AccessToken, user.ID)
	if claims.SessionID != tokens.SessionID || claims.ClientID != e.pkceClientID {
		t.Errorf("the claims are %+v", claims)
	}
	if profile := must(client.Profile(t.Context(), tokens.AccessToken))(t); profile.ID != user.ID || profile.Email != given.Email {
		t.Errorf("the profile is %+v", profile)
	}
}

// together runs a function in many goroutines that start at the same time, and gives what
// they returned, which has to be the same token for all.
func together(t *testing.T, what string, do func() (chabi.Secret, error)) chabi.Secret {
	t.Helper()
	var all sync.WaitGroup
	start, tokens, errs := make(chan struct{}), make([]chabi.Secret, callers), make([]error, callers)
	for i := range callers {
		all.Go(func() {
			<-start
			tokens[i], errs[i] = do()
		})
	}
	close(start)
	all.Wait()
	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("%s: %v", what, errs[i])
		}
		if tokens[i].Reveal() == "" || !same(tokens[i], tokens[0]) {
			t.Fatalf("%s: the callers did not all get the same token", what)
		}
	}
	return tokens[0]
}

func TestLiveFiftyGoroutinesCauseOneRefresh(t *testing.T) {
	e, w := settings(t), &watched{}
	client, _, _, tokens := pkceSignIn(t, e, w)
	store := chabi.NewMemoryStore()
	session := must(client.Session(chabi.SessionConfig{Store: store}))(t)
	if err := session.Adopt(t.Context(), tokens); err != nil {
		t.Fatal(err)
	}
	first := together(t, "a session", func() (chabi.Secret, error) { return session.ReplaceAccessToken(t.Context(), tokens.AccessToken) })
	if same(first, tokens.AccessToken) {
		t.Error("the token was not replaced")
	}
	w.are(t, "a session", 1)
	// Had one refresh token been sent twice, Chabi would have ended the session.
	second := must(session.ReplaceAccessToken(t.Context(), first))(t)
	if same(second, first) {
		t.Error("the second refresh gave the same token")
	}
	w.are(t, "a session, the second refresh", 2)

	// At the sign-out Chabi ends it too, not only this program.
	last := must(store.Load(t.Context()))(t)
	if err := session.SignOut(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := session.AccessToken(t.Context()); !errors.Is(err, chabi.ErrSignedOut) {
		t.Errorf("after the sign-out: %v", err)
	}
	if must(e.app.Introspect(t.Context(), second))(t).Active {
		t.Error("the access token is active after the sign-out")
	}
	_, err := client.Refresh(t.Context(), last)
	refused(t, "the last refresh token", err, 401, chabi.CodeInvalidRefreshToken)

	// The same on a server, where the requests of one user meet in the gate.
	_, _, held := signedUp(t, e)
	config, atServer := e.config(e.clientID), &watched{}
	config.HTTPClient = &http.Client{Transport: atServer}
	server := must(chabi.NewConfidentialClient(config, e.secret))(t)
	gate := must(chabi.NewRefreshGate(server.Refresh, chabi.RefreshGateConfig{}))(t)
	user := chabi.WithForwarded(t.Context(), chabi.Forwarded{IP: netip.MustParseAddr("203.0.113.7"), UserAgent: "live test"})
	refresh := func(token chabi.Secret) (chabi.Secret, error) {
		tokens, err := gate.Refresh(user, token, held.SessionID)
		if err != nil {
			return chabi.Secret{}, err
		}
		return tokens.RefreshToken, nil
	}
	next := together(t, "a gate", func() (chabi.Secret, error) { return refresh(held.RefreshToken) })
	atServer.are(t, "a gate", 1)
	must(refresh(next))(t)
	atServer.are(t, "a gate, the second refresh", 2)
	for _, header := range atServer.refreshes {
		if ip, agent := header.Get("X-Forwarded-For"), header.Get("User-Agent"); ip != "203.0.113.7" || agent != "live test" {
			t.Errorf("a refresh was made for %q with %q", ip, agent)
		}
	}
}

func TestLiveTheMFAStepWithARecoveryCode(t *testing.T) {
	e := settings(t)
	given, user, tokens := signedUp(t, e)
	bearer := tokens.AccessToken
	answer, err := e.app.Request(t.Context(), "POST", "/api/v1/users/me/mfa/totp", chabi.RequestOptions{
		Bearer: bearer, Body: map[string]any{"password": given.Password},
	})
	if failure := (*chabi.Error)(nil); errors.As(err, &failure) && failure.Code == "mfa_unavailable" {
		t.Fatal("start Chabi with CHABI_MFA_KEY")
	}
	var setup struct{ Secret string }
	if err != nil || json.Unmarshal(answer, &setup) != nil {
		t.Fatalf("the setup of TOTP failed: %v", err)
	}
	answer = must(e.app.Request(t.Context(), "POST", "/api/v1/users/me/mfa/totp/confirm", chabi.RequestOptions{
		Bearer: bearer, Body: map[string]any{"mfa_code": totp(t, setup.Secret, time.Now())},
	}))(t)
	var confirmed struct {
		Codes []chabi.Secret `json:"recovery_codes"`
	}
	if json.Unmarshal(answer, &confirmed) != nil || len(confirmed.Codes) < 3 {
		t.Fatalf("there are %d recovery codes", len(confirmed.Codes))
	}
	wrong := chabi.NewSecret("000000")

	_, err = e.app.Login(t.Context(), given)
	token := mfaOf(t, err)
	_, err = e.app.LoginMFA(t.Context(), chabi.MFAStep{Token: token, Code: wrong})
	refused(t, "a wrong code", err, 401, chabi.CodeInvalidMFACode)
	// After a wrong code the same token still works, once.
	signedIn := must(e.app.LoginMFA(t.Context(), chabi.MFAStep{Token: token, Code: confirmed.Codes[0]}))(t)
	if signedIn.RefreshToken.Reveal() == "" || signedIn.User == nil || signedIn.User.ID != user.ID {
		t.Errorf("the second step gave %v, for %+v", signedIn, signedIn.User)
	}
	_, err = e.app.LoginMFA(t.Context(), chabi.MFAStep{Token: token, Code: confirmed.Codes[1]})
	refused(t, "the same token again", err, 401, chabi.CodeInvalidMFAToken)

	// The same user in the public application.
	client := must(chabi.NewPublicClient(e.config(e.pkceClientID)))(t)
	_, err = client.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, Credentials: &given})
	step := chabi.MFAStep{Token: mfaOf(t, err), Code: wrong}
	_, err = client.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, MFA: &step})
	refused(t, "a wrong code with PKCE", err, 401, chabi.CodeInvalidMFACode)
	step.Code = confirmed.Codes[2]
	through := must(client.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, MFA: &step}))(t)
	accepted(t, "with PKCE", e.verifier(t, e.pkceClientID), through.AccessToken, user.ID)
}

// The SDK has no typed method for this sign-in, so an application goes through Request.
func TestLiveTheSetUpOfMFAThatATenantRequires(t *testing.T) {
	e := settings(t)
	admin := func(method, path string, body, into any) {
		t.Helper()
		answer := must(e.app.Request(t.Context(), method, "/api/v1/tenants"+path, chabi.RequestOptions{Bearer: e.adminKey, Body: body}))(t)
		if err := json.Unmarshal(answer, into); err != nil {
			t.Fatal(err)
		}
	}
	// A tenant of its own: the rule would end the sessions of the others.
	var tenant struct{ ID string }
	admin("POST", "", map[string]any{"slug": "go-sdk-mfa-" + strings.ToLower(rand.Text()), "name": "MFA required"}, &tenant)
	var policy struct {
		Required string `json:"mfa_required"`
	}
	admin("PATCH", "/"+tenant.ID+"/policy", map[string]any{"mfa_required": "all"}, &policy)
	if policy.Required != "all" {
		t.Fatalf("the tenant's MFA rule is %q", policy.Required)
	}
	type application struct {
		ID     string       `json:"client_id"`
		Secret chabi.Secret `json:"client_secret"`
	}
	var web, native application
	admin("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "web", "type": "confidential"}, &web)
	admin("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "native", "type": "public", "redirect_uris": []string{e.pkceRedirect}}, &native)
	server := e.confidential(t, web.ID, web.Secret)
	program := must(chabi.NewPublicClient(e.config(native.ID)))(t)

	firstCode := func(uri chabi.Secret) chabi.Secret {
		at, err := url.Parse(uri.Reveal())
		if err != nil || at.Scheme != "otpauth" {
			t.Fatal("there is no otpauth URI")
		}
		return chabi.NewSecret(totp(t, at.Query().Get("secret"), time.Now()))
	}
	wrongCode := func(chabi.Secret) chabi.Secret { return chabi.NewSecret("000000") }

	// On a server.
	given, user := register(t, server)
	_, err := server.Login(t.Context(), given)
	refused(t, "the first sign-in", err, 401, "mfa_enrollment_required")
	_, _, wrong := enroll(t.Context(), server, err, wrongCode)
	refused(t, "a wrong first code", wrong, 401, chabi.CodeInvalidMFACode)
	tokens, codes, err := enroll(t.Context(), server, err, firstCode)
	if err != nil || len(codes) < 2 {
		t.Fatalf("the set-up gave %d recovery codes (%v)", len(codes), err)
	}
	accepted(t, "after the set-up", e.verifier(t, web.ID), tokens.AccessToken, user.ID)
	next := must(server.Refresh(t.Context(), tokens.RefreshToken))(t)
	if next.SessionID == "" || next.SessionID != tokens.SessionID {
		t.Errorf("the refresh is of the session %q, want %q", next.SessionID, tokens.SessionID)
	}
	// From now on it is the usual second step.
	_, err = server.Login(t.Context(), given)
	must(server.LoginMFA(t.Context(), chabi.MFAStep{Token: mfaOf(t, err), Code: codes[0]}))(t)

	// In a program on the user's computer.
	given, user = register(t, program)
	_, err = program.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, Credentials: &given})
	refused(t, "the first sign-in with PKCE", err, 401, "mfa_enrollment_required")
	tokens, _, err = enroll(t.Context(), program, err, firstCode)
	if err != nil {
		t.Fatal(err)
	}
	session := must(program.Session(chabi.SessionConfig{}))(t)
	if err := session.Adopt(t.Context(), tokens); err != nil {
		t.Fatal(err)
	}
	replaced := must(session.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)
	accepted(t, "a session after the set-up", e.verifier(t, native.ID), replaced, user.ID)
}

// The values go through a real Chabi with every digit, and into the token of an application that
// lists the fields.
func TestLiveUserFields(t *testing.T) {
	const largest = 9007199254740991
	e := settings(t)
	admin := func(method, path string, body, into any) {
		t.Helper()
		answer := must(e.app.Request(t.Context(), method, "/api/v1/tenants"+path, chabi.RequestOptions{Bearer: e.adminKey, Body: body}))(t)
		if err := json.Unmarshal(answer, into); err != nil {
			t.Fatal(err)
		}
	}
	// A tenant of its own: a field that is required would stop the other tests.
	var tenant struct{ ID string }
	admin("POST", "", map[string]any{"slug": "go-sdk-fields-" + strings.ToLower(rand.Text()), "name": "User fields"}, &tenant)
	for _, field := range []map[string]any{
		{"name": "team", "label": "Team", "type": "string", "options": []string{"Research", "Sales"}, "edit": "user", "required_at_sign_up": true},
		{"name": "badge", "label": "Badge number", "type": "integer", "edit": "user"},
		{"name": "remote", "label": "Works remotely", "type": "boolean", "edit": "user"},
		{"name": "level", "label": "Level", "type": "integer", "edit": "admin"},
	} {
		admin("POST", "/"+tenant.ID+"/user-fields", field, &struct{}{})
	}
	var web, native struct {
		ID     string       `json:"client_id"`
		Secret chabi.Secret `json:"client_secret"`
	}
	admin("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "web", "type": "confidential", "token_fields": []string{"badge", "remote"}}, &web)
	admin("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "native", "type": "public", "redirect_uris": []string{e.pkceRedirect}}, &native)
	server := e.confidential(t, web.ID, web.Secret)
	program := must(chabi.NewPublicClient(e.config(native.ID)))(t)

	for name, client := range map[string]interface {
		SignUpFields(context.Context) ([]chabi.SignUpField, error)
	}{"a server": server, "a program": program} {
		list := must(client.SignUpFields(t.Context()))(t)
		// By name: Chabi can give fields that were made in the same millisecond in any order.
		fields := map[string]chabi.SignUpField{}
		for _, field := range list {
			fields[field.Name] = field
		}
		team := fields["team"]
		if len(list) != 3 || team.Type != chabi.FieldString || !team.RequiredAtSignUp || len(team.Options) != 2 ||
			fields["badge"].Type != chabi.FieldInteger || fields["remote"].Type != chabi.FieldBoolean {
			t.Errorf("%s: the sign-up fields are %+v", name, list)
		}
	}
	has := func(what string, got, want map[string]any) {
		t.Helper()
		if !maps.Equal(got, want) {
			t.Errorf("%s: the fields are %#v, want %#v", what, got, want)
		}
	}
	refusedField := func(what, name string, err error) {
		t.Helper()
		refused(t, what, err, 400, chabi.CodeValidationFailed)
		var e *chabi.Error
		if errors.As(err, &e); e.Details()["fields."+name] == "" {
			t.Errorf("%s: the details do not name the field", what)
		}
	}

	given := newUser()
	registration := chabi.Registration{Email: given.Email, Password: given.Password, Name: "Ada"}
	_, err := server.Register(t.Context(), registration)
	refusedField("without a field that is required", "team", err)
	registration.Fields = map[string]any{"team": "Research", "badge": largest + 1}
	_, err = server.Register(t.Context(), registration)
	refusedField("a number that is too large", "badge", err)
	registration.Fields = map[string]any{"team": "Research", "badge": largest, "remote": false}
	all := map[string]any{"team": "Research", "badge": int64(largest), "remote": false}
	user := must(server.Register(t.Context(), registration))(t)
	has("the new user", user.Fields, all)

	tokens := must(server.Login(t.Context(), given))(t)
	has("the user who signed in", tokens.User.Fields, all)
	claims := accepted(t, "the token", e.verifier(t, web.ID), tokens.AccessToken, user.ID)
	has("the token", claims.Fields, map[string]any{"badge": int64(largest), "remote": false})
	profile := must(server.UpdateProfile(t.Context(), tokens.AccessToken, chabi.ProfileUpdate{Fields: map[string]any{"badge": -largest, "remote": nil}}))(t)
	has("the changed profile", profile.Fields, map[string]any{"team": "Research", "badge": int64(-largest)})
	has("the profile", must(server.Profile(t.Context(), tokens.AccessToken))(t).Fields, profile.Fields)
	_, err = server.UpdateProfile(t.Context(), tokens.AccessToken, chabi.ProfileUpdate{Fields: map[string]any{"level": 1}})
	refusedField("a field that administrators set", "level", err)

	// An application that lists none.
	through := must(program.SignInWithPKCE(t.Context(), chabi.AuthorizeRequest{RedirectURI: e.pkceRedirect, Credentials: &given}))(t)
	if claims := accepted(t, "with PKCE", e.verifier(t, native.ID), through.AccessToken, user.ID); claims.Fields == nil || len(claims.Fields) != 0 {
		t.Errorf("the token of an application that lists no fields has %#v", claims.Fields)
	}
}

// enroll is what sdk/go/README.md shows ("When the tenant requires MFA"): keep them the same.
func enroll(ctx context.Context, client requester, signInError error, firstCode func(otpauthURI chabi.Secret) chabi.Secret) (*chabi.Tokens, []chabi.Secret, error) {
	var e *chabi.Error
	if !errors.As(signInError, &e) || e.Code != "mfa_enrollment_required" {
		return nil, nil, signInError
	}
	token := chabi.NewSecret(e.Details()["enrollment_token"]) // good for 10 minutes
	answer, err := client.Request(ctx, "POST", "/api/v1/auth/login/mfa/enroll", chabi.RequestOptions{
		Body: map[string]any{"enrollment_token": token},
	})
	if err != nil {
		return nil, nil, err
	}
	var setup struct {
		URI chabi.Secret `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(answer, &setup); err != nil {
		return nil, nil, err
	}
	answer, err = client.Request(ctx, "POST", "/api/v1/auth/login/mfa", chabi.RequestOptions{
		Body: map[string]any{"enrollment_token": token, "mfa_code": firstCode(setup.URI)},
	})
	if err != nil {
		return nil, nil, err // after invalid_mfa_code, this call can be made again with another code
	}
	var signedIn struct {
		AccessToken   chabi.Secret   `json:"access_token"`
		ExpiresIn     int            `json:"expires_in"`
		RefreshToken  chabi.Secret   `json:"refresh_token"`
		SessionID     string         `json:"session_id"`
		RecoveryCodes []chabi.Secret `json:"recovery_codes"`
	}
	if err := json.Unmarshal(answer, &signedIn); err != nil {
		return nil, nil, err
	}
	life := time.Duration(signedIn.ExpiresIn) * time.Second
	return &chabi.Tokens{
		AccessToken: signedIn.AccessToken, ExpiresIn: life, ExpiresAt: time.Now().Add(life),
		RefreshToken: signedIn.RefreshToken, SessionID: signedIn.SessionID,
	}, signedIn.RecoveryCodes, nil
}

type requester interface { // both clients
	Request(ctx context.Context, method, path string, options chabi.RequestOptions) (json.RawMessage, error)
}

// totp is the code an authenticator app shows: HMAC-SHA-1, 30 seconds, 6 digits.
func totp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil {
		t.Fatal("the TOTP secret is not base32")
	}
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	from := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[from:from+4])&0x7fffffff%1_000_000)
}
