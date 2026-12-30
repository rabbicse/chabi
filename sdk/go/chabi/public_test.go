package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

const (
	redirectURI  = "https://app.example.com/cb"
	goodPassword = "a long enough password"
)

func newPublic(t *testing.T, config ClientConfig) *PublicClient {
	t.Helper()
	client, err := NewPublicClient(config)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func publicOf(t *testing.T, c *fakechabi.Chabi) *PublicClient {
	t.Helper()
	return newPublic(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID})
}

func credentialsOf(u fakechabi.User) Credentials {
	return Credentials{Email: u.Email, Password: NewSecret(u.Password)}
}

func signInOf(u fakechabi.User) AuthorizeRequest {
	credentials := credentialsOf(u)
	return AuthorizeRequest{RedirectURI: redirectURI, Credentials: &credentials}
}

// lastTo is the newest request for a route.
func lastTo(t *testing.T, c *fakechabi.Chabi, route string) fakechabi.Request {
	t.Helper()
	requests := c.RequestsTo(route)
	if len(requests) == 0 {
		t.Fatalf("nothing was sent to %s", route)
	}
	return requests[len(requests)-1]
}

// sentTo checks the whole body of the newest request for a route.
func sentTo(t *testing.T, c *fakechabi.Chabi, route string, want map[string]any) {
	t.Helper()
	if got := lastTo(t, c, route).Body; !reflect.DeepEqual(got, want) {
		t.Errorf("%s got the body %v, want %v", route, got, want)
	}
}

// must is the result of a call that has to work.
func must[T any](result T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
}

// notSent checks that a call failed as a mistake of the program, which is no *Error, and
// that Chabi has seen no more than the given number of requests.
func notSent(t *testing.T, what string, c *fakechabi.Chabi, before int, err error, markers ...string) {
	t.Helper()
	var e *Error
	if err == nil || errors.As(err, &e) {
		t.Errorf("%s: got %v, want an error that is no *Error", what, err)
		return
	}
	noMarkerIn(t, err, markers...)
	if sent := len(c.Requests()); sent != before {
		t.Errorf("%s: %d requests were sent", what, sent-before)
	}
}

func TestRegisterLoginProfileLogout(t *testing.T) {
	c := fakechabi.NewWith(t, fakechabi.Options{TrackDevices: true})
	client := publicOf(t, c)
	if client.Origin() != c.URL {
		t.Errorf("the origin is %q, want %q", client.Origin(), c.URL)
	}

	user := must(client.Register(t.Context(), Registration{Email: "new@example.com", Password: NewSecret(goodPassword), Name: "New"}))(t)
	if user.ID == "" || user.Email != "new@example.com" || user.Name != "New" || user.EmailVerified || !strings.Contains(string(user.Raw), `"status":"active"`) {
		t.Errorf("registered %+v", *user)
	}
	sentTo(t, c, fakechabi.Register, map[string]any{"client_id": c.ClientID, "email": "new@example.com", "password": goodPassword, "name": "New"})
	must(client.Register(t.Context(), Registration{Email: "other@example.com", Password: NewSecret(goodPassword)}))(t)
	sentTo(t, c, fakechabi.Register, map[string]any{"client_id": c.ClientID, "email": "other@example.com", "password": goodPassword})
	_, err := client.Register(t.Context(), Registration{Email: "new@example.com", Password: NewSecret(goodPassword)})
	failed(t, err, ErrAPI, CodeEmailTaken)

	now := time.Now()
	clocked := newPublic(t, ClientConfig{BaseURL: c.URL + "/", ClientID: c.ClientID, Now: func() time.Time { return now }})
	tokens := must(clocked.Login(t.Context(), credentialsOf(c.User)))(t)
	sentTo(t, c, fakechabi.Login, map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password})
	if strings.Count(tokens.AccessToken.Reveal(), ".") != 2 || !strings.HasPrefix(tokens.RefreshToken.Reveal(), "rt_") || tokens.TokenType != "Bearer" ||
		tokens.ExpiresIn != 15*time.Minute || !tokens.ExpiresAt.Equal(now.Add(15*time.Minute)) || tokens.RefreshExpiresIn != 30*24*time.Hour ||
		tokens.SessionID == "" || tokens.Scope != "" || tokens.IDToken.Reveal() != "" || tokens.User == nil || tokens.User.ID != c.User.ID || !tokens.User.EmailVerified {
		t.Errorf("the tokens are %+v with the user %+v", *tokens, tokens.User)
	}
	// Such a reading may stand still while a computer sleeps, and the token would look fresh.
	if tokens.ExpiresAt != tokens.ExpiresAt.Round(0) {
		t.Error("ExpiresAt has a monotonic reading")
	}
	if !strings.Contains(tokens.Raw.Reveal(), tokens.RefreshToken.Reveal()) {
		t.Error("Raw is not the answer")
	}

	// The device: its token is shown once, and is what names the device the next time.
	if tokens.Device == nil || tokens.Device.ID == "" || tokens.Device.Token.Reveal() == "" {
		t.Fatalf("the device is %+v", tokens.Device)
	}
	again := credentialsOf(c.User)
	again.DeviceToken = tokens.Device.Token
	second := must(client.Login(t.Context(), again))(t)
	if second.Device == nil || second.Device.ID != tokens.Device.ID || second.Device.Token.Reveal() != "" {
		t.Errorf("the known device is %+v", second.Device)
	}
	sentTo(t, c, fakechabi.Login, map[string]any{
		"client_id": c.ClientID, "email": c.User.Email, "password": c.User.Password, "device_token": tokens.Device.Token.Reveal(),
	})

	profile := must(client.Profile(t.Context(), tokens.AccessToken))(t)
	if profile.ID != c.User.ID || profile.Email != c.User.Email || profile.Name != "Ada" || !slices.Equal(profile.Roles, c.User.Roles) ||
		!slices.Equal(profile.Permissions, c.User.Permissions) || !strings.Contains(string(profile.Raw), `"roles"`) {
		t.Errorf("the profile is %+v", *profile)
	}
	if got := lastTo(t, c, fakechabi.Me); got.Header.Get("Authorization") != "Bearer "+tokens.AccessToken.Reveal() || len(got.Body) != 0 {
		t.Errorf("the profile was asked for with %q and %v", got.Header.Get("Authorization"), got.Body)
	}

	if err := client.Logout(t.Context(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	sentTo(t, c, fakechabi.Logout, map[string]any{"client_id": c.ClientID, "refresh_token": tokens.RefreshToken.Reveal()})
	_, err = client.Profile(t.Context(), tokens.AccessToken)
	failed(t, err, ErrAPI, CodeInvalidToken)
	_, err = client.Login(t.Context(), Credentials{Email: c.User.Email, Password: NewSecret("wrong-MARKER")})
	noMarkerIn(t, failed(t, err, ErrAPI, CodeInvalidCredentials), "wrong-MARKER")
}

func TestTheSecondStepIsErrMFARequired(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	tokens, err := client.Login(t.Context(), credentialsOf(c.MFAUser))
	token, expiresIn, ok := failed(t, err, ErrMFARequired, CodeMFARequired).MFA()
	if tokens != nil || !ok || expiresIn != 5*time.Minute {
		t.Fatalf("the second step is %v, %v with %v", expiresIn, ok, tokens)
	}

	_, err = client.LoginMFA(t.Context(), MFAStep{Token: token, Code: NewSecret("000000")})
	if wrong := failed(t, err, ErrAPI, CodeInvalidMFACode); errors.Is(wrong, ErrMFARequired) {
		t.Error("a wrong code is reported as the need for a second step")
	}
	sentTo(t, c, fakechabi.LoginMFA, map[string]any{"client_id": c.ClientID, "mfa_token": token.Reveal(), "mfa_code": "000000"})

	// The same token is good for another try.
	step := MFAStep{Token: token, Code: NewSecret(c.MFAUser.MFACode), DeviceToken: NewSecret("dev_1"), RememberDevice: true}
	tokens = must(client.LoginMFA(t.Context(), step))(t)
	sentTo(t, c, fakechabi.LoginMFA, map[string]any{
		"client_id": c.ClientID, "mfa_token": token.Reveal(), "mfa_code": c.MFAUser.MFACode, "device_token": "dev_1", "remember_device": true,
	})
	if tokens.User == nil || tokens.User.Email != c.MFAUser.Email {
		t.Errorf("signed in as %+v", tokens.User)
	}
	_, err = client.LoginMFA(t.Context(), step)
	failed(t, err, ErrAPI, CodeInvalidMFAToken)
}

func TestRefreshRotates(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	first := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	second := must(client.Refresh(t.Context(), first.RefreshToken))(t)
	sentTo(t, c, fakechabi.Refresh, map[string]any{"client_id": c.ClientID, "refresh_token": first.RefreshToken.Reveal()})
	if second.RefreshToken.Reveal() == first.RefreshToken.Reveal() || second.SessionID != first.SessionID || second.AccessToken.Reveal() == first.AccessToken.Reveal() || second.User != nil {
		t.Errorf("refreshed to %+v", *second)
	}
	must(client.Profile(t.Context(), second.AccessToken))(t)

	_, err := client.Refresh(t.Context(), first.RefreshToken)
	failed(t, err, ErrAPI, CodeRefreshTokenReused)
	_, err = client.Refresh(t.Context(), second.RefreshToken)
	failed(t, err, ErrAPI, CodeInvalidRefreshToken)
}

func TestPKCESignIn(t *testing.T) {
	c := fakechabi.NewWith(t, fakechabi.Options{TrackDevices: true})
	client := publicOf(t, c)

	// signIn does one and checks what Chabi got: exactly these members, besides those of
	// every authorization request.
	seen := map[string]bool{}
	signIn := func(r AuthorizeRequest, extra map[string]any) *Tokens {
		t.Helper()
		before := len(c.Requests())
		tokens := must(client.SignInWithPKCE(t.Context(), r))(t)
		requests := c.Requests()[before:]
		if len(requests) != 2 || requests[0].Path != fakechabi.Authorize || requests[1].Path != fakechabi.Token {
			t.Fatalf("a sign-in made the requests %+v", requests)
		}
		asked, exchanged := requests[0].Body, requests[1].Body
		state, _ := asked["state"].(string)
		challenge, _ := asked["code_challenge"].(string)
		verifier, _ := exchanged["code_verifier"].(string)
		want := map[string]any{
			"client_id": c.ClientID, "redirect_uri": redirectURI, "response_type": "code", "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
		}
		maps.Copy(want, extra)
		if !reflect.DeepEqual(asked, want) {
			t.Errorf("asked for a code with %v, want %v", asked, want)
		}
		if len(state) != 22 || len(verifier) != 43 || challengeOf(NewSecret(verifier)) != challenge {
			t.Errorf("the state is %q, the verifier %q, the challenge %q", state, verifier, challenge)
		}
		for _, value := range []string{state, challenge, verifier} {
			if seen[value] {
				t.Errorf("%q was used before", value)
			}
			seen[value] = true
		}
		code, _ := exchanged["code"].(string)
		want = map[string]any{"grant_type": "authorization_code", "client_id": c.ClientID, "code": code, "redirect_uri": redirectURI, "code_verifier": verifier}
		if !strings.HasPrefix(code, "code_") || !reflect.DeepEqual(exchanged, want) {
			t.Errorf("exchanged the code with %v, want %v", exchanged, want)
		}
		for _, r := range requests {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("%s got an Authorization header", r.Path)
			}
		}
		return tokens
	}

	password := map[string]any{"email": c.User.Email, "password": c.User.Password}
	tokens := signIn(signInOf(c.User), password)
	if profile := must(client.Profile(t.Context(), tokens.AccessToken))(t); profile.Email != c.User.Email {
		t.Errorf("signed in as %s", profile.Email)
	}
	// Chabi names the device in the first of the two answers, and shows its token once.
	if tokens.Device == nil || tokens.Device.ID == "" || !strings.HasPrefix(tokens.Device.Token.Reveal(), "dev_") {
		t.Fatalf("the device was lost: %+v", tokens.Device)
	}

	known := signInOf(c.User)
	known.Credentials.DeviceToken = tokens.Device.Token
	known.Scope, known.Nonce = "openid email", "n-1"
	withID := signIn(known, map[string]any{
		"email": c.User.Email, "password": c.User.Password, "device_token": tokens.Device.Token.Reveal(), "scope": "openid email", "nonce": "n-1",
	})
	if withID.Device == nil || withID.Device.ID != tokens.Device.ID || withID.Scope != "openid email" || strings.Count(withID.IDToken.Reveal(), ".") != 2 {
		t.Errorf("signed in with openid: %+v", *withID)
	}

	// A user with MFA: the first call exchanges nothing, and the second goes without the password.
	exchanges := len(c.RequestsTo(fakechabi.Token))
	_, err := client.SignInWithPKCE(t.Context(), signInOf(c.MFAUser))
	token, _, _ := failed(t, err, ErrMFARequired, CodeMFARequired).MFA()
	step := MFAStep{Token: token, Code: NewSecret("000000"), RememberDevice: true}
	_, err = client.SignInWithPKCE(t.Context(), AuthorizeRequest{RedirectURI: redirectURI, MFA: &step})
	failed(t, err, ErrAPI, CodeInvalidMFACode)
	if len(c.RequestsTo(fakechabi.Token)) != exchanges {
		t.Error("a sign-in that is not finished exchanged a code")
	}
	step.Code = NewSecret(c.MFAUser.MFACode)
	signIn(AuthorizeRequest{RedirectURI: redirectURI, MFA: &step}, map[string]any{"mfa_token": token.Reveal(), "mfa_code": c.MFAUser.MFACode, "remember_device": true})

	// The two halves by hand, as a server does that keeps the verifier in between.
	r := signInOf(c.User)
	r.PKCE = NewPKCE()
	authorization := must(client.Authorize(t.Context(), r))(t)
	asked := lastTo(t, c, fakechabi.Authorize).Body
	if asked["code_challenge"] != r.PKCE.Challenge || authorization.State.Reveal() != asked["state"] || authorization.Issuer != c.Issuer ||
		authorization.RedirectURI != redirectURI || !strings.Contains(authorization.RedirectTo.Reveal(), authorization.Code.Reveal()) ||
		authorization.ExpiresIn != time.Minute || authorization.Device == nil || !strings.Contains(authorization.Raw.Reveal(), `"iss"`) {
		t.Errorf("the authorization is %+v for %v", *authorization, asked)
	}
	exchange := CodeExchange{Code: authorization.Code, RedirectURI: redirectURI, Verifier: NewPKCE().Verifier}
	_, err = client.ExchangeCode(t.Context(), exchange)
	failed(t, err, ErrAPI, CodeInvalidGrant)
	r.PKCE = NewPKCE()
	authorization = must(client.Authorize(t.Context(), r))(t)
	exchange = CodeExchange{Code: authorization.Code, RedirectURI: redirectURI, Verifier: r.PKCE.Verifier}
	must(client.ExchangeCode(t.Context(), exchange))(t)
	_, err = client.ExchangeCode(t.Context(), exchange)
	failed(t, err, ErrAPI, CodeInvalidGrant)

	// SignInWithPKCE makes its own pair, and says so instead of dropping the given one.
	before := len(c.Requests())
	for what, pkce := range map[string]PKCE{"a pair": NewPKCE(), "only a verifier": {Verifier: NewSecret("v")}, "only a challenge": {Challenge: "c"}, "only a method": {Method: "S256"}} {
		r := signInOf(c.User)
		r.PKCE = pkce
		_, err := client.SignInWithPKCE(t.Context(), r)
		notSent(t, what, c, before, err)
	}
	for what, pkce := range map[string]PKCE{"no pair": {}, "no challenge": {Method: "S256"}, "another method": {Challenge: "c", Method: "plain"}, "no method": {Challenge: "c"}} {
		r := signInOf(c.User)
		r.PKCE = pkce
		_, err := client.Authorize(t.Context(), r)
		notSent(t, what, c, before, err)
	}
}

func TestRequestReachesOtherRoutes(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)

	data := must(client.Request(t.Context(), "GET", fakechabi.Me+"?x=1", RequestOptions{Bearer: tokens.AccessToken}))(t)
	var me map[string]any
	if err := json.Unmarshal(data, &me); err != nil || me["id"] != c.User.ID || me["status"] != "active" {
		t.Errorf("got %s (%v)", data, err)
	}
	if got := lastTo(t, c, fakechabi.Me); got.Header.Get("Authorization") != "Bearer "+tokens.AccessToken.Reveal() || got.URI != fakechabi.Me+"?x=1" || len(got.Body) != 0 {
		t.Errorf("sent %+v", got)
	}

	for what, call := range map[string]struct {
		method, path string
		options      RequestOptions
		code         string
	}{
		"a token that is none": {"GET", fakechabi.Me, RequestOptions{Bearer: NewSecret("BEARER-MARKER")}, CodeInvalidToken},
		"no token":             {"GET", fakechabi.Me, RequestOptions{}, CodeUnauthenticated},
		"no such route":        {"DELETE", "/api/v1/nothing-here", RequestOptions{}, "route_not_found"},
	} {
		_, err := client.Request(t.Context(), call.method, call.path, call.options)
		noMarkerIn(t, failed(t, err, ErrAPI, call.code), "MARKER")
		if what == "no token" && len(lastTo(t, c, call.path).Body) != 0 {
			t.Error("a call without a body got one")
		}
	}

	// Whatever a body is made of, what arrives is its JSON form. Without a bearer token it
	// also has the client ID, and this client's own.
	type login struct {
		Email    string `json:"email"`
		Password Secret `json:"password"`
		Note     string `json:"-"`
	}
	want := map[string]any{"email": c.User.Email, "password": c.User.Password}
	text, _ := json.Marshal(want)
	given := maps.Clone(want)
	withID := maps.Clone(want)
	withID["client_id"] = c.ClientID
	other := maps.Clone(want)
	other["client_id"] = "app_other"
	for what, body := range map[string]any{
		"a map": given, "a struct": login{c.User.Email, NewSecret(c.User.Password), "NOTE"}, "a pointer": &login{c.User.Email, NewSecret(c.User.Password), "NOTE"},
		"JSON text": json.RawMessage(text), "a marshaler": marshaled(text),
	} {
		data := must(client.Request(t.Context(), "POST", fakechabi.Login, RequestOptions{Body: body}))(t)
		if !strings.Contains(string(data), `"access_token"`) {
			t.Errorf("%s: got %s", what, data)
		}
		sentTo(t, c, fakechabi.Login, withID)
		if got := lastTo(t, c, fakechabi.Login).Header; got.Get("Authorization") != "" || got.Get("Content-Type") != "application/json" {
			t.Errorf("%s: the headers are %v", what, got)
		}
		for _, options := range []RequestOptions{{NoIdentify: true}, {Bearer: tokens.AccessToken}, {Bearer: tokens.AccessToken, NoIdentify: true}} {
			options.Body = body
			_, err := client.Request(t.Context(), "POST", fakechabi.Login, options)
			failed(t, err, ErrAPI, CodeInvalidClient)
			sentTo(t, c, fakechabi.Login, want)
		}
	}
	if !reflect.DeepEqual(given, want) {
		t.Errorf("the application's own map became %v", given)
	}
	must(client.Request(t.Context(), "POST", fakechabi.Login, RequestOptions{Body: other}))(t)
	sentTo(t, c, fakechabi.Login, withID)
	// A number keeps its digits, also when the client ID is added.
	client.Request(t.Context(), "POST", "/other", RequestOptions{Body: json.RawMessage(`{"n": 12345678901234567890, "t": "<&>"}`)})
	if got := lastTo(t, c, "/other").Body; fmt.Sprintf("%.0f", got["n"]) != fmt.Sprintf("%.0f", 12345678901234567890.0) || got["t"] != "<&>" || got["client_id"] != c.ClientID {
		t.Errorf("the body arrived as %v", got)
	}

	// An answer without a body, here and at Logout, is no data and no error.
	data, err := client.Request(t.Context(), "POST", fakechabi.Logout, RequestOptions{Body: map[string]any{"refresh_token": tokens.RefreshToken}})
	if data != nil || err != nil {
		t.Errorf("a 204 gave %q, %v", data, err)
	}

	before := len(c.Requests())
	for what, call := range map[string]struct {
		method, path string
		body         any
	}{
		"another method": {"TRACE", fakechabi.Me, nil}, "a method in lower case": {"get", fakechabi.Me, nil}, "no method": {"", fakechabi.Me, nil},
		"no slash": {"GET", "api/v1/users/me", nil}, "a path that leads out": {"GET", "/api/../x", nil},
		"a body with no JSON form": {"POST", fakechabi.Login, func() {}}, "a marshaler that fails": {"POST", fakechabi.Login, quotingBody{}},
		"a body for GET": {"GET", fakechabi.Me, given},
	} {
		_, err := client.Request(t.Context(), call.method, call.path, RequestOptions{Body: call.body})
		notSent(t, what, c, before, err, "MARKER")
	}
}

// marshaled is a body that writes itself.
type marshaled string

func (m marshaled) MarshalJSON() ([]byte, error) { return []byte(m), nil }

// changing is a body whose JSON form is another one each time.
type changing struct{ forms *[]string }

func (c changing) MarshalJSON() ([]byte, error) {
	form := (*c.forms)[0]
	if len(*c.forms) > 1 {
		*c.forms = (*c.forms)[1:]
	}
	return []byte(form), nil
}

func TestThePublicClientHasNoPlaceForASecret(t *testing.T) {
	secretName := regexp.MustCompile(`(?i)secret|authorization|password|credential|token|header`)
	for field := range reflect.TypeFor[ClientConfig]().Fields() {
		if secretName.MatchString(field.Name) || field.Type == reflect.TypeFor[Secret]() {
			t.Errorf("ClientConfig has the field %s", field.Name)
		}
	}
	for what, config := range map[string]ClientConfig{
		"no client ID": {BaseURL: "https://id.example.com"}, "no base URL": {ClientID: "app"}, "plain http": {BaseURL: "http://id.example.com", ClientID: "app"},
		"an issuer of slashes": {BaseURL: "https://id.example.com", ClientID: "app", Issuer: "//"}, "a negative timeout": {BaseURL: "https://id.example.com", ClientID: "app", Timeout: -1},
	} {
		if client, err := NewPublicClient(config); err == nil || client != nil {
			t.Errorf("%s was accepted", what)
		}
	}

	c := fakechabi.New(t)
	client := publicOf(t, c)
	// Everything the client can do, once.
	must(client.Register(t.Context(), Registration{Email: "new@example.com", Password: NewSecret(goodPassword)}))(t)
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	tokens = must(client.Refresh(t.Context(), tokens.RefreshToken))(t)
	must(client.Profile(t.Context(), tokens.AccessToken))(t)
	must(client.SignInWithPKCE(t.Context(), signInOf(c.User)))(t)
	_, err := client.Login(t.Context(), credentialsOf(c.MFAUser))
	mfaToken, _, _ := failed(t, err, ErrMFARequired, CodeMFARequired).MFA()
	must(client.LoginMFA(t.Context(), MFAStep{Token: mfaToken, Code: NewSecret(c.MFAUser.MFACode)}))(t)
	must(client.Request(t.Context(), "POST", fakechabi.Login, RequestOptions{Body: passwordOf(c, c.User.Password)}))(t)
	if err := client.Logout(t.Context(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	noSecret := func() {
		t.Helper()
		for _, r := range c.Requests() {
			for name := range r.Body {
				if strings.Contains(strings.ToLower(strings.ReplaceAll(name, "ſ", "s")), "secret") {
					t.Errorf("%s got the member %s", r.Path, name)
				}
			}
			if header := r.Header.Get("Authorization"); header != "" && (r.Path != fakechabi.Me || !strings.HasPrefix(header, "Bearer ")) {
				t.Errorf("%s got the header %q", r.Path, header)
			}
		}
	}
	noSecret()

	bodies := map[string]any{}
	for _, name := range []string{
		"client_secret", "Client_Secret", "CLIENT_SECRET", "clientSecret", "CLIENTSECRET", "client_ſecret", "clientſecret",
		"sign_in_client_secret", "Sign_In_Client_ſecret", "signInClientSecret",
	} {
		body := map[string]any{"email": c.User.Email, name: "SECRET-MARKER"}
		text, _ := json.Marshal(body)
		bodies["a map with "+name] = body
		bodies["JSON text with "+name] = json.RawMessage(text)
		bodies["a marshaler with "+name] = marshaled(text)
	}
	bodies["a struct"] = struct {
		Email  string `json:"email"`
		Secret string `json:"client_secret"`
	}{c.User.Email, "SECRET-MARKER"}
	bodies["a struct without tags"] = struct{ ClientSecret string }{"SECRET-MARKER"}
	bodies["a pointer to a struct"] = &struct{ ClientSecret *string }{}
	bodies["an escaped name"] = json.RawMessage(`{"client_\u0073ecret":"SECRET-MARKER"}`)
	bodies["a name that is there twice"] = json.RawMessage(` {"client_secret":"SECRET-MARKER","client_secret":null}`)
	before := len(c.Requests())
	ways := map[string]RequestOptions{"with the client ID": {}, "without identification": {NoIdentify: true}, "with a bearer token": {Bearer: NewSecret("x")}}
	for way, options := range ways {
		for what, body := range bodies {
			options.Body = body
			_, err := client.Request(t.Context(), "POST", fakechabi.Login, options)
			notSent(t, what+", "+way, c, before, err, "MARKER")
		}
	}

	// What is checked is what is sent, also when the body is another one each time it is read.
	for way, options := range ways {
		for _, forms := range [][]string{{`{}`, `{"client_secret":"SECRET-MARKER"}`}, {`{}`, `{}`, `{"client_secret":"SECRET-MARKER"}`}} {
			before := len(c.Requests())
			options.Body = changing{&forms}
			client.Request(t.Context(), "POST", "/other", options)
			if len(c.Requests()) != before+1 {
				t.Errorf("%s: a good body was not sent", way)
			}
		}
	}
	for _, r := range c.RequestsTo("/other") {
		for name := range r.Body {
			if name != "client_id" {
				t.Errorf("the member %s was sent unchecked", name)
			}
		}
	}

	// A member that only looks like one is the application's affair.
	client.Request(t.Context(), "POST", "/fine", RequestOptions{Body: map[string]any{"secret": "x", "client_secrets": "y"}})
	lastTo(t, c, "/fine")
}

func TestTheAuthorizationAnswerMustMatchTheRequest(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	text := func(data map[string]any, name string) string { return data[name].(string) }
	for what, change := range map[string]func(map[string]any){
		"another state":               func(d map[string]any) { d["state"] = "another-state" },
		"a longer state":              func(d map[string]any) { d["state"] = text(d, "state") + "x" },
		"a shorter state":             func(d map[string]any) { d["state"] = text(d, "state")[1:] },
		"a state in the other case":   func(d map[string]any) { d["state"] = strings.Map(otherCase, text(d, "state")) },
		"an empty state":              func(d map[string]any) { d["state"] = "" },
		"no state":                    func(d map[string]any) { delete(d, "state") },
		"a state that is a list":      func(d map[string]any) { d["state"] = []any{d["state"]} },
		"another issuer":              func(d map[string]any) { d["iss"] = "https://id.attacker.example" },
		"the issuer with a slash":     func(d map[string]any) { d["iss"] = text(d, "iss") + "/" },
		"the issuer in upper case":    func(d map[string]any) { d["iss"] = strings.ToUpper(text(d, "iss")) },
		"no issuer":                   func(d map[string]any) { delete(d, "iss") },
		"an issuer that is no string": func(d map[string]any) { d["iss"] = true },
	} {
		for way, call := range map[string]func() error{
			"Authorize": func() error {
				r := signInOf(c.User)
				r.PKCE = NewPKCE()
				answer, err := client.Authorize(t.Context(), r)
				if answer != nil {
					t.Errorf("%s: the answer was returned", what)
				}
				return err
			},
			"SignInWithPKCE": func() error { _, err := client.SignInWithPKCE(t.Context(), signInOf(c.User)); return err },
		} {
			var code, state string
			c.AlterNext(fakechabi.Authorize, func(data map[string]any) {
				code, state = text(data, "code"), text(data, "state")
				change(data)
			})
			err := call()
			e := failed(t, err, ErrUnavailable, CodeInvalidResponse)
			if code == "" {
				t.Fatalf("%s, %s: Chabi gave no code", way, what)
			}
			noMarkerIn(t, e, code, state, c.User.Password)
		}
	}
	if n := len(c.RequestsTo(fakechabi.Token)); n != 0 {
		t.Errorf("%d codes from answers that do not match were exchanged", n)
	}
	must(client.SignInWithPKCE(t.Context(), signInOf(c.User)))(t)

	// The issuer is the base URL, or what the application says; slashes at its end do not count.
	other := fakechabi.NewWith(t, fakechabi.Options{Issuer: "https://id.example.com"})
	for _, config := range []ClientConfig{
		{BaseURL: c.URL + "//", ClientID: c.ClientID}, {BaseURL: other.URL, ClientID: c.ClientID, Issuer: other.Issuer}, {BaseURL: other.URL, ClientID: c.ClientID, Issuer: other.Issuer + "//"},
	} {
		must(newPublic(t, config).SignInWithPKCE(t.Context(), signInOf(fakechabi.User{Email: c.User.Email, Password: c.User.Password})))(t)
	}
	exchanges := len(other.RequestsTo(fakechabi.Token))
	_, err := publicOf(t, other).SignInWithPKCE(t.Context(), signInOf(other.User))
	failed(t, err, ErrUnavailable, CodeInvalidResponse)
	if len(other.RequestsTo(fakechabi.Token)) != exchanges {
		t.Error("a code from an issuer that is not the base URL was exchanged")
	}
}

func TestCredentialsMustBeOneOfTwo(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	password, code := NewSecret("PASSWORD-MARKER"), NewSecret("CODE-MARKER")
	full, step := Credentials{Email: c.User.Email, Password: password}, MFAStep{Token: NewSecret("TOKEN-MARKER"), Code: code}
	for what, r := range map[string]AuthorizeRequest{
		"neither": {}, "both": {Credentials: &full, MFA: &step},
		"no password": {Credentials: &Credentials{Email: c.User.Email}}, "no email": {Credentials: &Credentials{Password: password}}, "empty credentials": {Credentials: &Credentials{}},
		"no code": {MFA: &MFAStep{Token: step.Token}}, "no token": {MFA: &MFAStep{Code: code}}, "an empty step": {MFA: &MFAStep{}},
	} {
		r.RedirectURI = redirectURI
		_, err := client.SignInWithPKCE(t.Context(), r)
		notSent(t, "SignInWithPKCE, "+what, c, 0, err, "MARKER")
		r.PKCE = NewPKCE()
		_, err = client.Authorize(t.Context(), r)
		notSent(t, "Authorize, "+what, c, 0, err, "MARKER")
	}
	_, err := client.SignInWithPKCE(t.Context(), AuthorizeRequest{Credentials: &full})
	notSent(t, "no redirect URI", c, 0, err, "MARKER")

	// Every other argument that has to be there. The error names it.
	call := func(name string, err error) {
		t.Helper()
		notSent(t, name, c, 0, err, "MARKER")
		if err != nil && !strings.Contains(err.Error(), name) {
			t.Errorf("%v does not name %s", err, name)
		}
	}
	_, err = client.Login(t.Context(), Credentials{Password: password})
	call("Email", err)
	_, err = client.Login(t.Context(), Credentials{Email: c.User.Email})
	call("Password", err)
	_, err = client.Register(t.Context(), Registration{Password: password})
	call("Email", err)
	_, err = client.Register(t.Context(), Registration{Email: c.User.Email, Name: "x"})
	call("Password", err)
	_, err = client.LoginMFA(t.Context(), MFAStep{Code: code})
	call("Token", err)
	_, err = client.LoginMFA(t.Context(), MFAStep{Token: step.Token})
	call("Code", err)
	_, err = client.Refresh(t.Context(), Secret{})
	call("refresh token", err)
	call("refresh token", client.Logout(t.Context(), Secret{}))
	_, err = client.Profile(t.Context(), NewSecret(""))
	call("access token", err)
	_, err = client.ExchangeCode(t.Context(), CodeExchange{RedirectURI: redirectURI, Verifier: code})
	call("Code", err)
	_, err = client.ExchangeCode(t.Context(), CodeExchange{Code: code, Verifier: code})
	call("RedirectURI", err)
	_, err = client.ExchangeCode(t.Context(), CodeExchange{Code: code, RedirectURI: redirectURI})
	call("Verifier", err)
}

// answeredBy is a client whose every call gets one answer.
func answeredBy(t *testing.T, status int, body string) *PublicClient {
	t.Helper()
	return newPublic(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app_test", HTTPClient: canned(status, nil, body)})
}

// callsWithAResult are the calls that need something in the answer. form says that the
// answer is not in the envelope.
func callsWithAResult(ctx context.Context, client *PublicClient) map[string]struct {
	form bool
	call func() (any, error)
} {
	credentials, r := credentialsOf(fakechabi.User{Email: "ada@example.com", Password: goodPassword}), signInOf(fakechabi.User{Email: "ada@example.com", Password: goodPassword})
	r.PKCE = NewPKCE()
	type entry = struct {
		form bool
		call func() (any, error)
	}
	return map[string]entry{
		"Register": {false, func() (any, error) {
			return client.Register(ctx, Registration{Email: "ada@example.com", Password: credentials.Password})
		}},
		"InspectInvitation": {false, func() (any, error) { return client.InspectInvitation(ctx, invitationToken) }},
		"AcceptInvitation": {false, func() (any, error) {
			return client.AcceptInvitation(ctx, InvitationAcceptance{Token: invitationToken, Password: credentials.Password})
		}},
		"Login":         {false, func() (any, error) { return client.Login(ctx, credentials) }},
		"LoginMFA":      {false, func() (any, error) { return client.LoginMFA(ctx, MFAStep{Token: NewSecret("t"), Code: NewSecret("c")}) }},
		"Refresh":       {false, func() (any, error) { return client.Refresh(ctx, NewSecret("r")) }},
		"Profile":       {false, func() (any, error) { return client.Profile(ctx, NewSecret("a")) }},
		"UpdateProfile": {false, func() (any, error) { return client.UpdateProfile(ctx, NewSecret("a"), ProfileUpdate{Name: new("Ada")}) }},
		"Authorize":     {false, func() (any, error) { return client.Authorize(ctx, r) }},
		"ExchangeCode": {true, func() (any, error) {
			return client.ExchangeCode(ctx, CodeExchange{Code: NewSecret("c"), RedirectURI: redirectURI, Verifier: r.PKCE.Verifier})
		}},
	}
}

func TestATokenAnswerIsNeverEmpty(t *testing.T) {
	// The transport gives nil for a 2xx answer without a body, as for a 204, and the text
	// "null" for {"data":null}. No call that needs a result may take either for one.
	for _, status := range []int{200, 201, 204} {
		for _, content := range []string{"", "null", "{}", "[]", `""`} {
			for name := range callsWithAResult(t.Context(), answeredBy(t, status, "")) {
				body := content
				if form := callsWithAResult(t.Context(), answeredBy(t, status, ""))[name].form; !form && content != "" {
					body = `{"data":` + content + `}`
				}
				result, err := callsWithAResult(t.Context(), answeredBy(t, status, body))[name].call()
				if !reflect.ValueOf(result).IsNil() {
					t.Errorf("%s: %d %q gave a result", name, status, body)
				}
				if !errors.Is(err, ErrUnavailable) {
					t.Errorf("%s: %d %q gave the error %v", name, status, body, err)
					continue
				}
				failed(t, err, ErrUnavailable, CodeInvalidResponse)
			}
		}
	}
}

// alteredAnswer is a good answer with one member changed, or left out for nil.
func alteredAnswer(good map[string]any, name string, value any) json.RawMessage {
	changed := maps.Clone(good)
	changed[name] = value
	if value == nil {
		delete(changed, name)
	}
	text, _ := json.Marshal(changed)
	return text
}

func TestAMalformedAnswerIsInvalidResponse(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	null := json.RawMessage(" null ")
	user := map[string]any{"id": "u-1", "email": "MARKER@example.com", "name": "Ada", "email_verified": true, "fields": map[string]any{"team": "MARKER"}}
	profile := maps.Clone(user)
	profile["roles"], profile["permissions"] = []string{"MARKER"}, []string{"MARKER"}
	device := map[string]any{"id": "dev-1", "token": "DEVICE-MARKER"}
	tokens := map[string]any{
		"access_token": "ACCESS-MARKER", "token_type": "bearer", "expires_in": 900, "refresh_token": "REFRESH-MARKER", "refresh_expires_in": 2592000,
		"session_id": "SESSION-MARKER", "scope": "openid", "id_token": "ID-MARKER", "device": device, "user": user,
	}
	authorization := map[string]any{
		"code": "CODE-MARKER", "state": "STATE-MARKER", "redirect_uri": redirectURI, "redirect_to": redirectURI + "?code=CODE-MARKER", "expires_in": 60,
		"iss": "https://id.example.com", "device": device,
	}
	introspection := map[string]any{
		"active": true, "sub": "u-1", "tid": "t-1", "client_id": "app_test", "sid": "s-1", "email": "MARKER@example.com", "roles": []string{"MARKER"}, "permissions": []string{"MARKER"},
		"iss": "https://id.example.com", "exp": 1_800_000_900, "iat": 1_800_000_000,
	}
	text := []any{7, true, []string{"MARKER"}, map[string]string{"value": "MARKER"}}
	needed := append([]any{nil, null, ""}, text...)
	list := []any{"MARKER", 7, map[string]string{"MARKER": "MARKER"}, []any{"MARKER", 7}, []any{"MARKER", nil}}
	count := []any{"900-MARKER", "900", -1, -0.5, true, []int{1}, json.RawMessage("1e10"), json.RawMessage("1e999")}
	object := []any{"MARKER", 7, []any{device}, false}

	for name, result := range map[string]struct {
		read func(json.RawMessage) (any, error)
		good map[string]any
		bad  map[string][]any
		// absent are the members that may be missing or null.
		absent []string
	}{
		"User": {
			func(raw json.RawMessage) (any, error) { return userOf(raw) }, user,
			map[string][]any{"id": needed, "email": needed, "name": text, "fields": {"MARKER", 7, []any{"MARKER"}, false}}, []string{"name", "email_verified", "fields"},
		},
		"Profile": {
			func(raw json.RawMessage) (any, error) { return profileOf(raw) }, profile,
			map[string][]any{"id": needed, "email": needed, "name": text, "roles": list, "permissions": list}, []string{"name", "roles", "permissions"},
		},
		"Tokens": {
			func(raw json.RawMessage) (any, error) { return tokensOf(raw, now) }, tokens,
			map[string][]any{
				"access_token": needed, "token_type": append([]any{"MARKER"}, text...), "expires_in": append([]any{nil, null}, count...), "refresh_token": text,
				"refresh_expires_in": count, "session_id": text, "scope": text, "id_token": text, "device": object, "user": object,
			},
			[]string{"token_type", "refresh_token", "refresh_expires_in", "session_id", "scope", "id_token", "device", "user"},
		},
		"Authorization": {
			func(raw json.RawMessage) (any, error) { return authorizationOf(raw) }, authorization,
			map[string][]any{"code": needed, "state": needed, "iss": needed, "redirect_uri": text, "redirect_to": text, "expires_in": count, "device": object},
			[]string{"redirect_uri", "redirect_to", "expires_in", "device"},
		},
		"Introspection": {
			func(raw json.RawMessage) (any, error) { return introspectionOf(raw) }, introspection,
			map[string][]any{
				"active": {nil, null, "true", 1, "MARKER"}, "sub": text, "tid": text, "client_id": text, "sid": text, "email": text, "iss": text,
				"roles": list, "permissions": list, "exp": count, "iat": count,
			},
			[]string{"sub", "tid", "client_id", "sid", "email", "iss", "roles", "permissions", "exp", "iat"},
		},
	} {
		if _, err := result.read(alteredAnswer(result.good, "added_later", "x")); err != nil {
			t.Errorf("%s: a good answer gave %v", name, err)
		}
		for member, values := range result.bad {
			for _, value := range values {
				answer := alteredAnswer(result.good, member, value)
				got, err := result.read(answer)
				if !reflect.ValueOf(got).IsNil() || err == nil {
					t.Errorf("%s: %v as %s was accepted", name, value, member)
					continue
				}
				e := failed(t, err, ErrUnavailable, CodeInvalidResponse)
				if !strings.Contains(e.Message, member) {
					t.Errorf("%s: %v as %s is reported as %q", name, value, member, e.Message)
				}
				noMarkerIn(t, e, "MARKER")
			}
		}
		for _, member := range result.absent {
			for _, value := range []any{nil, null} {
				if _, err := result.read(alteredAnswer(result.good, member, value)); err != nil {
					t.Errorf("%s: without %s (%v): %v", name, member, value, err)
				}
			}
		}
		for _, answer := range []string{"", "null", "true", "7", `"ACCESS-MARKER"`, `["ACCESS-MARKER"]`, "{}", `{"Access_Token":"MARKER","ID":"MARKER"}`} {
			got, err := result.read(json.RawMessage(answer))
			if !reflect.ValueOf(got).IsNil() {
				t.Errorf("%s: %q was accepted", name, answer)
			}
			noMarkerIn(t, failed(t, err, ErrUnavailable, CodeInvalidResponse), "MARKER")
		}
	}

	// Inside a member.
	for member, value := range map[string]map[string]any{
		"device.id": {"device": map[string]any{"token": "MARKER"}}, "device.token": {"device": map[string]any{"id": "d", "token": 7}},
		"user.id": {"user": map[string]any{"email": "MARKER"}}, "user.email": {"user": map[string]any{"id": "MARKER"}},
	} {
		for name, inner := range value {
			_, err := tokensOf(alteredAnswer(tokens, name, inner), now)
			if e := failed(t, err, ErrUnavailable, CodeInvalidResponse); !strings.Contains(e.Message, member) {
				t.Errorf("%s is reported as %q", member, e.Message)
			} else {
				noMarkerIn(t, e, "MARKER")
			}
		}
	}

	// What a good one becomes.
	read := must(tokensOf(alteredAnswer(tokens, "expires_in", 0.5), now))(t)
	if read.ExpiresIn != 500*time.Millisecond || !read.ExpiresAt.Equal(now.Add(500*time.Millisecond)) || read.TokenType != "Bearer" || read.User.Name != "Ada" || read.Device.Token.Reveal() != "DEVICE-MARKER" {
		t.Errorf("the tokens are %+v", *read)
	}
	bare := must(tokensOf(json.RawMessage("{\"access_token\": \"a\" , \"expires_in\": 0 , \"device\": null , \"refresh_expires_in\":\n\tnull , \"user\": null }"), now))(t)
	if bare.TokenType != "Bearer" || bare.ExpiresIn != 0 || !bare.ExpiresAt.Equal(now) || bare.Device != nil || bare.User != nil || bare.RefreshToken.Reveal() != "" {
		t.Errorf("the bare tokens are %+v", *bare)
	}
	for _, value := range []any{"true", 1, false, nil} { // only true is true
		if u := must(userOf(alteredAnswer(user, "email_verified", value)))(t); u.EmailVerified {
			t.Errorf("%v is a verified email", value)
		}
	}
	live := must(introspectionOf(alteredAnswer(introspection, "x", nil)))(t)
	want := Introspection{
		Active: true, Subject: "u-1", TenantID: "t-1", ClientID: "app_test", SessionID: "s-1", Email: "MARKER@example.com", Issuer: "https://id.example.com",
		Roles: []string{"MARKER"}, Permissions: []string{"MARKER"}, ExpiresAt: time.Unix(1_800_000_900, 0), IssuedAt: time.Unix(1_800_000_000, 0), Raw: live.Raw,
	}
	if !reflect.DeepEqual(*live, want) {
		t.Errorf("the introspection is %+v, want %+v", *live, want)
	}
	if ended := must(introspectionOf(json.RawMessage(`{"active":false}`)))(t); ended.Active || !ended.ExpiresAt.IsZero() {
		t.Errorf("the introspection is %+v", *ended)
	}

	// And through the client: a token answer that is not one is never returned.
	c := fakechabi.New(t)
	client := publicOf(t, c)
	c.AlterNext(fakechabi.Login, func(d map[string]any) { d["token_type"] = "mac" })
	_, err := client.Login(t.Context(), credentialsOf(c.User))
	failed(t, err, ErrUnavailable, CodeInvalidResponse)
	c.AlterNext(fakechabi.Token, func(d map[string]any) { delete(d, "access_token") })
	_, err = client.SignInWithPKCE(t.Context(), signInOf(c.User))
	failed(t, err, ErrUnavailable, CodeInvalidResponse)
}

func TestTheApplicationsHTTPClientIsUsed(t *testing.T) {
	var asked []string
	own := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		return canned(200, nil, `{"data":{"id":"u","email":"e"}}`).Transport.RoundTrip(r)
	})}
	client := newPublic(t, ClientConfig{BaseURL: "https://ID.example.com:443/auth/", ClientID: "app", HTTPClient: own})
	must(client.Profile(t.Context(), NewSecret("a")))(t)
	if client.Origin() != "https://id.example.com" || !slices.Equal(asked, []string{"https://id.example.com/auth/api/v1/users/me"}) {
		t.Errorf("asked for %v under %s", asked, client.Origin())
	}
}

func otherCase(r rune) rune {
	if unicode.IsUpper(r) {
		return unicode.ToLower(r)
	}
	return unicode.ToUpper(r)
}

// The caller's context reaches the request: its values, and its end.
func TestTheCallersContextReachesTheRequest(t *testing.T) {
	var got []any
	client := newPublic(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		got = append(got, r.Context().Value(callerKey{}))
		<-r.Context().Done() // which is when the caller cancels
		return nil, r.Context().Err()
	})}})
	names := []string{"Logout", "Request"}
	for name := range callsWithAResult(t.Context(), client) {
		names = append(names, name)
	}
	for _, name := range names {
		synctest.Test(t, func(t *testing.T) {
			got = nil
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), callerKey{}, name))
			time.AfterFunc(time.Second, cancel)
			call := callsWithAResult(ctx, client)[name].call
			switch name {
			case "Logout":
				call = func() (any, error) { return nil, client.Logout(ctx, NewSecret("r")) }
			case "Request":
				call = func() (any, error) { return client.Request(ctx, http.MethodGet, "/x", RequestOptions{}) }
			}
			takes(t, time.Second, func() {
				_, err := call()
				failed(t, err, ErrUnavailable, CodeUnavailable)
				returned(t, name, err, context.Canceled)
			})
			synctest.Wait() // the call returns without its transport when the context ends
			if !slices.Equal(got, []any{name}) {
				t.Errorf("%s: the requests had the values %v of the caller's context", name, got)
			}
		})
	}
}

func TestAllowInsecureHTTPIsForTheClientToo(t *testing.T) {
	var asked []string
	own := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		return canned(204, nil, "").Transport.RoundTrip(r)
	})}
	client := newPublic(t, ClientConfig{BaseURL: "http://id.example.com", ClientID: "app", AllowInsecureHTTP: true, HTTPClient: own})
	returned(t, "Logout", client.Logout(t.Context(), NewSecret("r")), nil)
	if !slices.Equal(asked, []string{"http://id.example.com" + fakechabi.Logout}) {
		t.Errorf("asked for %v", asked)
	}
}

// Chabi revokes the session of a code that comes twice.
func TestAFailedExchangeIsNotTriedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		fail func(c *fakechabi.Chabi)
		kind error
		code string
	}{
		"a lost answer": {func(c *fakechabi.Chabi) { c.DropNext(fakechabi.Token) }, ErrUnavailable, CodeUnavailable},
		"a 503":         {func(c *fakechabi.Chabi) { c.FailNext(fakechabi.Token, 503, fakechabi.Failure{}) }, ErrAPI, CodeInternalError},
	} {
		chabi := fakechabi.New(t)
		c.fail(chabi)
		_, err := publicOf(t, chabi).SignInWithPKCE(t.Context(), signInOf(chabi.User))
		failed(t, err, c.kind, c.code)
		if codes, exchanges := len(chabi.RequestsTo(fakechabi.Authorize)), len(chabi.RequestsTo(fakechabi.Token)); codes != 1 || exchanges != 1 {
			t.Errorf("%s: Chabi got %d authorization requests and %d exchanges, want one of each", name, codes, exchanges)
		}
	}
}
