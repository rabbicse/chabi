package chabi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

const clientSecret = "CLIENT-SECRET-MARKER \"<&> \u00e9"

func newConfidential(t *testing.T, config ClientConfig, secret string) *ConfidentialClient {
	t.Helper()
	client, err := NewConfidentialClient(config, NewSecret(secret))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// confidentialApp is a fake with a confidential application, and its client.
func confidentialApp(t *testing.T, options fakechabi.Options) (*fakechabi.Chabi, *ConfidentialClient) {
	t.Helper()
	options.ClientSecret = clientSecret
	c := fakechabi.NewWith(t, options)
	return c, newConfidential(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID}, clientSecret)
}

func basicOf(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

// confidentialCall is one method of the client.
type confidentialCall struct {
	route string
	call  func(ctx context.Context) error
	// basic: the application identifies itself. notForUser: the call is not for a user, so
	// that what Forwarded says is not sent.
	basic, notForUser bool
	// body is all that is sent.
	body map[string]any
}

// callsOf is every method, once, in an order that works.
func callsOf(t *testing.T, c *fakechabi.Chabi, client *ConfidentialClient) []confidentialCall {
	t.Helper()
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	_, err := client.Login(t.Context(), credentialsOf(c.MFAUser))
	mfaToken, _, _ := failed(t, err, ErrMFARequired, CodeMFARequired).MFA()
	signIn := signInOf(c.User)
	signIn.PKCE = NewPKCE()
	code := must(client.Authorize(t.Context(), signIn))(t).Code
	password := map[string]any{"email": c.User.Email, "password": c.User.Password}
	request := func(options RequestOptions) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := client.Request(ctx, "POST", "/other", options)
			if !isAPICode(err, "route_not_found") {
				return err
			}
			return nil
		}
	}
	return []confidentialCall{
		{fakechabi.Register, func(ctx context.Context) error {
			_, err := client.Register(ctx, Registration{Email: "new@example.com", Password: NewSecret(goodPassword)})
			return err
		}, true, false, map[string]any{"email": "new@example.com", "password": goodPassword}},
		{fakechabi.InspectInvitation, func(ctx context.Context) error { _, err := client.InspectInvitation(ctx, invitationToken); return err }, true, false, map[string]any{"token": fakechabi.InvitationToken}},
		{fakechabi.AcceptInvitation, func(ctx context.Context) error {
			_, err := client.AcceptInvitation(ctx, InvitationAcceptance{Token: invitationToken, Password: invitedPassword})
			return err
		}, true, false, map[string]any{"token": fakechabi.InvitationToken, "password": invitedPassword.Reveal()}},
		{fakechabi.Login, func(ctx context.Context) error { _, err := client.Login(ctx, credentialsOf(c.User)); return err }, true, false, password},
		{fakechabi.LoginMFA, func(ctx context.Context) error {
			_, err := client.LoginMFA(ctx, MFAStep{Token: mfaToken, Code: NewSecret(c.MFAUser.MFACode)})
			return err
		}, true, false, map[string]any{"mfa_token": mfaToken.Reveal(), "mfa_code": c.MFAUser.MFACode}},
		{fakechabi.Introspect, func(ctx context.Context) error { _, err := client.Introspect(ctx, tokens.AccessToken); return err }, true, true, map[string]any{"token": tokens.AccessToken.Reveal()}},
		{fakechabi.Me, func(ctx context.Context) error { _, err := client.Profile(ctx, tokens.AccessToken); return err }, false, false, map[string]any{}},
		{fakechabi.Me, func(ctx context.Context) error {
			_, err := client.UpdateProfile(ctx, tokens.AccessToken, ProfileUpdate{Name: new("Ada")})
			return err
		}, false, false, map[string]any{"name": "Ada"}},
		{fakechabi.SignUpFields, func(ctx context.Context) error { _, err := client.SignUpFields(ctx); return err }, true, false, map[string]any{}},
		{fakechabi.Refresh, func(ctx context.Context) error { _, err := client.Refresh(ctx, tokens.RefreshToken); return err }, true, false, map[string]any{"refresh_token": tokens.RefreshToken.Reveal()}},
		{fakechabi.Logout, func(ctx context.Context) error { return client.Logout(ctx, tokens.RefreshToken) }, true, false, map[string]any{"refresh_token": tokens.RefreshToken.Reveal()}},
		{fakechabi.Authorize, func(ctx context.Context) error { _, err := client.Authorize(ctx, signIn); return err }, false, false, nil},
		{fakechabi.Token, func(ctx context.Context) error {
			_, err := client.ExchangeCode(ctx, CodeExchange{Code: code, RedirectURI: redirectURI, Verifier: signIn.PKCE.Verifier})
			return err
		}, true, false, map[string]any{"grant_type": "authorization_code", "code": code.Reveal(), "redirect_uri": redirectURI, "code_verifier": signIn.PKCE.Verifier.Reveal()}},
		{fakechabi.Token, func(ctx context.Context) error { _, err := client.ClientCredentials(ctx); return err }, true, true, map[string]any{"grant_type": "client_credentials"}},
		{"/other", request(RequestOptions{Body: password}), true, false, password},
		{"/other", request(RequestOptions{}), true, false, map[string]any{}},
		{"/other", request(RequestOptions{Body: password, NoIdentify: true}), false, false, password},
		{"/other", request(RequestOptions{Body: password, Bearer: tokens.AccessToken}), false, false, password},
	}
}

func isAPICode(err error, code string) bool {
	e, ok := err.(*Error)
	return ok && e.kind == kindAPI && e.Code == code
}

func TestTheConfidentialClientUsesHTTPBasic(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	if client.Origin() != c.URL {
		t.Errorf("the origin is %q", client.Origin())
	}
	methods := map[string]bool{"Origin": true, "Format": true, "LogValue": true}
	for i, call := range callsOf(t, c, client) {
		what := fmt.Sprintf("call %d, to %s", i+1, call.route)
		if err := call.call(t.Context()); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		got := lastTo(t, c, call.route)
		header := got.Header.Get("Authorization")
		if call.basic != (header == basicOf(c.ClientID, clientSecret)) || !call.basic && strings.HasPrefix(header, "Basic") {
			t.Errorf("%s was sent with %q", what, header)
		}
		if call.body != nil && !reflect.DeepEqual(got.Body, call.body) { // so there is no client ID in it
			t.Errorf("%s was sent with the body %v, want %v", what, got.Body, call.body)
		}
		if got := got.Header.Get("User-Agent"); got != "chabi-sdk-go/"+Version {
			t.Errorf("%s: the user agent is %q", what, got)
		}
	}
	// Authorize names the application in the body: that route reads no header.
	if body := lastTo(t, c, fakechabi.Authorize).Body; body["client_id"] != c.ClientID {
		t.Errorf("asked for a code with %v", body)
	}
	for _, name := range []string{"Register", "Login", "LoginMFA", "Introspect", "InspectInvitation", "AcceptInvitation", "Profile", "UpdateProfile", "SignUpFields", "Refresh", "Logout", "Authorize", "ExchangeCode", "ClientCredentials", "Request"} {
		methods[name] = true
	}
	for _, g := range managementCalls() { // see groups_test.go and invitations_test.go
		methods[g.name] = true
	}
	for m := range reflect.TypeFor[*ConfidentialClient]().Methods() {
		if !methods[m.Name] {
			t.Errorf("callsOf has no line for %s", m.Name)
		}
	}

	_, err := newConfidential(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID}, "another secret").Login(t.Context(), credentialsOf(c.User))
	failed(t, err, ErrAPI, CodeInvalidClient)

	// What cannot arrive as it is.
	for what, pair := range map[string][2]string{
		"no ID": {"", "s"}, "no secret": {"app", ""}, "a colon in the ID": {"app:x", "s"},
		"a line break in the ID": {"app\n", "s"}, "a line break in the secret": {"app", "MARKER\n"}, "a tab": {"app", "MAR\tKER-MARKER"}, "a NUL": {"app", "MARKER\x00"}, "DEL": {"app", "MARKER\x7f"},
		"a C1 control character": {"app", "MARKER\u0085"}, "invalid UTF-8": {"app", "MARKER\xff"}, "invalid UTF-8 in the ID": {"app\xc3", "MARKER"},
	} {
		client, err := NewConfidentialClient(ClientConfig{BaseURL: "https://id.example.com", ClientID: pair[0]}, NewSecret(pair[1]))
		if client != nil || err == nil {
			t.Errorf("%s was accepted", what)
		}
		noMarkerIn(t, err, "MARKER")
	}
	if _, err := NewConfidentialClient(ClientConfig{BaseURL: "http://id.example.com", ClientID: "app"}, NewSecret("s")); err == nil {
		t.Error("plain http was accepted")
	}
	newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app"}, "a:colon is fine here")
}

func TestTheClientSecretStaysInTheAuthorizationHeader(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{TrackDevices: true})
	basic := basicOf(c.ClientID, clientSecret)
	markers := []string{"CLIENT-SECRET-MARKER", strings.TrimPrefix(basic, "Basic ")}
	noSecretIn := func(requests []fakechabi.Request) {
		t.Helper()
		for _, r := range requests {
			header := r.Header.Clone()
			if header.Get("Authorization") == basic {
				header.Del("Authorization")
			}
			body, _ := json.Marshal(r.Body)
			noMarker(t, r.Path, fmt.Sprint(r.URI, header, r.Body, string(body)), markers...)
		}
	}
	for _, call := range callsOf(t, c, client) {
		if err := call.call(t.Context()); err != nil {
			t.Errorf("%s: %v", call.route, err)
		}
	}
	noSecretIn(c.Requests())

	// Every way to fail, with a server that repeats what it got.
	repeats := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		_, secret, _ := r.BasicAuth()
		said, _ := json.Marshal(r.Header.Get("Authorization") + " " + secret)
		return answerWith(401, `{"error":{"code":"invalid_client","message":`+string(said)+`,"details":{"x":`+string(said)+`}}}`)(r)
	})}}, clientSecret)
	unreachable := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: roundTrip(failing)}}, clientSecret)
	for _, broken := range []*ConfidentialClient{repeats, unreachable} {
		client := *client // callsOf signs in with the good one
		calls := callsOf(t, c, &client)
		client = *broken
		for _, call := range calls {
			err := call.call(t.Context())
			if err == nil {
				t.Errorf("%s: no error", call.route)
			}
			noMarkerIn(t, err, markers...)
		}
	}

	// Printed, in any place.
	type unexported struct {
		client ConfidentialClient
		ptr    *ConfidentialClient
		any    any
	}
	for name, v := range map[string]any{
		"the client": client, "a copy": *client, "in an exported field": holder{client}, "a copy in an exported field": holder{*client},
		"in an unexported field": hider{client}, "a copy in an unexported field": hider{*client}, "typed fields": unexported{*client, client, *client}, "a pointer to them": &unexported{*client, client, client},
		"a slice": []ConfidentialClient{*client}, "a map": map[string]*ConfidentialClient{"k": client}, "what it embeds": client.authAPI, "a copy of that": reflect.ValueOf(client.authAPI).Elem(),
	} {
		forms := printed(v)
		if _, isValue := v.(reflect.Value); !isValue {
			encoded, _ := json.Marshal(v)
			forms["json.Marshal"] = string(encoded)
		}
		for form, text := range forms {
			noMarker(t, name+", "+form, text, markers...)
		}
	}
	for _, text := range []string{fmt.Sprintf("%v", client), fmt.Sprintf("%+v", *client), printed(client)["slog text"]} {
		if !strings.Contains(text, c.ClientID) || !strings.Contains(text, c.URL) {
			t.Errorf("the client is printed as %s", text)
		}
	}
	for _, v := range []any{(*ConfidentialClient)(nil), ConfidentialClient{}} {
		if text := fmt.Sprintf("%v", v); strings.Contains(text, "PANIC") {
			t.Errorf("printed as %s", text)
		}
	}

	// Request refuses a body with it, whatever the member is called and however it is written.
	before := len(c.Requests())
	quoted, _ := json.Marshal(clientSecret)
	escaped := strings.ReplaceAll(string(quoted), "C", `\u0043`)
	for what, body := range map[string]any{
		"client_secret": map[string]string{"client_secret": "x"}, "CLIENT_SECRET": map[string]string{"CLIENT_SECRET": "x"}, "clientSecret": struct{ ClientSecret string }{"x"},
		"another name": map[string]string{"note": clientSecret}, "a Secret": map[string]Secret{"note": NewSecret(clientSecret)}, "inside a text": map[string]string{"note": "it is " + clientSecret + "."},
		"deeper": map[string]any{"a": []any{1, map[string]any{"b": clientSecret}}}, "a name": map[string]int{clientSecret: 1}, "a text": clientSecret, "a list": []string{clientSecret},
		"escaped": json.RawMessage(`{"note":` + escaped + `}`), "a member that is there twice": json.RawMessage(`{"note":` + string(quoted) + `,"note":"x"}`),
	} {
		for way, options := range map[string]RequestOptions{"identified": {}, "NoIdentify": {NoIdentify: true}, "Bearer": {Bearer: NewSecret("x")}} {
			options.Body = body
			_, err := client.Request(t.Context(), "POST", fakechabi.Login, options)
			notSent(t, what+", "+way, c, before, err, markers...)
		}
	}
	// A secret that is a number is found in one.
	digits := newConfidential(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID}, "1234567890123456789")
	_, err := digits.Request(t.Context(), "POST", "/other", RequestOptions{Body: map[string]any{"n": int64(1234567890123456789)}})
	notSent(t, "a number", c, before, err)
	// Another body is sent as it is.
	client.Request(t.Context(), "POST", "/fine", RequestOptions{Body: map[string]any{"note": "CLIENT-SECRET", "client_id": "app_other"}})
	sentTo(t, c, "/fine", map[string]any{"note": "CLIENT-SECRET", "client_id": "app_other"})
}

func TestIntrospectionReportsTheLiveState(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	live := must(client.Introspect(t.Context(), tokens.AccessToken))(t)
	if !live.Active || live.Subject != c.User.ID || live.TenantID == "" || live.ClientID != c.ClientID || live.SessionID != tokens.SessionID || live.Email != c.User.Email || live.Issuer != c.Issuer ||
		!slices.Equal(live.Roles, c.User.Roles) || !slices.Equal(live.Permissions, c.User.Permissions) || live.ExpiresAt.Sub(live.IssuedAt) != accessTTL || !strings.Contains(string(live.Raw), `"active"`) {
		t.Errorf("a live token: %+v", *live)
	}

	inactive := func(what string, token Secret) {
		t.Helper()
		if got := must(client.Introspect(t.Context(), token))(t); got.Active || got.Subject != "" || got.ClientID != "" || !got.ExpiresAt.IsZero() {
			t.Errorf("%s: %+v", what, *got)
		}
	}
	inactive("garbage", NewSecret("garbage"))
	inactive("a refresh token", tokens.RefreshToken)
	inactive("an ID token", NewSecret(c.SignIDToken(nil)))
	returned(t, "Logout", client.Logout(t.Context(), tokens.RefreshToken), nil)
	inactive("after a sign-out", tokens.AccessToken)

	// Active is not enough: Chabi answers for every application of the tenant.
	other := must(client.Introspect(t.Context(), NewSecret(c.SignAccessToken(map[string]any{"client_id": "app_other", "aud": []string{"app_other"}}))))(t)
	if !other.Active || other.ClientID != "app_other" {
		t.Errorf("a token of another application: %+v", *other)
	}
	inactive("a token of another tenant", NewSecret(c.SignAccessToken(map[string]any{"tid": "tenant-2"})))

	before := len(c.Requests())
	_, err := client.Introspect(t.Context(), Secret{})
	notSent(t, "no token", c, before, err)
	c.AlterNext(fakechabi.Introspect, func(d map[string]any) { delete(d, "active") })
	_, err = client.Introspect(t.Context(), tokens.AccessToken)
	failed(t, err, ErrUnavailable, CodeInvalidResponse)
	c.FailNext(fakechabi.Introspect, 429, fakechabi.Failure{Header: map[string]string{"Retry-After": "7"}})
	_, err = client.Introspect(t.Context(), tokens.AccessToken)
	if e := failed(t, err, ErrAPI, CodeRateLimited); e.RetryAfter != 7*time.Second {
		t.Errorf("wait for %v", e.RetryAfter)
	}
}

func TestClientCredentials(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	tokens := must(client.ClientCredentials(t.Context()))(t)
	if tokens.AccessToken.Reveal() == "" || tokens.RefreshToken.Reveal() != "" || tokens.SessionID != "" || tokens.User != nil || tokens.ExpiresIn != accessTTL {
		t.Errorf("the tokens are %+v", *tokens)
	}
	own := must(client.Introspect(t.Context(), tokens.AccessToken))(t)
	if !own.Active || own.Subject != c.ClientID || own.ClientID != c.ClientID || own.SessionID != "" || own.Roles != nil {
		t.Errorf("the application's own token: %+v", *own)
	}
	claims := accepts(t, "the application's own token", verifierOf(t, c), tokens.AccessToken.Reveal())
	if claims.Subject != c.ClientID || len(claims.Permissions) != 0 {
		t.Errorf("its claims are %+v", *claims)
	}
	c.FailNext(fakechabi.Token, 401, fakechabi.Failure{Code: CodeInvalidClient})
	_, err := client.ClientCredentials(t.Context())
	failed(t, err, ErrAPI, CodeInvalidClient)
}

func TestPKCEAsAConfidentialApplication(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{TrackDevices: true})
	r := signInOf(c.User)
	r.PKCE, r.Scope = NewPKCE(), "openid"
	authorization := must(client.Authorize(t.Context(), r))(t)
	exchange := CodeExchange{Code: authorization.Code, RedirectURI: redirectURI, Verifier: r.PKCE.Verifier}
	tokens := must(client.ExchangeCode(t.Context(), exchange))(t)
	if authorization.Device == nil || tokens.IDToken.Reveal() == "" {
		t.Errorf("the authorization is %+v and the tokens are %+v", *authorization, *tokens)
	}
	if profile := must(client.Profile(t.Context(), tokens.AccessToken))(t); profile.Email != c.User.Email {
		t.Errorf("signed in as %s", profile.Email)
	}
	_, err := client.ExchangeCode(t.Context(), exchange)
	failed(t, err, ErrAPI, CodeInvalidGrant)
	c.AlterNext(fakechabi.Authorize, func(d map[string]any) { d["state"] = "another" })
	_, err = client.Authorize(t.Context(), r)
	failed(t, err, ErrUnavailable, CodeInvalidResponse)

	// A session works with this client too.
	s := must(NewSession(client, SessionConfig{}))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), tokens), nil)
	must(client.Profile(t.Context(), must(s.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)))(t)
	returned(t, "SignOut", s.SignOut(t.Context()), nil)
}

func TestTheUsersAddressAndAgentArePassedOn(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	own := "chabi-sdk-go/" + Version
	sent := func(what string, r fakechabi.Request, address, agent string) {
		t.Helper()
		var want []string
		if address != "" {
			want = []string{address}
		}
		if got := r.Header["X-Forwarded-For"]; !slices.Equal(got, want) || !slices.Equal(r.Header["User-Agent"], []string{agent}) {
			t.Errorf("%s: %s got the address %q and the agent %q, want %q and %q", what, r.Path, got, r.Header["User-Agent"], address, agent)
		}
	}

	// Every method, and those that are not for a user without it.
	user := WithForwarded(t.Context(), Forwarded{IP: netip.MustParseAddr("203.0.113.7"), UserAgent: "Browser/1.0"})
	for _, call := range callsOf(t, c, client) {
		if err := call.call(user); err != nil {
			t.Errorf("%s: %v", call.route, err)
		}
		if got := lastTo(t, c, call.route); call.notForUser {
			sent("not for a user", got, "", own)
		} else {
			sent("for a user", got, "203.0.113.7", "Browser/1.0")
		}
	}

	long := strings.Repeat("\u00e9", 600)
	for what, f := range map[string]struct {
		forwarded      Forwarded
		address, agent string
	}{
		"none": {Forwarded{}, "", own}, "only an address": {Forwarded{IP: netip.MustParseAddr("2001:DB8::1")}, "2001:db8::1", own},
		"only an agent":   {Forwarded{UserAgent: "x"}, "", "x"},
		"IPv4 in IPv6":    {Forwarded{IP: netip.MustParseAddr("::ffff:203.0.113.7")}, "203.0.113.7", own},
		"600 characters":  {Forwarded{UserAgent: long}, "", long[:2*512]},
		"512 characters":  {Forwarded{UserAgent: long[:2*512]}, "", long[:2*512]},
		"600 plain bytes": {Forwarded{UserAgent: strings.Repeat("x", 600)}, "", strings.Repeat("x", 512)},
	} {
		must(client.Login(WithForwarded(t.Context(), f.forwarded), credentialsOf(c.User)))(t)
		sent(what, lastTo(t, c, fakechabi.Login), f.address, f.agent)
	}
	// The innermost counts, all of it.
	must(client.Login(WithForwarded(user, Forwarded{UserAgent: "Other/2"}), credentialsOf(c.User)))(t)
	sent("one inside another", lastTo(t, c, fakechabi.Login), "", "Other/2")

	calls := callsOf(t, c, client)
	before := len(c.Requests())
	for what, f := range map[string]Forwarded{
		"a zone": {IP: netip.MustParseAddr("fe80::1%MARKER")}, "a zone in an IPv4 in IPv6": {IP: netip.MustParseAddr("::ffff:203.0.113.7").WithZone("MARKER")},
		"a line break": {UserAgent: "MARKER\r\nAuthorization: x"}, "a line break in the part that is cut": {UserAgent: strings.Repeat("x", 600) + "MARKER\n"}, "a NUL": {UserAgent: "MARKER\x00"},
	} {
		for _, call := range calls {
			if !call.notForUser {
				notSent(t, what+", "+call.route, c, before, call.call(WithForwarded(t.Context(), f)), "MARKER")
			}
		}
		// These do not read it.
		must(client.Introspect(WithForwarded(t.Context(), f), NewSecret("x")))(t)
		must(client.ClientCredentials(WithForwarded(t.Context(), f)))(t)
		before += 2
	}

	// A public client runs on the user's own device, and passes nothing on.
	public := fakechabi.New(t)
	must(publicOf(t, public).Login(user, credentialsOf(public.User)))(t)
	sent("a public client", lastTo(t, public, fakechabi.Login), "", own)
}

// The refresh of a session has a context of its own, with the values of the caller's.
func TestARefreshIsMadeForTheUserWhoCausedIt(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	s := must(NewSession(client, SessionConfig{}))(t)
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), tokens), nil)
	must(s.ReplaceAccessToken(WithForwarded(t.Context(), Forwarded{IP: netip.MustParseAddr("203.0.113.7")}), tokens.AccessToken))(t)
	if got := lastTo(t, c, fakechabi.Refresh).Header.Get("X-Forwarded-For"); got != "203.0.113.7" {
		t.Errorf("the refresh has the address %q", got)
	}
}

// Goroutines share a client, and one user's address must not go with another's call.
func TestForwardedIsForOneCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			time.Sleep(time.Second)
			if from := r.Header.Get("X-Forwarded-For"); "/"+from != r.URL.Path {
				t.Errorf("%s was sent with %q", r.URL.Path, from)
			}
			return answerWith(204, "")(r)
		})}}, "s")
		for i := range 20 {
			address := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
			go client.Request(WithForwarded(t.Context(), Forwarded{IP: address}), "GET", "/"+address.String(), RequestOptions{})
		}
		time.Sleep(2 * time.Second)
	})
}
