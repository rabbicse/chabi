package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Single sign-on (not ready to use; not independently reviewed) against a real
// server process. One story runs three times, each time through one API only:
// REST, GraphQL or gRPC. A failure names the step and an error code; it never
// shows a token, a code, a secret, a password or a response body.

const (
	ssoSignInRedirect = "https://signin.e2e.test/callback"
	ssoARedirect      = "https://a.e2e.test/callback"
	ssoBRedirect      = "https://b.e2e.test/callback"
	ssoOrigin         = "https://signin.e2e.test"
)

// ssoDriver is one API's side of the story. signIn is the application that a
// call authenticates as in the role of the sign-in app.
type ssoDriver interface {
	authorize(ctx context.Context, signIn appCreds, in ssoCall) (ssoAnswer, apiError)
	logout(ctx context.Context, signIn appCreds, ssoToken string, origin string) apiError
	exchange(ctx context.Context, app appCreds, code, verifier, redirectURI string) (tokenSet, apiError)
	refresh(ctx context.Context, app appCreds, refreshToken string) (tokenSet, apiError)
	// signOut ends the application's own session, not the shared sign-in.
	signOut(ctx context.Context, app appCreds, t tokenSet) apiError
	whoAmI(ctx context.Context, access string) apiError
}

type appCreds struct{ ClientID, ClientSecret string }

func (a appCreds) basic() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.ClientID+":"+a.ClientSecret))
}

// apiError is the error an API answered with. The zero value is success.
type apiError struct {
	Code    string
	Details map[string]string
}

// noAnswer is the apiError of a call without a documented answer. Its Code is
// none of Chabi's, so it never passes for a refusal that a step wants.
func noAnswer(why string) apiError { return apiError{Code: "no documented answer: " + why} }

type ssoCall struct {
	ClientID, RedirectURI, State, Nonce, Prompt  string
	MaxAge                                       *int64
	Challenge, Email, Password, SSOToken, Origin string
}

type ssoAnswer struct {
	Code, SSOToken string
	AuthTime       time.Time
}

type tokenSet struct{ Access, Refresh, ID string }

// ssoFields builds a request object from names and values, without the empty
// ones.
func ssoFields(kv ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

// ssoHTTP sends one request; authorization and origin are left out if "". ok
// is false when no complete answer arrived.
func ssoHTTP(ctx context.Context, client *http.Client, method, target, authorization, origin, contentType string, body []byte) (code int, raw []byte, ok bool) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, false
	}
	for name, value := range map[string]string{"Authorization": authorization, "Origin": origin, "Content-Type": contentType} {
		if value != "" {
			req.Header.Set(name, value)
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer res.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, raw, err == nil
}

// restSSO makes every call through the REST API.
type restSSO struct {
	url  string
	http *http.Client
}

// do sends a JSON request, wants the given status and decodes "data" into out.
func (d restSSO) do(ctx context.Context, method, path, authorization, origin string, body map[string]any, want int, out any) apiError {
	var enc []byte
	contentType := ""
	if body != nil {
		var err error
		if enc, err = json.Marshal(body); err != nil {
			return noAnswer("cannot encode the request")
		}
		contentType = "application/json"
	}
	code, raw, ok := ssoHTTP(ctx, d.http, method, d.url+path, authorization, origin, contentType, enc)
	if !ok {
		return noAnswer("no response")
	}
	if code == want {
		if out != nil && json.Unmarshal(raw, &struct {
			Data any `json:"data"`
		}{Data: out}) != nil {
			return noAnswer("not the documented envelope")
		}
		return apiError{}
	}
	var env struct {
		Error struct {
			Code    string            `json:"code"`
			Details map[string]string `json:"details"`
		} `json:"error"`
	}
	if code < 400 || json.Unmarshal(raw, &env) != nil || env.Error.Code == "" {
		return noAnswer("status " + strconv.Itoa(code))
	}
	return apiError{Code: env.Error.Code, Details: env.Error.Details}
}

func (d restSSO) authorize(ctx context.Context, signIn appCreds, in ssoCall) (ssoAnswer, apiError) {
	body := ssoFields("client_id", in.ClientID, "redirect_uri", in.RedirectURI, "response_type", "code", "scope", "openid",
		"state", in.State, "nonce", in.Nonce, "prompt", in.Prompt, "code_challenge", in.Challenge, "code_challenge_method", "S256",
		"email", in.Email, "password", in.Password, "sso_token", in.SSOToken)
	if in.MaxAge != nil {
		body["max_age"] = *in.MaxAge
	}
	var out struct {
		Code     string    `json:"code"`
		SSOToken string    `json:"sso_token"`
		AuthTime time.Time `json:"auth_time"`
	}
	e := d.do(ctx, "POST", "/api/v1/sso/authorize", signIn.basic(), in.Origin, body, http.StatusOK, &out)
	return ssoAnswer{Code: out.Code, SSOToken: out.SSOToken, AuthTime: out.AuthTime}, e
}

func (d restSSO) logout(ctx context.Context, signIn appCreds, ssoToken, origin string) apiError {
	return d.do(ctx, "POST", "/api/v1/sso/logout", signIn.basic(), origin, ssoFields("sso_token", ssoToken), http.StatusNoContent, nil)
}

// exchange uses the token endpoint, whose errors have the form of RFC 6749.
func (d restSSO) exchange(ctx context.Context, app appCreds, code, verifier, redirectURI string) (tokenSet, apiError) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
	status, raw, ok := ssoHTTP(ctx, d.http, "POST", d.url+"/api/v1/oauth/token", app.basic(), "",
		"application/x-www-form-urlencoded", []byte(form.Encode()))
	if !ok {
		return tokenSet{}, noAnswer("no response")
	}
	var out struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(raw, &out) != nil || (status == http.StatusOK) != (out.Error == "") {
		return tokenSet{}, noAnswer("status " + strconv.Itoa(status))
	}
	return tokenSet{Access: out.Access, Refresh: out.Refresh, ID: out.ID}, apiError{Code: out.Error}
}

func (d restSSO) refresh(ctx context.Context, app appCreds, refreshToken string) (tokenSet, apiError) {
	var out tokenPair
	e := d.do(ctx, "POST", "/api/v1/auth/refresh", app.basic(), "", ssoFields("refresh_token", refreshToken), http.StatusOK, &out)
	return tokenSet{Access: out.Access, Refresh: out.Refresh}, e
}

func (d restSSO) signOut(ctx context.Context, app appCreds, t tokenSet) apiError {
	return d.do(ctx, "POST", "/api/v1/auth/logout", app.basic(), "", ssoFields("refresh_token", t.Refresh), http.StatusNoContent, nil)
}

func (d restSSO) whoAmI(ctx context.Context, access string) apiError {
	return d.do(ctx, "GET", "/api/v1/users/me", "Bearer "+access, "", nil, http.StatusOK, nil)
}

// graphqlSSO makes every call through POST /graphql.
type graphqlSSO struct {
	url  string
	http *http.Client
}

// do runs one operation. A field that fails is an entry in "errors" with the
// error code in its extensions (docs/graphql.md).
func (d graphqlSSO) do(ctx context.Context, authorization, origin, query string, vars map[string]any, out any) apiError {
	enc, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return noAnswer("cannot encode the request")
	}
	code, raw, ok := ssoHTTP(ctx, d.http, "POST", d.url+"/graphql", authorization, origin, "application/json", enc)
	if !ok {
		return noAnswer("no response")
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Extensions struct {
				Code    string            `json:"code"`
				Details map[string]string `json:"details"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &env) != nil {
		return noAnswer("status " + strconv.Itoa(code))
	}
	if len(env.Errors) > 0 {
		x := env.Errors[0].Extensions
		if x.Code == "" {
			return noAnswer("an error without a code")
		}
		return apiError{Code: x.Code, Details: x.Details}
	}
	if json.Unmarshal(env.Data, out) != nil {
		return noAnswer("data of another shape")
	}
	return apiError{}
}

// ok runs an operation whose one field returns true.
func (d graphqlSSO) ok(ctx context.Context, authorization, origin, query string, vars map[string]any) apiError {
	var out map[string]bool
	if e := d.do(ctx, authorization, origin, query, vars, &out); e.Code != "" {
		return e
	}
	for _, v := range out {
		if v {
			return apiError{}
		}
	}
	return noAnswer("the operation did not return true")
}

func (d graphqlSSO) authorize(ctx context.Context, signIn appCreds, in ssoCall) (ssoAnswer, apiError) {
	input := ssoFields("clientId", in.ClientID, "redirectUri", in.RedirectURI, "responseType", "code", "scope", "openid",
		"state", in.State, "nonce", in.Nonce, "prompt", in.Prompt, "codeChallenge", in.Challenge, "codeChallengeMethod", "S256",
		"email", in.Email, "password", in.Password, "ssoToken", in.SSOToken)
	if in.MaxAge != nil {
		input["maxAge"] = *in.MaxAge
	}
	var out struct {
		SsoAuthorize struct {
			Code, SsoToken string
			AuthTime       time.Time
		}
	}
	e := d.do(ctx, signIn.basic(), in.Origin,
		`mutation($in: SSOAuthorizeInput!) { ssoAuthorize(input: $in) { code ssoToken authTime } }`, map[string]any{"in": input}, &out)
	a := out.SsoAuthorize
	return ssoAnswer{Code: a.Code, SSOToken: a.SsoToken, AuthTime: a.AuthTime}, e
}

func (d graphqlSSO) logout(ctx context.Context, signIn appCreds, ssoToken, origin string) apiError {
	return d.ok(ctx, signIn.basic(), origin, `mutation($t: String!) { ssoLogout(ssoToken: $t) }`, map[string]any{"t": ssoToken})
}

func (d graphqlSSO) exchange(ctx context.Context, app appCreds, code, verifier, redirectURI string) (tokenSet, apiError) {
	input := ssoFields("grantType", "AUTHORIZATION_CODE", "code", code, "codeVerifier", verifier, "redirectUri", redirectURI)
	var out struct {
		Token struct{ AccessToken, RefreshToken, IDToken string }
	}
	e := d.do(ctx, app.basic(), "", `mutation($in: TokenInput!) { token(input: $in) { accessToken refreshToken idToken } }`,
		map[string]any{"in": input}, &out)
	return tokenSet{Access: out.Token.AccessToken, Refresh: out.Token.RefreshToken, ID: out.Token.IDToken}, e
}

func (d graphqlSSO) refresh(ctx context.Context, app appCreds, refreshToken string) (tokenSet, apiError) {
	var out struct {
		Refresh struct{ AccessToken, RefreshToken string }
	}
	e := d.do(ctx, app.basic(), "", `mutation($r: String!) { refresh(refreshToken: $r) { accessToken refreshToken } }`,
		map[string]any{"r": refreshToken}, &out)
	return tokenSet{Access: out.Refresh.AccessToken, Refresh: out.Refresh.RefreshToken}, e
}

func (d graphqlSSO) signOut(ctx context.Context, app appCreds, t tokenSet) apiError {
	return d.ok(ctx, app.basic(), "", `mutation($r: String!) { logout(refreshToken: $r) }`, map[string]any{"r": t.Refresh})
}

func (d graphqlSSO) whoAmI(ctx context.Context, access string) apiError {
	var out struct {
		Me struct{ User struct{ ID string } }
	}
	e := d.do(ctx, "Bearer "+access, "", `query { me { user { id } } }`, nil, &out)
	if e.Code == "" && out.Me.User.ID == "" {
		return noAnswer("no user")
	}
	return e
}

// grpcSSO makes every call through the gRPC API.
type grpcSSO struct {
	sso     chabipb.SSOServiceClient
	oauth   chabipb.OAuthServiceClient
	auth    chabipb.AuthServiceClient
	account chabipb.AccountServiceClient
}

func newGRPCSSO(t *testing.T, addr string) grpcSSO {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		t.Fatal("cannot dial the gRPC address")
	}
	t.Cleanup(func() { conn.Close() })
	return grpcSSO{sso: chabipb.NewSSOServiceClient(conn), oauth: chabipb.NewOAuthServiceClient(conn),
		auth: chabipb.NewAuthServiceClient(conn), account: chabipb.NewAccountServiceClient(conn)}
}

// ssoMetadata sends authorization and, unless it is "", origin as metadata.
func ssoMetadata(ctx context.Context, authorization, origin string) context.Context {
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	if origin != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "origin", origin)
	}
	return ctx
}

// grpcError reads the code and the details of a refusal from the ErrorInfo
// detail (docs/grpc.md).
func grpcError(err error) apiError {
	if err == nil {
		return apiError{}
	}
	st, _ := status.FromError(err)
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetDomain() == "chabi" && info.GetReason() != "" {
			return apiError{Code: info.GetReason(), Details: info.GetMetadata()}
		}
	}
	return noAnswer("gRPC code " + st.Code().String())
}

func grpcTokens(t *chabipb.Tokens) tokenSet {
	return tokenSet{Access: t.GetAccessToken(), Refresh: t.GetRefreshToken(), ID: t.GetIdToken()}
}

func (d grpcSSO) authorize(ctx context.Context, signIn appCreds, in ssoCall) (ssoAnswer, apiError) {
	res, err := d.sso.Authorize(ssoMetadata(ctx, signIn.basic(), in.Origin), &chabipb.SSOAuthorizeRequest{
		ClientId: in.ClientID, RedirectUri: in.RedirectURI, ResponseType: "code", Scope: "openid", State: in.State, Nonce: in.Nonce,
		Prompt: in.Prompt, MaxAge: in.MaxAge, CodeChallenge: in.Challenge, CodeChallengeMethod: "S256",
		Email: in.Email, Password: in.Password, SsoToken: in.SSOToken})
	if err != nil {
		return ssoAnswer{}, grpcError(err)
	}
	a := ssoAnswer{Code: res.GetCode(), SSOToken: res.GetSsoToken()}
	if res.GetAuthTime() != nil {
		a.AuthTime = res.GetAuthTime().AsTime()
	}
	return a, apiError{}
}

func (d grpcSSO) logout(ctx context.Context, signIn appCreds, ssoToken, origin string) apiError {
	_, err := d.sso.Logout(ssoMetadata(ctx, signIn.basic(), origin), &chabipb.SSOLogoutRequest{SsoToken: ssoToken})
	return grpcError(err)
}

func (d grpcSSO) exchange(ctx context.Context, app appCreds, code, verifier, redirectURI string) (tokenSet, apiError) {
	res, err := d.oauth.Token(ssoMetadata(ctx, app.basic(), ""), &chabipb.TokenRequest{GrantType: "authorization_code",
		Code: code, CodeVerifier: verifier, RedirectUri: redirectURI})
	return grpcTokens(res.GetTokens()), grpcError(err)
}

func (d grpcSSO) refresh(ctx context.Context, app appCreds, refreshToken string) (tokenSet, apiError) {
	res, err := d.auth.Refresh(ssoMetadata(ctx, app.basic(), ""), &chabipb.RefreshRequest{RefreshToken: refreshToken})
	return grpcTokens(res.GetTokens()), grpcError(err)
}

func (d grpcSSO) signOut(ctx context.Context, app appCreds, t tokenSet) apiError {
	_, err := d.auth.Logout(ssoMetadata(ctx, app.basic(), ""), &chabipb.LogoutRequest{RefreshToken: t.Refresh})
	return grpcError(err)
}

func (d grpcSSO) whoAmI(ctx context.Context, access string) apiError {
	_, err := d.account.GetMe(ssoMetadata(ctx, "Bearer "+access, ""), &chabipb.GetMeRequest{})
	return grpcError(err)
}

// ssoApp is an application of the story and its one redirect URI.
type ssoApp struct {
	appCreds
	id, redirectURI string
}

// ssoStory is a tenant with a sign-in app, two applications that may use
// single sign-on, and one user.
type ssoStory struct {
	t               *testing.T
	ctx             context.Context
	d               ssoDriver
	issuer          string
	tenantID        string
	signIn, a, b    ssoApp
	email, password string
}

// secrets are the values that the story made up and that no log may show.
func (s *ssoStory) secrets() []string {
	out := []string{s.password}
	for _, app := range []ssoApp{s.signIn, s.a, s.b} {
		out = append(out, app.ClientSecret, strings.TrimPrefix(app.basic(), "Basic "))
	}
	return out
}

// newSSOStory sets the story up through REST, with the root key.
func newSSOStory(ctx context.Context, t *testing.T, c *apiClient, on instance, d ssoDriver) *ssoStory {
	t.Helper()
	s := &ssoStory{t: t, ctx: ctx, d: d, issuer: on.p.HTTPURL, email: "u-" + randomHex(t, 6) + "@e2e.test", password: randomHex(t, 16)}
	var tn struct{ ID string }
	slug := "sso-" + randomHex(t, 6)
	c.want(ctx, "setup: create the tenant", on, "POST", "/api/v1/tenants", on.p.AdminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	s.tenantID = tn.ID
	tenant := "/api/v1/tenants/" + tn.ID
	app := func(name, redirectURI string) ssoApp {
		var out struct {
			ID           string `json:"id"`
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		}
		c.want(ctx, "setup: create "+name, on, "POST", tenant+"/applications", on.p.AdminKey,
			map[string]any{"name": name, "type": "confidential", "redirect_uris": []string{redirectURI}}, http.StatusCreated, &out)
		return ssoApp{appCreds: appCreds{out.ClientID, out.ClientSecret}, id: out.ID, redirectURI: redirectURI}
	}
	s.signIn, s.a, s.b = app("sign-in", ssoSignInRedirect), app("app-a", ssoARedirect), app("app-b", ssoBRedirect)
	// If the log scan finds one of these, the log that the harness then shows must
	// not have it.
	on.p.hide(s.secrets()...)
	c.want(ctx, "setup: set the sign-in app", on, "PUT", tenant+"/sso-application", on.p.AdminKey,
		map[string]string{"application_id": s.signIn.id}, http.StatusNoContent, nil)
	for _, target := range []ssoApp{s.a, s.b} {
		c.want(ctx, "setup: turn single sign-on on", on, "PUT", tenant+"/applications/"+target.id+"/sso", on.p.AdminKey,
			map[string]bool{"enabled": true}, http.StatusNoContent, nil)
	}
	c.want(ctx, "setup: register the user", on, "POST", "/api/v1/auth/register", "", map[string]string{
		"client_id": s.signIn.ClientID, "client_secret": s.signIn.ClientSecret, "email": s.email, "password": s.password}, http.StatusCreated, nil)
	return s
}

// ssoRequest is an application's authorization request, with the PKCE verifier
// that the application keeps.
type ssoRequest struct {
	ssoCall
	verifier string
}

// request is a new authorization request for app, with its own state, nonce
// and PKCE verifier. token is the sso_token to send, or "".
func (s *ssoStory) request(app ssoApp, prompt, token string) ssoRequest {
	s.t.Helper()
	verifier := randomHex(s.t, 32)
	sum := sha256.Sum256([]byte(verifier))
	return ssoRequest{ssoCall{ClientID: app.ClientID, RedirectURI: app.redirectURI, State: randomHex(s.t, 8), Nonce: randomHex(s.t, 8),
		Prompt: prompt, Challenge: b64url.EncodeToString(sum[:]), SSOToken: token}, verifier}
}

// signingIn is request with the user's email and password.
func (s *ssoStory) signingIn(app ssoApp, prompt, token string) ssoRequest {
	s.t.Helper()
	r := s.request(app, prompt, token)
	r.Email, r.Password = s.email, s.password
	return r
}

// want fails the test unless e has the wanted error code ("" is success).
func (s *ssoStory) want(step string, e apiError, code string) {
	s.t.Helper()
	switch {
	case e.Code == code:
	case e.Code == "":
		s.t.Fatalf("%s: succeeded, want %q", step, code)
	case code == "":
		s.t.Fatalf("%s: failed with %q, want success", step, e.Code)
	default:
		s.t.Fatalf("%s: failed with %q, want %q", step, e.Code, code)
	}
}

// opens sends r and returns the answer. It fails unless there is a code, and
// an sso_token exactly when the user signed in.
func (s *ssoStory) opens(step string, r ssoRequest) ssoAnswer {
	s.t.Helper()
	got, e := s.d.authorize(s.ctx, s.signIn.appCreds, r.ssoCall)
	s.want(step, e, "")
	if got.Code == "" || got.AuthTime.IsZero() {
		s.t.Fatalf("%s: the answer lacks a code or auth_time", step)
	}
	if has, want := got.SSOToken != "", r.Password != ""; has != want {
		s.t.Fatalf("%s: an sso_token was returned: %v, want %v", step, has, want)
	}
	return got
}

// refused sends r as the application that signIn names and wants an error.
// login_required must say where the application expects it; no other error may.
func (s *ssoStory) refused(step string, signIn ssoApp, r ssoRequest, code string) {
	s.t.Helper()
	got, e := s.d.authorize(s.ctx, signIn.appCreds, r.ssoCall)
	s.want(step, e, code)
	if got != (ssoAnswer{}) {
		s.t.Fatalf("%s: the refusal came with an answer", step)
	}
	redirectTo, has := e.Details["redirect_to"]
	if code != "login_required" {
		if has {
			s.t.Fatalf("%s: %s carries redirect_to", step, code)
		}
		return
	}
	u, err := url.Parse(redirectTo)
	if err != nil || !has {
		s.t.Fatalf("%s: the details have no redirect_to that is a URL", step)
	}
	query := u.Query()
	if u.RawQuery = ""; u.String() != r.RedirectURI {
		s.t.Fatalf("%s: redirect_to does not go to the request's redirect URI", step)
	}
	if want := (url.Values{"error": {code}, "state": {r.State}, "iss": {s.issuer}}); !reflect.DeepEqual(query, want) {
		s.t.Fatalf("%s: redirect_to must have exactly error, state and iss", step)
	}
}

// tokens exchanges the code that r got for app and checks the ID token: for
// app, with r's nonce and the answer's auth_time. It returns the tokens and
// the ID token's subject. The signature is not checked here.
func (s *ssoStory) tokens(step string, app ssoApp, r ssoRequest, got ssoAnswer) (tokenSet, string) {
	s.t.Helper()
	tok, e := s.d.exchange(s.ctx, app.appCreds, got.Code, r.verifier, r.RedirectURI)
	s.want(step, e, "")
	if tok.Access == "" || tok.Refresh == "" {
		s.t.Fatalf("%s: a token is missing", step)
	}
	parts := strings.Split(tok.ID, ".")
	if len(parts) != 3 {
		s.t.Fatalf("%s: no ID token", step)
	}
	var c struct {
		Iss, Sub, Aud, Nonce string
		AuthTime             int64 `json:"auth_time"`
	}
	raw, err := b64url.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &c) != nil {
		s.t.Fatalf("%s: the ID token's claims do not decode", step)
	}
	switch {
	case c.Iss != s.issuer || c.Sub == "":
		s.t.Fatalf("%s: the ID token has another issuer, or no subject", step)
	case c.Aud != app.ClientID:
		s.t.Fatalf("%s: the ID token is for another audience", step)
	case c.Nonce != r.Nonce:
		s.t.Fatalf("%s: the ID token has another nonce", step)
	case c.AuthTime != got.AuthTime.Unix():
		s.t.Fatalf("%s: the ID token has another auth_time than the answer", step)
	}
	return tok, c.Sub
}

// logLeaks returns the names of the secrets whose values are in log.
func logLeaks(log string, secrets map[string]string) []string {
	var names []string
	for name, value := range secrets {
		if strings.Contains(log, value) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// runSSOJourney tells the whole story of single sign-on through d.
func runSSOJourney(t *testing.T, p *process, d ssoDriver) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	s := newSSOStory(ctx, t, c, S, d)

	// Step 1: the user signs in for A.
	r := s.signingIn(s.a, "", "")
	first := s.opens("step 1: sign in for A", r)
	if !strings.HasPrefix(first.SSOToken, "chso_") {
		t.Fatal("step 1: the sso_token does not start with chso_")
	}
	aTokens, aUser := s.tokens("step 1: exchange A's code", s.a, r, first)

	// Step 2: B opens without a password.
	r = s.request(s.b, "none", first.SSOToken)
	silent := s.opens("step 2: open B with prompt=none", r)
	if !silent.AuthTime.Equal(first.AuthTime) {
		t.Fatal("step 2: using the shared sign-in moved auth_time")
	}
	bTokens, bUser := s.tokens("step 2: exchange B's code", s.b, r, silent)
	if aUser != bUser {
		t.Fatal("step 2: A and B got ID tokens for different users")
	}

	// Steps 3 and 4: prompt=none without a shared sign-in, and with a password.
	s.refused("step 3: prompt=none without a token", s.signIn, s.request(s.b, "none", ""), "login_required")
	s.refused("step 4: prompt=none with the password", s.signIn, s.signingIn(s.b, "none", ""), "login_required")

	// Step 5: max_age, then signing in again.
	aged := func(maxAge int64) ssoRequest {
		r := s.request(s.b, "", first.SSOToken)
		r.MaxAge = &maxAge
		return r
	}
	s.refused("step 5: max_age=0", s.signIn, aged(0), "login_required")
	// max_age=0 is refused before the shared sign-in is read. Another max_age
	// is compared with its age; the server and this test share one clock.
	time.Sleep(time.Until(first.AuthTime.Add(1500 * time.Millisecond)))
	s.refused("step 5: a sign-in older than max_age", s.signIn, aged(1), "login_required")
	s.opens("step 5: a sign-in younger than max_age", aged(3600))
	again := s.opens("step 5: sign in again", s.signingIn(s.b, "login", first.SSOToken))
	if again.SSOToken == first.SSOToken || !again.AuthTime.After(first.AuthTime) {
		t.Fatal("step 5: signing in again kept the token or auth_time")
	}
	s.refused("step 5: the old token", s.signIn, s.request(s.b, "", first.SSOToken), "login_required")
	token := again.SSOToken
	s.opens("step 5: the new token", s.request(s.b, "", token))

	// Step 6: a request with an Origin comes from a browser and is refused.
	r = s.request(s.b, "", token)
	r.Origin = ssoOrigin
	s.refused("step 6: authorize with an Origin", s.signIn, r, "origin_not_allowed")
	s.want("step 6: logout with an Origin", d.logout(ctx, s.signIn.appCreds, token, ssoOrigin), "origin_not_allowed")

	// Step 7: what an application holds opens nothing.
	s.refused("step 7: A as the sign-in app", s.a, s.request(s.b, "", token), "sso_not_allowed")
	s.want("step 7: shared logout by A", d.logout(ctx, s.a.appCreds, token, ""), "sso_not_allowed")
	s.refused("step 7: A's access token as sso_token", s.signIn, s.request(s.b, "", aTokens.Access), "login_required")
	r = s.request(s.a, "", token)
	forA := s.opens("step 7: a code for A", r)
	_, e := d.exchange(ctx, s.b.appCreds, forA.Code, r.verifier, r.RedirectURI)
	s.want("step 7: A's code exchanged by B", e, "invalid_grant")

	// Step 8: A's own sign-out ends A's session only.
	s.want("step 8: A signs out", d.signOut(ctx, s.a.appCreds, aTokens), "")
	_, e = d.refresh(ctx, s.a.appCreds, aTokens.Refresh)
	s.want("step 8: A refreshes", e, "invalid_refresh_token")
	bTokens, e = d.refresh(ctx, s.b.appCreds, bTokens.Refresh)
	s.want("step 8: B refreshes", e, "")
	s.want("step 8: B's access token", d.whoAmI(ctx, bTokens.Access), "")
	s.opens("step 8: the token opens A", s.request(s.a, "", token))

	// Step 9: the shared logout ends B's session too, and works twice.
	s.want("step 9: shared logout", d.logout(ctx, s.signIn.appCreds, token, ""), "")
	_, e = d.refresh(ctx, s.b.appCreds, bTokens.Refresh)
	s.want("step 9: B refreshes", e, "invalid_refresh_token")
	s.want("step 9: B's access token", d.whoAmI(ctx, bTokens.Access), "invalid_token")
	s.refused("step 9: the ended token", s.signIn, s.request(s.b, "", token), "login_required")
	s.want("step 9: a second shared logout", d.logout(ctx, s.signIn.appCreds, token, ""), "")

	// Step 10: the server's log has none of the secrets. First, the scan must
	// find each of them in a text that has it.
	secrets := map[string]string{"the first sso_token": first.SSOToken, "the second sso_token": token,
		"the sign-in app's secret": s.signIn.ClientSecret, "A's secret": s.a.ClientSecret, "B's secret": s.b.ClientSecret,
		"the password": s.password}
	for name, value := range secrets {
		if got := logLeaks(`{"msg":"request","v":"`+value+`"}`, secrets); value == "" || !slices.Equal(got, []string{name}) {
			t.Fatalf("step 10: the scan of a text with %s found %v", name, got)
		}
	}
	// The log arrives through a pipe: wait until a last request is in it.
	mark := "/sso-log-mark-" + randomHex(t, 8)
	c.want(ctx, "step 10: the last request", S, "GET", mark, "", nil, http.StatusNotFound, nil)
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(p.logs.String(), mark); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("step 10: the last request never reached the log")
		}
	}
	if got := logLeaks(p.logs.String(), secrets); len(got) != 0 {
		t.Fatalf("step 10: the server's log contains %v", got)
	}
}

// TestSSOJourneys runs the story on REST, GraphQL and gRPC against one server,
// each with a tenant of its own. Single sign-on is not ready to use.
func TestSSOJourneys(t *testing.T) {
	p := startProcess(t, nil)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	t.Run("REST", func(t *testing.T) { runSSOJourney(t, p, restSSO{url: p.HTTPURL, http: client}) })
	t.Run("GraphQL", func(t *testing.T) { runSSOJourney(t, p, graphqlSSO{url: p.HTTPURL, http: client}) })
	t.Run("gRPC", func(t *testing.T) { runSSOJourney(t, p, newGRPCSSO(t, p.GRPCAddr)) })
}
