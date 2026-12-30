package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// This file has what both clients share: what each operation sends to Chabi, and how each
// answer becomes a result.
//
// Chabi refuses a JSON body with a member it does not know (docs/api.md, "Requests"), so
// every body here is built member by member, and an option that is not set is left out.

// route is one of Chabi's.
type route struct{ method, path string }

var (
	routeRegister      = route{http.MethodPost, "/api/v1/auth/register"}
	routeLogin         = route{http.MethodPost, "/api/v1/auth/login"}
	routeLoginMFA      = route{http.MethodPost, "/api/v1/auth/login/mfa"}
	routeRefresh       = route{http.MethodPost, "/api/v1/auth/refresh"}
	routeLogout        = route{http.MethodPost, "/api/v1/auth/logout"}
	routeProfile       = route{http.MethodGet, "/api/v1/users/me"}
	routeUpdateProfile = route{http.MethodPatch, "/api/v1/users/me"}
	routeSignUpFields  = route{http.MethodGet, "/api/v1/auth/sign-up-fields"}
	routeIntrospect    = route{http.MethodPost, "/api/v1/auth/introspect"}
	routeAuthorize     = route{http.MethodPost, "/api/v1/oauth/authorize"}
	routeToken         = route{http.MethodPost, "/api/v1/oauth/token"}

	// The routes of groups. manage puts the IDs in.
	routeCreateGroup       = route{http.MethodPost, "/api/v1/tenants/{tenant_id}/groups"}
	routeListGroups        = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/groups"}
	routeGetGroup          = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/groups/{id}"}
	routeUpdateGroup       = route{http.MethodPatch, "/api/v1/tenants/{tenant_id}/groups/{id}"}
	routeDeleteGroup       = route{http.MethodDelete, "/api/v1/tenants/{tenant_id}/groups/{id}"}
	routeListGroupRoles    = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/groups/{id}/roles"}
	routeAssignGroupRole   = route{http.MethodPut, "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}"}
	routeUnassignGroupRole = route{http.MethodDelete, "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}"}
	routeListGroupMembers  = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/groups/{id}/members"}
	routeAddGroupMember    = route{http.MethodPut, "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}"}
	routeRemoveGroupMember = route{http.MethodDelete, "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}"}
	routeListUserGroups    = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/users/{id}/groups"}

	// The routes of invitations.
	routeInspectInvitation = route{http.MethodPost, "/api/v1/auth/invitations/inspect"}
	routeAcceptInvitation  = route{http.MethodPost, "/api/v1/auth/invitations/accept"}
	routeCreateInvitation  = route{http.MethodPost, "/api/v1/tenants/{tenant_id}/invitations"}
	routeListInvitations   = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/invitations"}
	routeGetInvitation     = route{http.MethodGet, "/api/v1/tenants/{tenant_id}/invitations/{id}"}
	routeRevokeInvitation  = route{http.MethodDelete, "/api/v1/tenants/{tenant_id}/invitations/{id}"}
	routeResendInvitation  = route{http.MethodPost, "/api/v1/tenants/{tenant_id}/invitations/{id}/resend"}
)

// routes is every route that an operation calls. Request takes its own.
var routes = []route{
	routeRegister, routeLogin, routeLoginMFA, routeRefresh, routeLogout, routeProfile, routeUpdateProfile, routeSignUpFields, routeIntrospect,
	routeAuthorize, routeToken,
	routeCreateGroup, routeListGroups, routeGetGroup, routeUpdateGroup, routeDeleteGroup, routeListGroupRoles, routeAssignGroupRole,
	routeUnassignGroupRole, routeListGroupMembers, routeAddGroupMember, routeRemoveGroupMember, routeListUserGroups,
	routeInspectInvitation, routeAcceptInvitation, routeCreateInvitation, routeListInvitations, routeGetInvitation, routeRevokeInvitation, routeResendInvitation,
}

// ---- what a client is made from and takes ----

// ClientConfig is what a client is made from. BaseURL and ClientID are required; the zero
// value of every other field is its default.
type ClientConfig struct {
	// BaseURL is where Chabi is, such as "https://id.example.com". http: is accepted only
	// for a loopback host or with AllowInsecureHTTP.
	BaseURL  string
	ClientID string
	// Issuer is the "iss" that Chabi answers an authorization request with: BaseURL by
	// default. Slashes at its end are dropped, as Chabi does.
	Issuer string
	// Timeout is for one call, to the end of the answer: 10 seconds by default.
	Timeout time.Duration
	// AllowInsecureHTTP allows passwords and tokens to be sent over plain http to a host
	// other than this computer.
	AllowInsecureHTTP bool
	// HTTPClient makes the calls. It is copied, and the copy follows no redirect.
	//
	// Its transport has to end a request when the context of the request ends, as that of
	// net/http does. A call ends by its time limit all the same, but the transport may then
	// still send a refresh token, or have its answer. While it is busy with a refresh, this
	// client sends no other one with the same token: a transport that never ends such a request
	// keeps the session from refreshing until the user signs in again. Another client does not
	// know about it and does send the token, which Chabi takes for theft; a SessionConfig.Lock
	// does not prevent that, because it is given back when the call ends. A panic in the
	// transport is an ErrUnavailable.
	HTTPClient *http.Client
	// Now is the clock: time.Now by default.
	Now func() time.Time
}

// The types below are what the calls take. What [Tokens] says about printing and about JSON
// holds for them too.

// Registration is a new user. Name may be empty.
//
// Neither fmt nor log/slog shows a value of Fields when it prints a Registration, with the limits
// that [User] states.
type Registration struct {
	Email    string
	Password Secret
	Name     string
	// Fields are values of the tenant's user fields by the name of the field (new, not
	// independently reviewed): SignUpFields lists them. A value is a string, a bool, an integer
	// type or a json.Number that is a whole number. nil is the same as no value. A float64 is
	// refused, because a large number in it has been rounded: encoding/json makes one of every
	// number, unless Decoder.UseNumber is set.
	Fields map[string]any
}

func (r Registration) shown() []shown { return []shown{{"Email", r.Email}, {"Name", r.Name}} }

// Format implements fmt.Formatter without the password and the values of the fields.
func (r Registration) Format(s fmt.State, verb rune) { formatShown(s, verb, "Registration", r.shown()) }

// LogValue implements slog.LogValuer without the password and the values of the fields.
func (r Registration) LogValue() slog.Value { return logShown(r.shown()) }

// Credentials are the first step of a sign-in.
type Credentials struct {
	Email    string
	Password Secret
	// DeviceToken is Device.Token of an earlier sign-in on this device, or empty.
	DeviceToken Secret
}

func (c Credentials) shown() []shown { return []shown{{"Email", c.Email}} }

// Format implements fmt.Formatter without the password.
func (c Credentials) Format(s fmt.State, verb rune) { formatShown(s, verb, "Credentials", c.shown()) }

// LogValue implements slog.LogValuer without the password.
func (c Credentials) LogValue() slog.Value { return logShown(c.shown()) }

// MFAStep is the second step of a sign-in, for a user with MFA.
type MFAStep struct {
	// Token is the one from Error.MFA.
	Token Secret
	// Code is what the user typed: from their authenticator, or a recovery code.
	Code Secret
	// DeviceToken is Device.Token of an earlier sign-in on this device, or empty.
	DeviceToken Secret
	// RememberDevice lets this device skip the step for as long as the tenant allows.
	RememberDevice bool
}

func (m MFAStep) shown() []shown { return []shown{{"RememberDevice", m.RememberDevice}} }

// Format implements fmt.Formatter without the token and the code.
func (m MFAStep) Format(s fmt.State, verb rune) { formatShown(s, verb, "MFAStep", m.shown()) }

// LogValue implements slog.LogValuer without the token and the code.
func (m MFAStep) LogValue() slog.Value { return logShown(m.shown()) }

// AuthorizeRequest asks for an authorization code. Exactly one of Credentials and MFA is
// set: Chabi takes the second step in place of the first, not together with it.
type AuthorizeRequest struct {
	// RedirectURI must be one that the application is registered with. Nothing is sent
	// there: Chabi answers the caller.
	RedirectURI string
	// PKCE is a pair from [NewPKCE]. PublicClient.SignInWithPKCE makes its own.
	PKCE        PKCE
	Credentials *Credentials
	MFA         *MFAStep
	// Scope has "openid" in it for an ID token. It may be empty, and so may Nonce, which
	// Chabi puts into that token.
	Scope, Nonce string
}

func (r AuthorizeRequest) shown() []shown {
	return []shown{{"RedirectURI", r.RedirectURI}, {"Scope", r.Scope}}
}

// Format implements fmt.Formatter without what the user signs in with.
func (r AuthorizeRequest) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "AuthorizeRequest", r.shown())
}

// LogValue implements slog.LogValuer without what the user signs in with.
func (r AuthorizeRequest) LogValue() slog.Value { return logShown(r.shown()) }

// CodeExchange turns an authorization code into tokens. RedirectURI is the one of the
// authorization request, and Verifier is PKCE.Verifier of the pair that was used there.
type CodeExchange struct {
	Code        Secret
	RedirectURI string
	Verifier    Secret
}

func (c CodeExchange) shown() []shown { return []shown{{"RedirectURI", c.RedirectURI}} }

// Format implements fmt.Formatter without the code and the verifier.
func (c CodeExchange) Format(s fmt.State, verb rune) { formatShown(s, verb, "CodeExchange", c.shown()) }

// LogValue implements slog.LogValuer without the code and the verifier.
func (c CodeExchange) LogValue() slog.Value { return logShown(c.shown()) }

// RequestOptions are for the Request method of a client.
type RequestOptions struct {
	// Body is sent as json.Marshal writes it; nil is no body. Use a [Secret] for a password
	// in it: that is sent as its text, and never printed. RequestOptions hide the body from
	// fmt, but not with %w or %p, and not in an unexported field of another struct.
	Body any
	// Bearer is the user's access token. An empty one counts as none.
	Bearer Secret
	// NoIdentify leaves out what says which application is calling. With Bearer it is left
	// out anyway.
	NoIdentify bool
}

func (o RequestOptions) shown() []shown { return []shown{{"NoIdentify", o.NoIdentify}} }

// Format implements fmt.Formatter without the body and the token.
func (o RequestOptions) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "RequestOptions", o.shown())
}

// LogValue implements slog.LogValuer without the body and the token.
func (o RequestOptions) LogValue() slog.Value { return logShown(o.shown()) }

// ---- the operations ----

// authAPI is what both clients embed.
type authAPI struct {
	http             *transport
	clientID, issuer string
	now              func() time.Time
	// insecure is ClientConfig.AllowInsecureHTTP.
	insecure bool
	// late has the refreshes that were given up and may still be answered.
	late lateRefreshes
	// identify is how the client says which application it is: members for the body, and
	// the Authorization header.
	identify func() (members map[string]string, authorization string)
	// headers, when set, gives the headers that a call gets because of its context.
	headers func(ctx context.Context) (map[string]string, error)
	// checkBody gets the JSON text that Request is about to send, and may refuse it.
	checkBody func(text []byte) error
}

func newAuthAPI(config ClientConfig) (*authAPI, error) {
	if config.ClientID == "" {
		return nil, errors.New("chabi: a client needs a client ID")
	}
	http, err := newTransport(config.BaseURL, httpOptions{timeout: config.Timeout, allowInsecureHTTP: config.AllowInsecureHTTP, client: config.HTTPClient})
	if err != nil {
		return nil, err
	}
	issuer := config.Issuer
	if issuer == "" {
		issuer = config.BaseURL
	}
	if issuer = strings.TrimRight(issuer, "/"); issuer == "" {
		return nil, errors.New("chabi: the issuer must be more than slashes")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &authAPI{http: http, clientID: config.ClientID, issuer: issuer, now: now, insecure: config.AllowInsecureHTTP}, nil
}

// argument is one that the application must have set.
type argument struct{ name, value string }

// needed refuses an argument that is empty. The error names it.
func needed(arguments ...argument) error {
	for _, a := range arguments {
		if a.value == "" {
			return fmt.Errorf("chabi: %s must not be empty", a.name)
		}
	}
	return nil
}

func (r Registration) check() error {
	return needed(argument{"Registration.Email", r.Email}, argument{"Registration.Password", r.Password.Reveal()})
}

func (c Credentials) check() error {
	return needed(argument{"Credentials.Email", c.Email}, argument{"Credentials.Password", c.Password.Reveal()})
}

func (m MFAStep) check() error {
	return needed(argument{"MFAStep.Token", m.Token.Reveal()}, argument{"MFAStep.Code", m.Code.Reveal()})
}

// members are those of a JSON body. The values are strings, Secrets, booleans, whole numbers, lists of
// strings, and what fields makes.
type members map[string]any

func (m members) optional(name, value string) {
	if value != "" {
		m[name] = value
	}
}

func (m members) credentials(c Credentials) {
	m["email"], m["password"] = c.Email, c.Password
	m.optional("device_token", c.DeviceToken.Reveal())
}

func (m members) mfaStep(s MFAStep) {
	m["mfa_token"], m["mfa_code"] = s.Token, s.Code
	m.optional("device_token", s.DeviceToken.Reveal())
	if s.RememberDevice {
		m["remember_device"] = true
	}
}

// call is where every call of a client goes through.
func (a *authAPI) call(ctx context.Context, r request) (json.RawMessage, error) {
	if a.headers != nil {
		var err error
		if r.header, err = a.headers(ctx); err != nil {
			return nil, err
		}
	}
	return a.http.call(ctx, r)
}

// identified is a JSON call that says which application it is from.
func (a *authAPI) identified(to route, body members) request {
	own, authorization := a.identify()
	for name, value := range own {
		body[name] = value
	}
	return request{method: to.method, path: to.path, json: body, authorization: authorization}
}

func (a *authAPI) post(ctx context.Context, to route, body members) (json.RawMessage, error) {
	return a.call(ctx, a.identified(to, body))
}

// postForTokens is post for a route that answers with tokens.
func (a *authAPI) postForTokens(ctx context.Context, to route, body members) (*Tokens, error) {
	answer, err := a.post(ctx, to, body)
	if err != nil {
		return nil, err
	}
	return tokensOf(answer, a.now())
}

// token is a call to the token endpoint, which takes a form.
func (a *authAPI) token(ctx context.Context, form url.Values) (*Tokens, error) {
	own, authorization := a.identify()
	for name, value := range own {
		form.Set(name, value)
	}
	answer, err := a.call(ctx, request{method: routeToken.method, path: routeToken.path, form: form, authorization: authorization})
	if err != nil {
		return nil, err
	}
	return tokensOf(answer, a.now())
}

// Origin is the scheme, host and port of the base URL.
func (a *authAPI) Origin() string { return a.http.origin }

// Register makes a user. It does not sign them in.
func (a *authAPI) Register(ctx context.Context, r Registration) (*User, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	body := members{"email": r.Email, "password": r.Password}
	if err := checkText("Registration.Name", r.Name); err != nil {
		return nil, err
	}
	body.optional("name", r.Name)
	if err := body.fields("Registration.Fields", r.Fields); err != nil {
		return nil, err
	}
	answer, err := a.post(ctx, routeRegister, body)
	if err != nil {
		return nil, err
	}
	return userOf(answer)
}

// Login signs a user in. The error is ErrMFARequired when the user has MFA: finish with
// LoginMFA and the token from Error.MFA.
func (a *authAPI) Login(ctx context.Context, c Credentials) (*Tokens, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	body := members{}
	body.credentials(c)
	return a.postForTokens(ctx, routeLogin, body)
}

// LoginMFA is the second step. After a wrong code (CodeInvalidMFACode) the same token can
// be tried again with another code. A code that was accepted has used up both: when the
// call fails after that, because the answer was lost for example, start again with Login.
func (a *authAPI) LoginMFA(ctx context.Context, step MFAStep) (*Tokens, error) {
	if err := step.check(); err != nil {
		return nil, err
	}
	body := members{}
	body.mfaStep(step)
	return a.postForTokens(ctx, routeLoginMFA, body)
}

// Refresh gives the next tokens of a session. It uses the refresh token up: the answer has
// the next one, and a second use of this one ends the session. That holds for a call without
// an answer too (the time ran out, ctx ended): Chabi may have used the token up, and to send
// it again then signs the user out. [Session] takes care of when to refresh, and of an answer
// without a refresh token, which is no error here.
//
// When a call was given up and ClientConfig.HTTPClient is still busy with it, the next call
// with the same token does not send it again: it waits for that answer, for the time of one
// call. When the answer has come since, it is what the next call gets. When it came so long
// ago that its access token has ended, its refresh token is exchanged for the next tokens.
func (a *authAPI) Refresh(ctx context.Context, refreshToken Secret) (*Tokens, error) {
	return a.refresh(ctx, refreshToken, true)
}

// refreshAsAnswered is Refresh for a Session, which also gets a late answer whose access token
// has ended. It saves the refresh token in that before it uses it.
func (a *authAPI) refreshAsAnswered(ctx context.Context, refreshToken Secret) (*Tokens, error) {
	return a.refresh(ctx, refreshToken, false)
}

func (a *authAPI) refresh(ctx context.Context, refreshToken Secret, again bool) (*Tokens, error) {
	if err := needed(argument{"the refresh token", refreshToken.Reveal()}); err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, a.http.timeout)
	defer cancel()
	return a.refreshWithin(ctx, limited, refreshToken, again)
}

// refreshWithin has one time limit for all it does. ctx is the caller's, and limited the same
// with that limit.
func (a *authAPI) refreshWithin(ctx, limited context.Context, refreshToken Secret, again bool) (*Tokens, error) {
	key := keyOf(refreshToken)
	if tokens, err, found := a.late.take(ctx, limited, key); found {
		if err != nil || !again || !usable(tokens) || tokens.ExpiresAt.After(a.now()) {
			return tokens, err
		}
		next, err := a.refreshWithin(ctx, limited, tokens.RefreshToken, again)
		if err != nil && endsSession(err) == nil {
			// The caller has the first token only, and that is used up: its next call goes on from here.
			a.late.keep(key, tokens)
		}
		return next, err
	}
	r := a.identified(routeRefresh, members{"refresh_token": refreshToken})
	r.givenUp = func(ended <-chan outcome[json.RawMessage]) { a.late.follow(key, ended, a.refreshed) }
	return a.refreshed(a.call(limited, r))
}

// refreshed reads the answer to a refresh. One with data in Chabi's envelope is Chabi's, and
// says with its 200 that the refresh token is used up, also when there are no tokens in it.
func (a *authAPI) refreshed(answer json.RawMessage, err error) (*Tokens, error) {
	if err != nil {
		return nil, err
	}
	tokens, err := tokensOf(answer, a.now())
	var e *Error
	if errors.As(err, &e) && isObject(answer) {
		e.tokenUsedUp = true
	}
	return tokens, err
}

// Logout ends the session that the refresh token belongs to.
func (a *authAPI) Logout(ctx context.Context, refreshToken Secret) error {
	if err := needed(argument{"the refresh token", refreshToken.Reveal()}); err != nil {
		return err
	}
	a.late.forget(keyOf(refreshToken))
	_, err := a.post(ctx, routeLogout, members{"refresh_token": refreshToken})
	return err
}

// Profile gives the user an access token belongs to, as Chabi knows them now.
func (a *authAPI) Profile(ctx context.Context, accessToken Secret) (*Profile, error) {
	if err := needed(argument{"the access token", accessToken.Reveal()}); err != nil {
		return nil, err
	}
	answer, err := a.call(ctx, request{method: routeProfile.method, path: routeProfile.path, authorization: bearer(accessToken)})
	if err != nil {
		return nil, err
	}
	return profileOf(answer)
}

func bearer(token Secret) string { return "Bearer " + token.Reveal() }

// Authorize asks for an authorization code, to be exchanged with ExchangeCode. The state is
// made here, and an answer that does not repeat it, or that names another issuer, is not
// returned: it does not belong to this request, and its code must not be exchanged. The
// error is ErrMFARequired when the user has MFA: ask again with MFA in place of Credentials.
func (a *authAPI) Authorize(ctx context.Context, r AuthorizeRequest) (*Authorization, error) {
	if (r.Credentials == nil) == (r.MFA == nil) {
		return nil, errors.New("chabi: AuthorizeRequest needs one of Credentials and MFA, and not both")
	}
	if r.PKCE.Method != "S256" {
		return nil, errors.New("chabi: AuthorizeRequest.PKCE must be a pair from NewPKCE")
	}
	if err := needed(argument{"AuthorizeRequest.RedirectURI", r.RedirectURI}, argument{"AuthorizeRequest.PKCE.Challenge", r.PKCE.Challenge}); err != nil {
		return nil, err
	}
	state := randomToken(16)
	body := members{
		"client_id": a.clientID, "redirect_uri": r.RedirectURI, "response_type": "code", "state": state,
		"code_challenge": r.PKCE.Challenge, "code_challenge_method": "S256",
	}
	body.optional("scope", r.Scope)
	body.optional("nonce", r.Nonce)
	if r.Credentials != nil {
		if err := r.Credentials.check(); err != nil {
			return nil, err
		}
		body.credentials(*r.Credentials)
	} else {
		if err := r.MFA.check(); err != nil {
			return nil, err
		}
		body.mfaStep(*r.MFA)
	}

	// Not post: for every kind of application this route reads the client ID in the body and
	// no Authorization header, and a secret is not sent to a route that does not read it.
	answer, err := a.call(ctx, request{method: routeAuthorize.method, path: routeAuthorize.path, json: body})
	if err != nil {
		return nil, err
	}
	authorization, err := authorizationOf(answer)
	if err != nil {
		return nil, err
	}
	if !sameString(authorization.State.Reveal(), state.Reveal()) {
		return nil, unavailable(CodeInvalidResponse, "the state of the authorization is not the state of the request", nil)
	}
	if !sameString(authorization.Issuer, a.issuer) {
		return nil, unavailable(CodeInvalidResponse, "the authorization is from another issuer", nil)
	}
	return authorization, nil
}

// ExchangeCode turns the code of an authorization into tokens. A code is good for one try.
func (a *authAPI) ExchangeCode(ctx context.Context, c CodeExchange) (*Tokens, error) {
	err := needed(argument{"CodeExchange.Code", c.Code.Reveal()}, argument{"CodeExchange.RedirectURI", c.RedirectURI}, argument{"CodeExchange.Verifier", c.Verifier.Reveal()})
	if err != nil {
		return nil, err
	}
	return a.token(ctx, url.Values{
		"grant_type": {"authorization_code"}, "code": {c.Code.Reveal()}, "redirect_uri": {c.RedirectURI}, "code_verifier": {c.Verifier.Reveal()},
	})
}

var requestMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// Request calls any other route of Chabi, with the same errors, and gives the "data" of the
// answer as it was received: nil for an answer without a body. It can hold tokens, which
// fmt then prints.
//
// With RequestOptions.Bearer the call is the user's. Without it, it says which application
// is calling, and a public client puts its client ID into a body that is a JSON object. Set
// NoIdentify for a route that takes no client ID, because Chabi refuses a member that it
// does not know. A body with a member that Chabi would read a client secret from, whatever
// its letter case, is refused.
//
// The path must start with a slash, and may have a query. The "meta" of the answer is not
// returned, so a list that goes on is cut at the size of a page without a sign: ask with
// ?limit=&offset= (at most 100 at a time) until a page has fewer entries than its limit. A
// route that does not answer in Chabi's envelope, such as /api/v1/oauth/userinfo, fails
// with CodeInvalidResponse: call it with net/http.
func (a *authAPI) Request(ctx context.Context, method, path string, options RequestOptions) (json.RawMessage, error) {
	if !slices.Contains(requestMethods, method) {
		return nil, errors.New("chabi: the method must be GET, POST, PUT, PATCH or DELETE")
	}
	r := request{method: method, path: path}
	// The application's value is turned into JSON once, here, and from then on only the text
	// counts: a MarshalJSON cannot show one body to the check and send another.
	var text json.RawMessage
	if options.Body != nil {
		var err error
		if text, err = json.Marshal(options.Body); err != nil { // err can quote the body
			return nil, errors.New("chabi: the body cannot be written as JSON")
		}
	}
	if options.Bearer.Reveal() != "" {
		r.authorization = bearer(options.Bearer)
	} else if !options.NoIdentify {
		var own map[string]string
		own, r.authorization = a.identify()
		if isObject(text) && len(own) > 0 {
			var body map[string]json.RawMessage // which keeps every value as it is written
			if json.Unmarshal(text, &body) != nil {
				return nil, errors.New("chabi: the body cannot be read as JSON")
			}
			for name, value := range own {
				body[name], _ = json.Marshal(value) // a string can always be written
			}
			var err error
			if text, err = json.Marshal(body); err != nil {
				return nil, errors.New("chabi: the body cannot be written as JSON")
			}
		}
	}
	if text != nil {
		if err := a.checkBody(text); err != nil {
			return nil, err
		}
		r.json = text
	}
	return a.call(ctx, r)
}

// isObject reports whether text, which json.Marshal has written, is an object.
func isObject(text []byte) bool { return len(text) > 0 && text[0] == '{' }

// secretNames are the names Chabi reads a client secret by (the second on the single
// sign-on routes), and the same without underscores, for a slip of the application's.
var secretNames = []string{"client_secret", "sign_in_client_secret", "clientSecret", "signInClientSecret"}

func isClientSecret(name string) bool {
	return slices.ContainsFunc(secretNames, func(secret string) bool { return strings.EqualFold(secret, name) })
}

// namesClientSecret reports whether Chabi would read a client secret from a JSON text. Go
// matches the members of an object in any letter case, by Unicode folding (so U+017F, the
// long s, is an s), and strings.EqualFold folds in the same way. Only an object at the top
// has members that Chabi reads one from. Text that cannot be read counts as naming one.
func namesClientSecret(text []byte) bool {
	if !isObject(text) {
		return false
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(text, &body) != nil {
		return true
	}
	for name := range body {
		if isClientSecret(name) {
			return true
		}
	}
	return false
}

// ---- the answers ----

// answer reads the members of a JSON object, by their exact names. It keeps the first thing
// that was wrong, so its methods can be called one after the other and err looked at once.
type answer struct {
	members map[string]json.RawMessage
	// inside is the way to this object, such as "user.", for the error.
	inside string
	err    error
}

// answerOf reads an object. what says what it is, for the error; raw is nil for an answer
// without a body.
func answerOf(raw json.RawMessage, what string) *answer {
	a := &answer{}
	if json.Unmarshal(raw, &a.members) != nil || a.members == nil {
		a.members = nil
		a.fail(what)
	}
	return a
}

// fail notes a member that is not as documented. The error names it, with a name from this
// file, and never holds the answer or a value of it: one of the wrong shape can still hold
// a token.
func (a *answer) fail(name string) {
	if a.err == nil {
		a.err = unavailable(CodeInvalidResponse, "the answer is not the documented shape: "+a.inside+name+" is missing or of the wrong type", nil)
	}
}

// has reports whether a member is there and not null.
func (a *answer) has(name string) bool {
	raw, found := a.members[name]
	return found && string(raw) != "null"
}

// read decodes a member that may be missing or null, and reports whether it was there.
func (a *answer) read(name string, into any) bool {
	if !a.has(name) {
		return false
	}
	if json.Unmarshal(a.members[name], into) != nil {
		a.fail(name)
		return false
	}
	return true
}

// optional is a string that may be missing, null or empty.
func (a *answer) optional(name string) string {
	var text string
	a.read(name, &text)
	return text
}

// text is a string that has to be there and not be empty.
func (a *answer) text(name string) string {
	text := a.optional(name)
	if text == "" {
		a.fail(name)
	}
	return text
}

func (a *answer) secret(name string) Secret { return NewSecret(a.optional(name)) }

// texts is a list of strings; nil when it is missing or null.
func (a *answer) texts(name string) []string {
	var list []*string // with []string, a null in the list would be read as ""
	if !a.read(name, &list) {
		return nil
	}
	texts := make([]string, len(list))
	for i, text := range list {
		if text == nil {
			a.fail(name)
			return nil
		}
		texts[i] = *text
	}
	return texts
}

// seconds is a number of seconds that may be missing or null.
func (a *answer) seconds(name string) (d time.Duration, found bool) {
	var n float64
	if !a.read(name, &n) {
		return 0, false
	}
	if n < 0 || n >= math.MaxInt64/float64(time.Second) { // no Duration holds more
		a.fail(name)
		return 0, false
	}
	whole, part := math.Modf(n)
	return time.Duration(whole)*time.Second + time.Duration(part*float64(time.Second)), true
}

// instant is a time in seconds since 1970; the zero time when it is missing or null.
func (a *answer) instant(name string) time.Time {
	d, found := a.seconds(name)
	if !found {
		return time.Time{}
	}
	return time.Unix(0, int64(d))
}

func (a *answer) device() *Device {
	if !a.has("device") {
		return nil
	}
	from := answerOf(a.members["device"], "device")
	if from.err == nil {
		from.inside = "device."
	}
	device := &Device{ID: from.text("id"), Token: from.secret("token")}
	if from.err != nil {
		a.keep(from.err)
		return nil
	}
	return device
}

// keep takes over the error of an object inside this one.
func (a *answer) keep(err error) {
	if a.err == nil {
		a.err = err
	}
}

func userOf(raw json.RawMessage) (*User, error) { return userIn(raw, "the user", "") }

// userIn is userOf for an object with a name of its own in the errors.
func userIn(raw json.RawMessage, what, inside string) (*User, error) {
	from := answerOf(raw, what)
	from.inside = inside
	user := &User{
		ID: from.text("id"), Email: from.text("email"), Name: from.optional("name"),
		EmailVerified: string(from.members["email_verified"]) == "true", // only true is true
		Fields:        from.fields(), Raw: raw,
	}
	if from.err != nil {
		return nil, from.err
	}
	return user, nil
}

func profileOf(raw json.RawMessage) (*Profile, error) {
	user, err := userOf(raw)
	if err != nil {
		return nil, err
	}
	from := answerOf(raw, "the user")
	profile := &Profile{User: *user, Roles: from.texts("roles"), Permissions: from.texts("permissions")}
	if from.err != nil {
		return nil, from.err
	}
	return profile, nil
}

// tokensOf reads tokens. now is the client's clock when the answer arrived.
func tokensOf(raw json.RawMessage, now time.Time) (*Tokens, error) {
	from := answerOf(raw, "the tokens")
	tokens := &Tokens{
		AccessToken: NewSecret(from.text("access_token")), TokenType: "Bearer", RefreshToken: from.secret("refresh_token"),
		SessionID: from.optional("session_id"), Scope: from.optional("scope"), IDToken: from.secret("id_token"),
		Device: from.device(), Raw: NewSecret(string(raw)),
	}
	// Every caller uses the access token as a bearer token, so one of another kind is not
	// accepted as one.
	if kind := from.optional("token_type"); kind != "" && !strings.EqualFold(kind, "Bearer") {
		from.fail("token_type")
	}
	var found bool
	if tokens.ExpiresIn, found = from.seconds("expires_in"); !found {
		from.fail("expires_in")
	}
	// Round drops the monotonic reading, which may stand still while a computer sleeps: the
	// token would look fresh after it ended.
	tokens.ExpiresAt = now.Round(0).Add(tokens.ExpiresIn)
	tokens.RefreshExpiresIn, _ = from.seconds("refresh_expires_in")
	if from.has("user") {
		user, err := userIn(from.members["user"], "user", "user.")
		if err != nil {
			from.keep(err)
		}
		tokens.User = user
	}
	if from.err != nil {
		return nil, from.err
	}
	return tokens, nil
}

func authorizationOf(raw json.RawMessage) (*Authorization, error) {
	from := answerOf(raw, "the authorization")
	authorization := &Authorization{
		Code: NewSecret(from.text("code")), State: NewSecret(from.text("state")), RedirectURI: from.optional("redirect_uri"),
		RedirectTo: from.secret("redirect_to"), Issuer: from.text("iss"), Device: from.device(), Raw: NewSecret(string(raw)),
	}
	authorization.ExpiresIn, _ = from.seconds("expires_in")
	if from.err != nil {
		return nil, from.err
	}
	return authorization, nil
}

func introspectionOf(raw json.RawMessage) (*Introspection, error) {
	from := answerOf(raw, "the introspection")
	result := &Introspection{
		Subject: from.optional("sub"), TenantID: from.optional("tid"), ClientID: from.optional("client_id"), SessionID: from.optional("sid"),
		Email: from.optional("email"), Issuer: from.optional("iss"), Roles: from.texts("roles"), Permissions: from.texts("permissions"),
		ExpiresAt: from.instant("exp"), IssuedAt: from.instant("iat"), Raw: raw,
	}
	if !from.read("active", &result.Active) {
		from.fail("active")
	}
	if from.err != nil {
		return nil, from.err
	}
	return result, nil
}
