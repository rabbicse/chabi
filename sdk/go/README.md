# Go SDK for Chabi

A Go package for [Chabi](../../README.md), an identity server with an API and no pages of its
own. It checks Chabi's access tokens in your API, and it signs users in and keeps them signed
in, from your server or from a program on their computer.

**New, not independently reviewed, not published yet.**

It uses the standard library and Chabi's own [`src/jwt`](../../src/jwt), and nothing else. It
needs Go 1.27 or newer.

## Install from a checkout

There is no version to fetch, on purpose: the module asks for a version of `src` that does not
exist. Clone the repository next to your application, and point your `go.mod` at the checkout.
**Both** `replace` lines are needed, because Go ignores those of a dependency:

```
require github.com/rabbicse/chabi/sdk/go v0.0.0

replace (
	github.com/rabbicse/chabi/sdk/go => ../chabi/sdk/go
	github.com/rabbicse/chabi/src => ../chabi/src
)
```

Then run `go mod tidy`. A `go.work` does the same without a change to your `go.mod`:
`go work init . ../chabi/sdk/go ../chabi/src`.

```go
import "github.com/rabbicse/chabi/sdk/go/chabi"
```

**Licence.** The SDK imports `src/jwt`, which is under this repository's licence,
[GPL-3.0](../../LICENSE). A program that uses the SDK includes that code, so read the licence
before you give such a program to others.

You need a running Chabi and an application registered in it. The
[integration guide](../../docs/integration.md) shows how to get both. The rest of this page uses:

| Type | For |
|---|---|
| `Verifier` | An API that receives access tokens. |
| `ConfidentialClient` | A server that signs users in. It holds a client secret. |
| `RefreshGate` | The same server, when many users' requests come at once. |
| `PublicClient`, `Session` | A program on the user's computer, which cannot keep a secret. |

## Protect an API

Make one verifier when the service starts, and use it for every request. It fetches Chabi's
public keys, keeps them, and checks tokens without a call to Chabi for each request.

```go
func newServer(listNotes, reports http.Handler) (http.Handler, error) {
	v, err := chabi.NewVerifier(chabi.VerifierConfig{
		Issuer:   "https://id.example.com", // Chabi's CHABI_ISSUER
		Audience: []string{"app_..."},      // your application's client ID
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /notes", v.Middleware(v.RequirePermissions("notes:read")(listNotes)))
	mux.Handle("GET /reports", v.Middleware(v.RequireAnyRole("editor")(reports)))
	return mux, nil
}

func listNotes(w http.ResponseWriter, r *http.Request) {
	claims, _ := chabi.ClaimsFrom(r.Context()) // set by Middleware
	fmt.Fprintf(w, "notes of %s\n", claims.Subject)
}
```

Without `net/http` middleware, use `v.Authenticate(ctx, headers)` or `v.Verify(ctx, token)`, and
`claims.RequirePermissions`. A token is accepted only when:

- its algorithm is RS256, RS384 or RS512, and the key is published for that algorithm. Set
  `Algorithms: []string{chabi.RS512}` to accept only the one your Chabi uses;
- the signature is right;
- `iss` is your issuer and `aud` holds your application;
- `exp` is in the future, and `nbf`, when there is one, is not. `Leeway` allows for clocks that
  differ (default 0, at most 300 seconds);
- `token_use` is `access`. An ID token has the same issuer and audience, and is refused;
- it has no `cnf` claim: see below.

**Tokens bound to a key are refused.** A token with a `cnf` claim belongs to a client that must
prove its key with every request (DPoP). The verifier does not check such proofs, so it refuses
the token with `invalid_token` (`Error.Reason()` is `cnf`), also when `cnf` names no key. If your service
wants these tokens, use [`src/guard`](../../src/guard), which checks the proof. Or ask Chabi with
`Introspect`: `Raw` has the key's thumbprint in `cnf.jkt`. **`Active` does not mean that a proof
was checked**; your service has to check it.

| Answer | Code | Meaning |
|---|---|---|
| 401 | `missing_token` | No bearer token, or more than one `Authorization` header. |
| 401 | `token_expired` | The token was good and its time is over. The client can refresh. |
| 401 | `invalid_token` | Any other refusal. `Error.Reason()` says why, for your own log. |
| 403 | `forbidden` | A permission or role is missing. |
| 503 | `identity_unavailable` | The token's key is not known and the keys could not be fetched. This says nothing about the token. |

Set `VerifierConfig.OnError` to log a refusal, and end it with `chabi.WriteError`. Tokens signed
with a key that is known still verify while Chabi is down. When your service reaches Chabi at
another address than the issuer, set `JWKSURL`.

**A verifier does not see a sign-out.** A token stays valid until it expires, also after the user
signed out, was disabled or lost a role. Where that is too late, ask Chabi:

```go
func isLive(ctx context.Context, client *chabi.ConfidentialClient, accessToken string) (bool, error) {
	live, err := client.Introspect(ctx, chabi.NewSecret(accessToken))
	if err != nil {
		return false, err
	}
	return live.Active && live.ClientID == "app_...", nil
}
```

**Compare `ClientID`.** Chabi answers for every application of the same tenant, so a token that
was made for another one is `Active` too. And do not ask on every request of a busy API: Chabi
limits the calls from one address, and these all come from your server's.

If your application keeps the data of several tenants apart, compare `claims.TenantID` too. The
verifier does not check it.

### `chabi.Verifier` or `src/guard`

[`src/guard`](../../src/guard) is unchanged and stays supported. You do not need the SDK to
protect a Go service.

| | `src/guard` | `chabi.Verifier` |
|---|---|---|
| Status | Released with Chabi | New, not independently reviewed, not published yet |
| A new token while the keys cannot be fetched | 401 `invalid_token` | 503 `identity_unavailable` |
| A token without `token_use` | Accepted | Refused |
| A token bound to a key (`cnf`) | Accepted with its DPoP proof | Refused |
| Keys over plain `http:` | Any URL | Loopback only, unless `AllowInsecureHTTP` |
| Redirects when fetching keys | Followed | Refused |
| Audiences | One | One or several |
| Clock | The system's | Can be injected |

## Sign users in from a server

`ConfidentialClient` is for a server that holds the client secret. Make one for the whole server.
It keeps nothing about a user. Passwords, codes and tokens are of the type `Secret`, which does
not show its text when it is printed. `NewSecret` makes one, and `Reveal` gives the text.

```go
func newClient() (*chabi.ConfidentialClient, error) {
	return chabi.NewConfidentialClient(
		chabi.ClientConfig{BaseURL: "https://id.example.com", ClientID: "app_..."},
		chabi.NewSecret(os.Getenv("CHABI_CLIENT_SECRET")))
}

// signIn gives the tokens, or the token for the second step when the user has MFA.
func signIn(ctx context.Context, client *chabi.ConfidentialClient, email, password string) (*chabi.Tokens, chabi.Secret, error) {
	tokens, err := client.Login(ctx, chabi.Credentials{Email: email, Password: chabi.NewSecret(password)})
	var e *chabi.Error
	if errors.Is(err, chabi.ErrMFARequired) && errors.As(err, &e) {
		mfaToken, _, _ := e.MFA() // the password was right: ask for the code
		return nil, mfaToken, nil
	}
	return tokens, chabi.Secret{}, err
}

func finishSignIn(ctx context.Context, client *chabi.ConfidentialClient, mfaToken chabi.Secret, code string) (*chabi.Tokens, error) {
	return client.LoginMFA(ctx, chabi.MFAStep{Token: mfaToken, Code: chabi.NewSecret(code)})
}
```

After a wrong code (`invalid_mfa_code`) the same MFA token can be tried again. The client also has
`Register`, `SignUpFields`, `InspectInvitation`, `AcceptInvitation`, `Refresh`, `Logout`, `Profile`,
`UpdateProfile`, `Authorize`, `ExchangeCode`, `Introspect` and
`ClientCredentials`. The last one gets a token for the application itself, with no user in it.

**Say who the call is for.** Without that, Chabi sees your server for every user, and all of them
share its rate limit for one address:

```go
func forUser(r *http.Request) context.Context {
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	return chabi.WithForwarded(r.Context(), chabi.Forwarded{IP: from.Addr().WithZone(""), UserAgent: r.UserAgent()})
}
```

Chabi uses the address only when it runs with `CHABI_TRUST_PROXY_HEADERS=true`. Take it from the
connection, or from a proxy that you run, and never from a header that a user can write.

### When the tenant requires MFA

A tenant can require a second step from its users
([tenant policy](../../docs/authentication.md#tenant-policy)). A user who has not set one up yet
then gets `mfa_enrollment_required` for the right password, from `Login`, `Authorize` and
`SignInWithPKCE`. **It is an `ErrAPI`, not an `ErrMFARequired`, and `Error.MFA()` gives nothing.** The
user has to set up an authenticator app before there is a session. The SDK has no method of its own
for that yet; it goes through `Request`:

```go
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
```

Show the URI as a QR code, and the recovery codes once: Chabi does not send them again. A web server
does the two calls in two requests of the browser, and keeps the enrollment token on its side in
between; whoever has it can set up the user's authenticator. The tokens of a program on the user's
computer go to `Session.Adopt`. A public application can use this route too, after `SignInWithPKCE`.
The live tests go this way with both clients.

**Other sign-ins without a method of their own:**

- **Security keys as the second step.** The error is an `ErrMFARequired`, but `MFAStep` takes only a code
  from an authenticator app or a recovery code. For a key, send the MFA token as `mfa_token` to
  `/api/v1/auth/login/mfa/webauthn`, and then the browser's answer to `/api/v1/auth/login/mfa`, as
  [the documentation](../../docs/authentication.md#security-keys-webauthn) says.
- **Passkeys, Google and GitHub, and OPAQUE** (experimental). Their routes are in
  [the documentation](../../docs/authentication.md) too.

All of these answer in Chabi's envelope, so `Request` reaches them, and the tokens are read as above.
The SDK's tests do not cover them.

### Many users, one refresh each

A Chabi refresh token works once. A second use looks like theft, and Chabi ends the session. A
browser often sends several requests at once with the same expired session, so a server has to
refresh only once for all of them. `RefreshGate` does that:

```go
func newGate(client *chabi.ConfidentialClient) (*chabi.RefreshGate, error) {
	return chabi.NewRefreshGate(client.Refresh, chabi.RefreshGateConfig{})
}

// renew gives the new tokens. Save both in place of the old ones. After an ErrSignedOut the
// session is over: delete it, and ask the user to sign in again.
func renew(ctx context.Context, gate *chabi.RefreshGate, refreshToken chabi.Secret, sessionID string) (*chabi.Tokens, error) {
	return gate.Refresh(ctx, refreshToken, sessionID)
}

func signOut(ctx context.Context, client *chabi.ConfidentialClient, gate *chabi.RefreshGate, refreshToken chabi.Secret, sessionID string) error {
	defer gate.Forget(sessionID) // after Logout, also when it failed
	return client.Logout(ctx, refreshToken)
}
```

- After any error but `ErrSignedOut`, keep the session.
- Callers that share a refresh share the context values of the first one, and so its `Forwarded`.
  Work out how long the tokens live from `ExpiresAt`, because `ExpiresIn` counts from the refresh.
- **The gate works within one process.** With several, send all requests of a session to the same one.
- It keeps the new tokens in memory for requests that still come with the old one. After 30 seconds
  (`Remember`) it does not hand them out any more, but it removes them only at the next call of any
  kind. `Forget` removes those of one session at once.

### User fields

**New, not independently reviewed.** An administrator of a tenant declares fields that its users have,
such as a team or a badge number. Both clients ask which fields a sign-up form needs, send values, and
read them:

```go
// signUp takes the answers of a form by the name of the field.
func signUp(ctx context.Context, client *chabi.ConfidentialClient, email string, password chabi.Secret, form map[string]string) (*chabi.User, error) {
	declared, err := client.SignUpFields(ctx)
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	for _, field := range declared {
		text := form[field.Name]
		switch {
		case text == "":
			// Chabi refuses the registration when RequiredAtSignUp is set.
		case field.Type == chabi.FieldInteger:
			values[field.Name] = json.Number(text)
		case field.Type == chabi.FieldBoolean:
			values[field.Name] = text == "yes"
		default:
			values[field.Name] = text
		}
	}
	return client.Register(ctx, chabi.Registration{Email: email, Password: password, Fields: values})
}

func leaveTeam(ctx context.Context, client *chabi.ConfidentialClient, accessToken chabi.Secret) (*chabi.Profile, error) {
	return client.UpdateProfile(ctx, accessToken, chabi.ProfileUpdate{Fields: map[string]any{"team": nil}}) // nil clears
}
```

- **What you read** is in `User.Fields`, `Profile.Fields` and `Claims.Fields`: a `string`, an `int64` or a
  `bool` each. The map is empty, and not nil, when there are no values, also with a server that has no user
  fields. An answer with another kind of value, a decimal for example, is an `invalid_response`, and such a
  token is refused.
- **What you send** is a `string`, a `bool`, an integer type, a `json.Number` that is a whole number, or
  `nil`. **A `float64` is refused before anything is sent**, because a large number in it has been rounded.
  `encoding/json` makes one of every number in a `map[string]any`, so decode a browser's JSON with
  `Decoder.UseNumber`. Chabi takes whole numbers from -9007199254740991 to 9007199254740991.
  A string that is not valid UTF-8 is refused too, also as `Registration.Name` or `ProfileUpdate.Name`.
  The error names the field if a field can have that name, and never shows the value.
- **`UpdateProfile`** sends what is given: a `Name` that is not nil, and the values in `Fields`. The others
  stay. A user can set only the fields that `SignUpFields` lists. For a value or a field that Chabi does not
  accept, the code is `validation_failed`, and `Details()` has the key `fields.<name>`. There is no
  `If-Match`: an update overwrites what somebody else changed in the meantime.
- **In a token** are only the fields that the application lists in its `token_fields`, with the values from
  when the token was issued. `Introspect` does not give them. UserInfo gives the present ones; call it with
  `net/http`, and decode it with `UseNumber`.
- **Declaring fields and setting the ones of another user** is for administrators and goes through `Request`.
  Its answer is JSON text, so it keeps every digit.
- **Printing.** `fmt` and `log/slog` do not show the values when they print a `User`, `Profile`, `Claims`,
  `Registration` or `ProfileUpdate`, or a pointer to one. The values are not of the type `Secret`, so there
  are more limits than for a token: `fmt` can show them with `%w` and `%p`, and when the value is in an
  unexported field of a struct of yours, and slog's JSON handler shows them for a struct, slice or map with
  one inside. Log the ID of the user instead.

### Manage groups

A group gives its roles to every user in it. `ConfidentialClient` has a method for
each operation on groups:

```go
// addToSupport makes a group with one role, and puts a user into it.
func addToSupport(ctx context.Context, client *chabi.ConfidentialClient, admin chabi.Secret, tenantID, roleID, userID string) error {
	group, err := client.CreateGroup(ctx, admin, tenantID, chabi.GroupInput{Name: "support", Description: "Answers mail"})
	if err != nil {
		return err // CodeNameTaken, CodeGroupLimitReached
	}
	if err := client.AssignGroupRole(ctx, admin, tenantID, group.ID, roleID); err != nil {
		return err
	}
	return client.AddGroupMember(ctx, admin, tenantID, group.ID, userID)
}
```

- **The bearer is an administrator's access token or Chabi's root key.** Whoever has it controls the
  tenant, or all of Chabi. Keep it on your server, and out of logs and of code. These calls do not carry
  the application's client secret.
- **A token that is bound to a key (DPoP) cannot be used here.** These calls send `Bearer` and no proof,
  and Chabi refuses such a token without one. Take an administrator's token that was issued without DPoP.
- A role with the permission `chabi:admin` makes every member of the group an administrator.
- The others are `ListGroups`, `GetGroup`, `UpdateGroup`, `DeleteGroup`, `ListGroupRoles`,
  `UnassignGroupRole`, `ListGroupMembers`, `RemoveGroupMember` and `ListUserGroups`. `UpdateGroup` sends
  only the fields that are not nil: `chabi.GroupUpdate{Description: new("")}` clears the description. An
  empty name is refused before it is sent, here as in `CreateGroup`.
- An ID can be any text and stays one part of the path (`a/b` is sent as `a%2Fb`). Refused before
  anything is sent: an empty one, one with a control character, and one with `.` or `..` as a part
  of a path, such as `../x`, also percent-encoded.
- `ListGroups` and `ListGroupMembers` give one page: go on with a higher offset until a page has fewer
  entries than its limit (20 when it is 0, and at most 100).
- **No `ETag` and no `If-Match`.** An update overwrites what somebody else changed in the meantime.
  `Request` does not give or take these headers either: where you need them, call the route with
  `net/http`.

### Invite people

**New, not independently reviewed.** An administrator of a tenant invites a person by email. The user is
created when that person accepts, with the roles, the groups and the values of user fields that the
invitation gives. That works also while the tenant has closed sign-up; `Register` then fails with
`CodeSignUpClosed`.

```go
// invite has Chabi mail the token to the address.
func invite(ctx context.Context, client *chabi.ConfidentialClient, admin chabi.Secret, tenantID, email, roleID string) (*chabi.Invitation, error) {
	sent, err := client.CreateInvitation(ctx, admin, tenantID, chabi.InvitationInput{
		Email: email, RoleIDs: []string{roleID}, ExpiresIn: new(72 * time.Hour),
	})
	if err != nil {
		return nil, err // CodeEmailTaken: the address has an account in the tenant
	}
	return &sent.Invitation, nil
}

// join is what your page does for the person, with the token from the link.
func join(ctx context.Context, client *chabi.ConfidentialClient, token chabi.Secret, askForPassword func(tenant, email string) chabi.Secret) (*chabi.User, error) {
	invitation, err := client.InspectInvitation(ctx, token)
	if err != nil {
		return nil, err // CodeInvalidVerificationToken: unknown, used, expired or revoked; Chabi does not say which
	}
	password := askForPassword(invitation.TenantName, invitation.Email)
	return client.AcceptInvitation(ctx, chabi.InvitationAcceptance{Token: token, Password: password}) // then Login
}
```

- **The token is a secret.** Whoever has it can create the account. The SDK sends it in the body of a
  request only, and it is of the type `Secret`. A page that gets it in a link should load nothing from other
  sites, and remove it from the address bar.
- **Chabi mails the token** unless `SendEmail` is `new(false)`. Then, and only then, `SentInvitation.Token`
  has it, this once, for you to hand over. The address does not count as verified in that case.
- **What you leave out is not sent.** `Name`, `ExpiresIn` and `SendEmail` are pointers: nil is left out, and
  `new("")` is sent. `ExpiresIn` is in whole seconds, from an hour to 30 days, and 7 days by default.
- `InspectInvitation` and `AcceptInvitation` are in both clients. The application must be one of the tenant
  that invited. In `InvitationAcceptance`, a `Name` replaces the one in the invitation, and `Fields` can set
  the fields that `SignUpFields` lists; nil clears a value, and one that is left out stays.
- The others are only in `ConfidentialClient`: `CreateInvitation`, `ListInvitations`, `GetInvitation`,
  `ResendInvitation` and `RevokeInvitation`. They take an administrator's token or the root key, and what is
  said about it, about IDs and about pages under [groups](#manage-groups) holds here too.
- **A second `CreateInvitation` for an address replaces the first**, and so does one after a lost answer: the
  earlier token stops working. A resend does the same with the token, and the values of user fields of an
  invitation that had expired are gone.
- `CodeInvitationClosed` means that the invitation was accepted or revoked before, and
  `CodeInvitationInProgress` that it is being accepted at this moment: try again in a minute.
  `CodeConflict` means that another administrator sent or replaced it at the same time.
- When the answer to `AcceptInvitation` is lost, the account may exist: try a sign-in.
- Accepting an invitation with OPAQUE (experimental) has no method here.

## Command-line and desktop programs

`PublicClient` is for a program that runs on the user's computer. It has no place for a client
secret. Register the application in Chabi as `public`, with its redirect URI. Nothing is
redirected: Chabi has no pages, and your program asks for the password.

```go
func openSession(ctx context.Context, email, password string, askForCode func() string) (*chabi.Session, error) {
	client, err := chabi.NewPublicClient(chabi.ClientConfig{BaseURL: "https://id.example.com", ClientID: "app_..."})
	if err != nil {
		return nil, err
	}
	session, err := client.Session(chabi.SessionConfig{AllowedOrigins: []string{"https://api.example.com"}})
	if err != nil {
		return nil, err
	}
	request := chabi.AuthorizeRequest{
		RedirectURI: "com.example.app:/callback",
		Credentials: &chabi.Credentials{Email: email, Password: chabi.NewSecret(password)},
	}
	tokens, err := client.SignInWithPKCE(ctx, request)
	var e *chabi.Error
	if errors.Is(err, chabi.ErrMFARequired) && errors.As(err, &e) {
		mfaToken, _, _ := e.MFA()
		request.Credentials, request.MFA = nil, &chabi.MFAStep{Token: mfaToken, Code: chabi.NewSecret(askForCode())}
		tokens, err = client.SignInWithPKCE(ctx, request)
	}
	if err != nil {
		return nil, err
	}
	return session, session.Adopt(ctx, tokens)
}

func getNotes(ctx context.Context, session *chabi.Session) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.example.com/notes", nil)
	if err != nil {
		return nil, err
	}
	res, err := session.Do(req)
	if err != nil {
		return nil, err // ErrSignedOut: ask the user to sign in again
	}
	defer res.Body.Close()
	return io.ReadAll(res.Body)
}
```

`SignInWithPKCE` asks for an authorization code and exchanges it, with the S256 method of RFC 7636.
A `Session` keeps one user signed in, and many goroutines can use it:

- `Adopt` starts it with the tokens of a sign-in.
- `AccessToken` gives a token that is good for a while yet. It refreshes when it has to, and
  goroutines that come at the same time share one refresh.
- `Do` sends a request with the access token, only to `AllowedOrigins`: by default the client's own
  origin, and otherwise exactly your list. After a 401 it gets another token and sends the request
  again, once. So the body must be one that can be sent twice (`GetBody`).
- `HasSession` says whether there is a session to go on with, after a restart for example.
- `SignOut` forgets the tokens and ends the session at Chabi. It does every step also when one
  fails, or when its context ends.

## Where the refresh token lives

**If you have a backend, keep the refresh token there.** Whoever has it is signed in as the user.

A `Session` keeps it in memory. That is the default and the only store that comes with the SDK, so
the user has to sign in again after a restart. The SDK never writes to a file. To keep users signed
in for longer, write a `TokenStore` over the key store of the operating system:

```go
type keyStore interface { // whatever library you use
	Get(name string) (string, error) // "" when there is none
	Set(name, value string) error
	Delete(name string) error
}

type tokenStore struct{ keys keyStore }

func (s tokenStore) Load(context.Context) (chabi.Secret, error) {
	text, err := s.keys.Get("chabi-refresh-token")
	return chabi.NewSecret(text), err
}

func (s tokenStore) Save(_ context.Context, token chabi.Secret) error {
	return s.keys.Set("chabi-refresh-token", token.Reveal())
}

func (s tokenStore) Clear(context.Context) error { return s.keys.Delete("chabi-refresh-token") }
```

Pass it as `SessionConfig.Store`. You then take on this:

- **`Save` must really have saved** when it returns nil. If the program stops and the store still has
  the old token, the next start uses that one a second time, and Chabi ends the session.
- **Failures are yours to handle.** When `Save` fails, the call returns the store's error, the SDK
  tries to clear the store, and the session goes on from memory.
- **A store that hangs makes every call wait,** `SignOut` too. Give one that can hang a time limit.
- **One `Session` for each stored token.** Two over one store, in two processes for example, would
  both use the same token. If you need that, give all of them the same `SessionConfig.Lock`. The
  store then says who is signed in: when another process signs in another user, `AccessToken` and
  `SignOut` act on that one. A sign-out in one process is not seen at once in the others, which use
  the access token they have until it is about to expire or is refused.

## Errors

Every failure to do with Chabi, a token or a session is a `*chabi.Error`. `errors.As` gives its
`Code` and `Status`, and `errors.Is` says what kind it is. **Branch on the code**, not on the
message. A mistake in the arguments is a plain error, an error of your own store or lock reaches you
as it is, and so may the error of your context.

| `errors.Is` | When | Also |
|---|---|---|
| `ErrSignedOut` | The session is over. **Test for it first**: it wraps Chabi's answer and matches that kind too | |
| `ErrMFARequired` | The password was right and a second step is needed. It is an `ErrAPI` too | `Error.MFA()` |
| `ErrAPI` | Chabi answered with an error; `Code` is Chabi's, or `unexpected` ([when](#what-an-error-hides)) | `Details()`, `RequestID`, `RetryAfter` |
| `ErrUnavailable` | No usable answer: `unavailable` (network, time limit, redirect) or `invalid_response` | `Unwrap()` |
| `ErrToken` | A verifier refused a token | `Reason()` |
| `ErrForbidden` | A permission or a role is missing | |
| `ErrKeysUnavailable` | A verifier does not have the token's key and could not fetch the keys | |

```go
func explain(err error) string {
	var e *chabi.Error
	if !errors.As(err, &e) {
		return "Sign-in does not work right now."
	}
	switch e.Code {
	case chabi.CodeInvalidCredentials:
		return "Wrong email or password."
	case chabi.CodeAccountLocked, chabi.CodeRateLimited:
		return fmt.Sprintf("Try again in %s.", max(e.RetryAfter, time.Minute))
	default: // Chabi has more codes, and may add some
		return "Sign-in failed."
	}
}
```

[The API documentation](../../docs/api.md#error-codes) explains Chabi's codes. **Four of them end a
session when they answer a refresh**: `invalid_refresh_token`, `refresh_token_reused`,
`invalid_grant` and `account_disabled`. So does an answer of Chabi that says the refresh worked but
brings no usable tokens. After any other failure the session stays as it was.

`Details()` can hold what a user typed, and `Reason()` is not for the caller. Neither is printed with
the error.

### What an error hides

**An error hides what it would repeat of your request.** An answer can come from a proxy or a debugging
server that repeats the request. When its message has one of the values below in it, the message is
replaced by one that says so. The path of the call is left out of an error when it has a value of 16 bytes
or more in it, or a shorter one as a whole segment.

- **Which values count:** the credentials in `Authorization` (the token, or the application's
  credentials and the client secret alone), and **every text and number in the body and the query**, whatever it
  is for, except those of `client_id`, `email`, `name`, `description`, `redirect_uri`, `scope`,
  `grant_type`, `response_type`, `code_challenge`, `code_challenge_method`, `limit`, `offset`,
  `status` and `expires_in_seconds`.
  Inside `fields`, the values of user fields, all count, also `true` and `false`, and also those of a field
  that has one of these names.
- **So a harmless message can be hidden too, and a short value hides many.** After `Request` with the
  body `{"plan":"basic"}` each message with "basic" in it is hidden, and after `{"days":3}` each
  with a "3".
- **`RequestID`** is empty when it has one of these values in it. A value of the body with less than
  16 bytes hides only an ID that is that value and nothing else, because a "3" is in many an ID by chance.
  The credentials in `Authorization`, a client secret in the body and the values of the query hide an
  ID that has them in it at any length.
- **The code can change.** `Code` is Chabi's own unless it equals one of these values, contains one of
  16 bytes or more, or cannot be a code (letters, digits, `_`, `.` and `-`, at most 64). An error answer
  then has the code `unexpected`, as one without a code has, and an answer with a 2xx status is read
  as if it had no error: mostly that is `invalid_response`.
- **What is found:** a whole value, in any letter case, as it is, percent-encoded, or with the usual escapes
  of JSON.
  A part of one is not noticed: a proxy that cuts a token short still shows that part.
  `Details()` are not checked.

## Things to know

- **A refresh is never tried again by the SDK.** When the answer to one is lost, nobody knows whether
  Chabi has used the token up. The session is kept, and your next call sends the same token again. If
  Chabi had used it, that call ends the session and the user signs in again.
- **`json.Marshal` writes tokens.** `Tokens` and `Secret` hide their text from `fmt`, and from
  `log/slog` when they are the value itself. `json.Marshal` does write it, so that a backend can seal
  a session into its own storage. slog's JSON handler uses `json.Marshal` for a struct, slice or map
  with tokens inside, and so writes them into the log. Log `SessionID` instead.
- **The ID token is not checked.** `Tokens.IDToken` is what Chabi sent, and a verifier refuses ID
  tokens. If you rely on one, check it yourself, the `nonce` included.
- **Plain HTTP is refused**, except for this computer (`localhost`, `127.0.0.1`, `[::1]` and names
  that end in `.localhost`). `AllowInsecureHTTP` turns that off, and passwords and tokens can then be
  read on their way.
- **Proxies.** By default the SDK uses the proxy of the environment for `https:`, and none for
  `http:`, where the proxy would see everything. With an `HTTPClient` of your own that is up to its
  transport.
- **An `HTTPClient` of your own** is copied, and the copy follows no redirect. Its transport must end a
  request when the request's context ends. One that does not may still be sending a refresh token
  after the SDK has given the call up. The same client then waits for that answer, but another client
  or another process does not know of it, also with a `Lock`.
- **Redirects are not followed**, neither from Chabi nor in `Session.Do`.
- **Time limits.** A call to Chabi has 10 seconds (`Timeout`), and a fetch of the keys 5. `Session.Do`
  has none but the context of the request and the `Timeout` of `SessionConfig.HTTPClient`. When a
  context ends, only that caller stops waiting: a refresh that has begun goes on, because its new
  token would be lost.
- **`Response.Request` of `Session.Do` has the access token in its header.** Do not print it.
- **Most other routes of Chabi** go through `Request`, with the same errors. It returns the `data` of
  the answer only, so a list that is longer than its page is cut without a sign: ask with `limit` (at
  most 100) and `offset` until a page has fewer entries than its limit. A route that does not answer in
  Chabi's envelope, such as `/api/v1/oauth/userinfo`, fails with `invalid_response`.
  The path is
  checked before anything is sent: it starts with one `/`, is ASCII without white space, `\` or `#`,
  has no `%` that starts no escape, and before the query no `.` or `..` as a segment, also
  percent-encoded up to four times (`..%2F`, `%252e%252e`). Percent-encode an ID that you put into it.
- **Some sign-ins have no method of their own**: the set-up of MFA that a tenant requires, security keys,
  passkeys, Google and GitHub, and OPAQUE. See [above](#when-the-tenant-requires-mfa).
- **A new device.** `SignInWithPKCE` gives the token of a new device in `Tokens.Device`, but when the
  exchange fails after a code was accepted, that token is lost. An application that tracks devices
  should call `Authorize` and `ExchangeCode` itself.
- **Versions.** The SDK has the version of the Chabi release it is in. CI
  tests it against a Chabi built from the same commit, and against no other version. Before 1.0 a minor
  version may break something: read the [changelog](../../CHANGELOG.md).
- The SDK does not log, does not read the environment (but for the proxy settings above) and does not
  touch a file.

## Tests

From the root of the repository:

```sh
make -C src test-sdk-go
```

It checks the format, runs `go vet`, and runs the unit tests against a fake Chabi. `make -C src check`
includes the same tests. CI also runs the SDK against a real Chabi, in two ways:

- `go test -count=1 -race -tags live ./live`, after `examples/setup.sh`. There is no skip in these tests:
  a missing setting is a failure. Chabi needs `CHABI_MFA_KEY`, `CHABI_ID_TOKEN_ALG=RS512` and raised
  rate limits; the `sdk-go` job in `.github/workflows/ci.yml` has the exact settings.
- `examples/verify.py` against [`internal/contract`](internal/contract/main.go), a small notes API that
  uses only this SDK and the standard library. It is an example of the
  [contract of the examples](../../examples/README.md#the-contract-every-server-example-implements) and
  not a complete sign-in: for a user with MFA its `/login` answers `mfa_required` without the token
  that the second step needs.

The tests against a real Chabi do not show everything. Device tokens, `RememberDevice` and the rule that
`account_disabled` ends a session are tested with the fake only, and the live tests do not show that
Chabi uses the address of `Forwarded`.
