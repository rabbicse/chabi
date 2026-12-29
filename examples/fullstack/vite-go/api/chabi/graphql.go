package chabi

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// The GraphQL documents of CONTRACT.md section 10, one operation per file.
//
//go:embed graphql/*.graphql
var documentFiles embed.FS

// documents maps an operation name ("Login") to its document.
var documents = loadDocuments()

var operationName = regexp.MustCompile(`^(?:query|mutation) ([A-Za-z]+)\b`)

func loadDocuments() map[string]string {
	files, err := documentFiles.ReadDir("graphql")
	if err != nil {
		panic(err)
	}
	docs := map[string]string{}
	for _, f := range files {
		b, err := documentFiles.ReadFile("graphql/" + f.Name())
		if err != nil {
			panic(err)
		}
		m := operationName.FindStringSubmatch(string(b))
		if m == nil {
			panic("chabi: " + f.Name() + " does not start with a named operation")
		}
		docs[m[1]] = string(b)
	}
	return docs
}

// GraphQL calls Chabi's GraphQL API at CHABI_URL/graphql (CONTRACT.md
// section 10). Credentials travel only in the Authorization header, never as
// arguments.
type GraphQL struct {
	endpoint string // CHABI_URL/graphql
	basic    string
	http     *http.Client
}

// NewGraphQL returns a GraphQL client for the application with this client ID
// and secret.
func NewGraphQL(chabiURL, clientID, clientSecret string) *GraphQL {
	return &GraphQL{endpoint: strings.TrimRight(chabiURL, "/") + "/graphql",
		basic: basicAuth(clientID, clientSecret), http: httpClient()}
}

func (c *GraphQL) Name() string { return "graphql" }

// call runs the operation op and decodes data.<field> into out (when out is
// not nil). A null or missing field is an answer the backend cannot read.
func (c *GraphQL) call(ctx context.Context, op, field, auth string, meta ClientMeta, vars map[string]any, out any) error {
	doc, ok := documents[op]
	if !ok {
		panic("chabi: no GraphQL document for " + op)
	}
	if vars == nil {
		vars = map[string]any{}
	}
	b, err := json.Marshal(map[string]any{"query": doc, "operationName": op, "variables": vars})
	if err != nil {
		return Upstream("the request could not be built")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(b))
	if err != nil {
		return Upstream("the request could not be built")
	}
	setHeaders(req, auth, meta.clean())
	req.Header.Set("Content-Type", "application/json")

	res, err := c.http.Do(req)
	if err != nil {
		return Unavailable()
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return Unavailable()
	}

	var body struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []struct {
			Message    string `json:"message"`
			Extensions struct {
				Code    string                     `json:"code"`
				Details map[string]json.RawMessage `json:"details"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	parsed := json.Unmarshal(raw, &body) == nil
	// Chabi's error: the first one decides (CONTRACT.md section 8.4). Its
	// HTTP status is 200, or 400/405/413/415 when the request was refused
	// before execution; the table gives the status either way.
	if parsed && len(body.Errors) > 0 && body.Errors[0].Extensions.Code != "" {
		e := body.Errors[0]
		return FromChabi(e.Extensions.Code, e.Message, stringDetails(e.Extensions.Details))
	}
	switch {
	case res.StatusCode == 502 || res.StatusCode == 503 || res.StatusCode == 504:
		// A proxy in between answered.
		return Unavailable()
	case res.StatusCode != http.StatusOK:
		return Upstream(fmt.Sprintf("Chabi answered %d without an error body", res.StatusCode))
	case !parsed:
		return Upstream("Chabi's answer is not JSON")
	case len(body.Errors) > 0:
		return Upstream("Chabi answered with an error without a code")
	}
	data := body.Data[field]
	if len(data) == 0 || string(data) == "null" {
		return Upstream("Chabi's answer has no data")
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return Upstream("Chabi's answer has an unexpected shape")
	}
	return nil
}

// gqlTokens is GraphQL's Tokens type. The refresh fields are nullable there.
type gqlTokens struct {
	AccessToken      string `json:"accessToken"`
	ExpiresIn        int64  `json:"expiresIn"`
	RefreshToken     string `json:"refreshToken"`
	RefreshExpiresIn int64  `json:"refreshExpiresIn"`
	SessionID        string `json:"sessionId"`
}

func (t *gqlTokens) tokens() (Tokens, error) {
	if t == nil {
		return Tokens{}, Upstream("Chabi's token answer is incomplete")
	}
	return complete(Tokens(*t))
}

// signIn is LoginResult: the tokens are under "tokens".
func (c *GraphQL) signIn(ctx context.Context, op, field string, m ClientMeta, vars map[string]any) (Tokens, error) {
	var r struct {
		Tokens *gqlTokens `json:"tokens"`
	}
	if err := c.call(ctx, op, field, c.basic, m, vars, &r); err != nil {
		return Tokens{}, err
	}
	return r.Tokens.tokens()
}

// done is a mutation whose answer is true.
func (c *GraphQL) done(ctx context.Context, op, field, auth string, m ClientMeta, vars map[string]any) error {
	var ok bool
	if err := c.call(ctx, op, field, auth, m, vars, &ok); err != nil {
		return err
	}
	if !ok {
		return Upstream("Chabi did not confirm " + field)
	}
	return nil
}

func (c *GraphQL) Register(ctx context.Context, r Register) (User, error) {
	vars := map[string]any{"email": r.Email, "password": r.Password}
	if r.Name != "" {
		vars["name"] = r.Name
	}
	var u struct {
		ID string `json:"id"`
	}
	if err := c.call(ctx, "Register", "register", c.basic, MetaFrom(ctx), vars, &u); err != nil {
		return User{}, err
	}
	return User{ID: u.ID}, nil // the document asks only for the ID; nothing else is used
}

func (c *GraphQL) Login(ctx context.Context, email, password string, m ClientMeta) (Tokens, error) {
	return c.signIn(ctx, "Login", "login", m, map[string]any{"email": email, "password": password})
}

func (c *GraphQL) LoginMFA(ctx context.Context, mfaToken, code string, m ClientMeta) (Tokens, error) {
	return c.signIn(ctx, "LoginMfa", "loginMfa", m, map[string]any{"mfaToken": mfaToken, "mfaCode": code})
}

func (c *GraphQL) Refresh(ctx context.Context, refreshToken string, m ClientMeta) (Tokens, error) {
	var t *gqlTokens
	if err := c.call(ctx, "Refresh", "refresh", c.basic, m, map[string]any{"refreshToken": refreshToken}, &t); err != nil {
		return Tokens{}, err
	}
	return t.tokens()
}

func (c *GraphQL) Logout(ctx context.Context, refreshToken string, m ClientMeta) error {
	return c.done(ctx, "Logout", "logout", c.basic, m, map[string]any{"refreshToken": refreshToken})
}

func (c *GraphQL) Introspect(ctx context.Context, token string) (Introspection, error) {
	var in struct {
		Active      bool     `json:"active"`
		Subject     string   `json:"subject"`
		Email       string   `json:"email"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		SessionID   string   `json:"sessionId"`
	}
	if err := c.call(ctx, "IntrospectToken", "introspectToken", c.basic, MetaFrom(ctx), map[string]any{"token": token}, &in); err != nil {
		return Introspection{}, err
	}
	return Introspection{Active: in.Active, Sub: in.Subject, Email: in.Email, Roles: in.Roles,
		Permissions: in.Permissions, SessionID: in.SessionID}, nil
}

func (c *GraphQL) Me(ctx context.Context, access string) (Profile, error) {
	var p struct {
		User *struct {
			ID    string `json:"id"`
			Email string `json:"email"`
			Name  string `json:"name"`
		} `json:"user"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := c.call(ctx, "Me", "me", bearer(access), MetaFrom(ctx), nil, &p); err != nil {
		return Profile{}, err
	}
	if p.User == nil {
		return Profile{}, Upstream("Chabi's profile has no user")
	}
	return Profile{Sub: p.User.ID, Email: p.User.Email, Name: p.User.Name, Roles: p.Roles, Permissions: p.Permissions}, nil
}

func (c *GraphQL) Sessions(ctx context.Context, access string) ([]Session, error) {
	var page struct {
		Items []struct {
			ID        string    `json:"id"`
			IP        string    `json:"ip"`
			UserAgent string    `json:"userAgent"`
			CreatedAt time.Time `json:"createdAt"`
		} `json:"items"`
	}
	if err := c.call(ctx, "MySessions", "mySessions", bearer(access), MetaFrom(ctx), nil, &page); err != nil {
		return nil, err
	}
	out := make([]Session, len(page.Items))
	for i, s := range page.Items {
		out[i] = Session{ID: s.ID, IP: s.IP, UserAgent: s.UserAgent, CreatedAt: s.CreatedAt}
	}
	return out, nil
}

func (c *GraphQL) RevokeSession(ctx context.Context, access, id string) error {
	return c.done(ctx, "RevokeMySession", "revokeMySession", bearer(access), MetaFrom(ctx), map[string]any{"sessionId": id})
}

func (c *GraphQL) MFA(ctx context.Context, access string) (MFAStatus, error) {
	var m struct {
		Enabled           bool `json:"enabled"`
		RecoveryCodesLeft int  `json:"recoveryCodesLeft"`
	}
	if err := c.call(ctx, "MyMfa", "myMfa", bearer(access), MetaFrom(ctx), nil, &m); err != nil {
		return MFAStatus{}, err
	}
	return MFAStatus(m), nil
}

func (c *GraphQL) BeginTOTP(ctx context.Context, access, password string) (TOTPSetup, error) {
	var s struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauthUri"`
	}
	if err := c.call(ctx, "BeginTotp", "beginTotp", bearer(access), MetaFrom(ctx), map[string]any{"password": password}, &s); err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup(s), nil
}

func (c *GraphQL) ConfirmTOTP(ctx context.Context, access, code string) ([]string, error) {
	var codes []string
	if err := c.call(ctx, "ConfirmTotp", "confirmTotp", bearer(access), MetaFrom(ctx), map[string]any{"mfaCode": code}, &codes); err != nil {
		return nil, err
	}
	return codes, nil
}

// Compile-time check that GraphQL implements Client.
var _ Client = (*GraphQL)(nil)
