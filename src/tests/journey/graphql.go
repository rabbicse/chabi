package journey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// GraphQL runs the journey through POST /graphql.
func GraphQL(ctx context.Context, t Target) error {
	return run(ctx, "gql", &gqlDriver{url: t.HTTPURL + "/graphql", http: t.httpClient(), adminKey: t.AdminKey})
}

type gqlDriver struct {
	url, adminKey string
	http          *http.Client
}

// do runs one operation. A field that fails is HTTP 200 with an entry in
// "errors" whose extensions.code is the error code (docs/graphql.md); it
// becomes an *apiError. Nothing from a body reaches an error message.
func (d *gqlDriver) do(ctx context.Context, bearer, query string, vars map[string]any, out any) error {
	raw, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return errors.New("cannot encode the request")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", d.url, bytes.NewReader(raw))
	if err != nil {
		return errors.New("cannot build the request")
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := d.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("request failed: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading the response failed: %w", err)
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Extensions struct{ Code string } `json:"extensions"`
		} `json:"errors"`
	}
	decodeErr := json.Unmarshal(body, &env)
	if len(env.Errors) > 0 && env.Errors[0].Extensions.Code != "" {
		return &apiError{status: strconv.Itoa(res.StatusCode), code: env.Errors[0].Extensions.Code}
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", res.StatusCode)
	}
	if decodeErr != nil || len(env.Errors) > 0 {
		return errors.New("the response is not a documented GraphQL result")
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return errors.New("the response data has an unexpected shape")
	}
	return nil
}

// ok runs an operation whose field returns true.
func (d *gqlDriver) ok(ctx context.Context, bearer, query string, vars map[string]any) error {
	var out map[string]bool
	if err := d.do(ctx, bearer, query, vars, &out); err != nil {
		return err
	}
	for _, v := range out {
		if v {
			return nil
		}
	}
	return errors.New("the operation did not return true")
}

func (d *gqlDriver) createTenant(ctx context.Context, slug string) (string, error) {
	var out struct{ CreateTenant struct{ ID string } }
	err := d.do(ctx, d.adminKey, `mutation($slug: String!, $name: String!) { createTenant(slug: $slug, name: $name) { id } }`,
		map[string]any{"slug": slug, "name": "Journey " + slug}, &out)
	return out.CreateTenant.ID, err
}

func (d *gqlDriver) createApplication(ctx context.Context, tenantID, name string) (application, error) {
	var out struct {
		CreateApplication struct {
			Application  struct{ ClientID string }
			ClientSecret string
		}
	}
	err := d.do(ctx, d.adminKey, `mutation($t: ID!, $in: ApplicationInput!) { createApplication(tenantId: $t, input: $in) { application { clientId } clientSecret } }`,
		map[string]any{"t": tenantID, "in": map[string]any{"name": name, "type": "confidential"}}, &out)
	c := out.CreateApplication
	return application{clientID: c.Application.ClientID, secret: c.ClientSecret}, err
}

func (d *gqlDriver) register(ctx context.Context, app application, email, password string) (string, error) {
	var out struct{ Register struct{ ID string } }
	err := d.do(ctx, "", `mutation($e: String!, $p: String!, $c: String, $s: String) { register(email: $e, password: $p, clientId: $c, clientSecret: $s) { id } }`,
		map[string]any{"e": email, "p": password, "c": app.clientID, "s": app.secret}, &out)
	return out.Register.ID, err
}

func (d *gqlDriver) login(ctx context.Context, app application, email, password string) (tokens, error) {
	var out struct {
		Login struct {
			Tokens struct{ AccessToken, RefreshToken string }
		}
	}
	err := d.do(ctx, "", `mutation($e: String!, $p: String!, $c: String, $s: String) { login(email: $e, password: $p, clientId: $c, clientSecret: $s) { tokens { accessToken refreshToken } } }`,
		map[string]any{"e": email, "p": password, "c": app.clientID, "s": app.secret}, &out)
	return tokens{access: out.Login.Tokens.AccessToken, refresh: out.Login.Tokens.RefreshToken}, err
}

func (d *gqlDriver) profileEmail(ctx context.Context, access string) (string, error) {
	var out struct {
		Me struct{ User struct{ Email string } }
	}
	err := d.do(ctx, access, `query { me { user { email } } }`, nil, &out)
	return out.Me.User.Email, err
}

func (d *gqlDriver) listUsers(ctx context.Context, access, tenantID string) ([]string, error) {
	var out struct {
		Users struct{ Items []struct{ Email string } }
	}
	err := d.do(ctx, access, `query($t: ID!) { users(tenantId: $t, limit: 100) { items { email } } }`, map[string]any{"t": tenantID}, &out)
	emails := make([]string, 0, len(out.Users.Items))
	for _, u := range out.Users.Items {
		emails = append(emails, u.Email)
	}
	return emails, err
}

func (d *gqlDriver) roleID(ctx context.Context, tenantID, name string) (string, error) {
	var out struct {
		Roles struct{ Items []struct{ ID, Name string } }
	}
	if err := d.do(ctx, d.adminKey, `query($t: ID!) { roles(tenantId: $t, limit: 100) { items { id name } } }`, map[string]any{"t": tenantID}, &out); err != nil {
		return "", err
	}
	for _, r := range out.Roles.Items {
		if r.Name == name {
			return r.ID, nil
		}
	}
	return "", errors.New("the tenant has no such role")
}

func (d *gqlDriver) assignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return d.ok(ctx, d.adminKey, `mutation($t: ID!, $u: ID!, $r: ID!) { assignRole(tenantId: $t, userId: $u, roleId: $r) }`,
		map[string]any{"t": tenantID, "u": userID, "r": roleID})
}

func (d *gqlDriver) unassignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return d.ok(ctx, d.adminKey, `mutation($t: ID!, $u: ID!, $r: ID!) { unassignRole(tenantId: $t, userId: $u, roleId: $r) }`,
		map[string]any{"t": tenantID, "u": userID, "r": roleID})
}

func (d *gqlDriver) refresh(ctx context.Context, app application, refreshToken string) (tokens, error) {
	var out struct {
		Refresh struct{ AccessToken, RefreshToken string }
	}
	err := d.do(ctx, "", `mutation($r: String!, $c: String, $s: String) { refresh(refreshToken: $r, clientId: $c, clientSecret: $s) { accessToken refreshToken } }`,
		map[string]any{"r": refreshToken, "c": app.clientID, "s": app.secret}, &out)
	return tokens{access: out.Refresh.AccessToken, refresh: out.Refresh.RefreshToken}, err
}

func (d *gqlDriver) logout(ctx context.Context, access string) error {
	return d.ok(ctx, access, `mutation { logout }`, nil)
}

// refusalStatus: a failed field is HTTP 200 (docs/graphql.md); the code is in the error.
func (d *gqlDriver) refusalStatus(string) string { return "200" }
