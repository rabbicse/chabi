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

// REST runs the journey through the REST API under /api/v1.
func REST(ctx context.Context, t Target) error {
	return run(ctx, "rest", &restDriver{base: t.HTTPURL, http: t.httpClient(), adminKey: t.AdminKey})
}

type restDriver struct {
	base, adminKey string
	http           *http.Client
}

type restCall struct {
	method, path, bearer string
	body                 any
	want                 int // the documented success status
}

// do makes one call. A success is the documented status; an error envelope
// becomes an *apiError. Nothing from a body reaches an error message.
func (d *restDriver) do(ctx context.Context, c restCall, out any) error {
	var body io.Reader
	if c.body != nil {
		raw, err := json.Marshal(c.body)
		if err != nil {
			return errors.New("cannot encode the request")
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, d.base+c.path, body)
	if err != nil {
		return errors.New("cannot build the request")
	}
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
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
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading the response failed: %w", err)
	}
	if res.StatusCode != c.want {
		var env struct {
			Error *struct{ Code string } `json:"error"`
		}
		if json.Unmarshal(raw, &env) == nil && env.Error != nil && env.Error.Code != "" {
			return &apiError{status: strconv.Itoa(res.StatusCode), code: env.Error.Code}
		}
		return fmt.Errorf("unexpected status %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, &struct {
		Data any `json:"data"`
	}{Data: out}); err != nil {
		return errors.New("the response is not the documented envelope")
	}
	return nil
}

func (d *restDriver) admin(method, path string, body any, want int) restCall {
	return restCall{method: method, path: path, bearer: d.adminKey, body: body, want: want}
}

func (d *restDriver) createTenant(ctx context.Context, slug string) (string, error) {
	var out struct{ ID string }
	err := d.do(ctx, d.admin("POST", "/api/v1/tenants", map[string]string{"slug": slug, "name": "Journey " + slug}, http.StatusCreated), &out)
	return out.ID, err
}

func (d *restDriver) createApplication(ctx context.Context, tenantID, name string) (application, error) {
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	err := d.do(ctx, d.admin("POST", "/api/v1/tenants/"+tenantID+"/applications",
		map[string]string{"name": name, "type": "confidential"}, http.StatusCreated), &out)
	return application{clientID: out.ClientID, secret: out.ClientSecret}, err
}

func (d *restDriver) register(ctx context.Context, app application, email, password string) (string, error) {
	var out struct{ ID string }
	err := d.do(ctx, restCall{method: "POST", path: "/api/v1/auth/register", want: http.StatusCreated, body: map[string]string{
		"client_id": app.clientID, "client_secret": app.secret, "email": email, "password": password}}, &out)
	return out.ID, err
}

type restTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

func (d *restDriver) login(ctx context.Context, app application, email, password string) (tokens, error) {
	var out restTokens
	err := d.do(ctx, restCall{method: "POST", path: "/api/v1/auth/login", want: http.StatusOK, body: map[string]string{
		"client_id": app.clientID, "client_secret": app.secret, "email": email, "password": password}}, &out)
	return tokens{access: out.AccessToken, refresh: out.RefreshToken}, err
}

func (d *restDriver) profileEmail(ctx context.Context, access string) (string, error) {
	var out struct{ Email string }
	err := d.do(ctx, restCall{method: "GET", path: "/api/v1/users/me", bearer: access, want: http.StatusOK}, &out)
	return out.Email, err
}

func (d *restDriver) listUsers(ctx context.Context, access, tenantID string) ([]string, error) {
	var out []struct{ Email string }
	err := d.do(ctx, restCall{method: "GET", path: "/api/v1/tenants/" + tenantID + "/users?limit=100", bearer: access, want: http.StatusOK}, &out)
	emails := make([]string, 0, len(out))
	for _, u := range out {
		emails = append(emails, u.Email)
	}
	return emails, err
}

func (d *restDriver) roleID(ctx context.Context, tenantID, name string) (string, error) {
	var out []struct{ ID, Name string }
	if err := d.do(ctx, d.admin("GET", "/api/v1/tenants/"+tenantID+"/roles?limit=100", nil, http.StatusOK), &out); err != nil {
		return "", err
	}
	for _, r := range out {
		if r.Name == name {
			return r.ID, nil
		}
	}
	return "", errors.New("the tenant has no such role")
}

func (d *restDriver) assignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return d.do(ctx, d.admin("PUT", "/api/v1/tenants/"+tenantID+"/users/"+userID+"/roles/"+roleID, nil, http.StatusNoContent), nil)
}

func (d *restDriver) unassignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return d.do(ctx, d.admin("DELETE", "/api/v1/tenants/"+tenantID+"/users/"+userID+"/roles/"+roleID, nil, http.StatusNoContent), nil)
}

func (d *restDriver) refresh(ctx context.Context, app application, refreshToken string) (tokens, error) {
	var out restTokens
	err := d.do(ctx, restCall{method: "POST", path: "/api/v1/auth/refresh", want: http.StatusOK, body: map[string]string{
		"client_id": app.clientID, "client_secret": app.secret, "refresh_token": refreshToken}}, &out)
	return tokens{access: out.AccessToken, refresh: out.RefreshToken}, err
}

func (d *restDriver) logout(ctx context.Context, access string) error {
	return d.do(ctx, restCall{method: "POST", path: "/api/v1/auth/logout", bearer: access, want: http.StatusNoContent}, nil)
}

// refusalStatus: docs/api.md maps forbidden to 403 and both refresh errors to 401.
func (d *restDriver) refusalStatus(code string) string {
	if code == codeForbidden {
		return "403"
	}
	return "401"
}
