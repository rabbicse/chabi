package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestGroupsEndToEnd follows a group through a real server on SQLite: a member's
// token has the permission of the group's role, and after the member is removed
// the refreshed token does not. Introspection sees the removal at once, for the
// token that still has the permission.
func TestGroupsEndToEnd(t *testing.T) {
	p := startProcess(t, nil)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()

	// call sends body with the root key and reads data of the answer into out.
	call := func(method, path string, body any, status int, out any) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, p.HTTPURL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(path, "/api/v1/tenants") {
			req.Header.Set("Authorization", "Bearer "+p.AdminKey)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		if res.StatusCode != status {
			// The body is not shown: it could hold a token.
			t.Fatalf("%s %s: status %d, want %d", method, path, res.StatusCode, status)
		}
		if out == nil {
			return
		}
		if err := json.Unmarshal(raw, &struct{ Data any }{out}); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	create := func(path string, body map[string]any) string {
		t.Helper()
		var v struct{ ID string }
		call("POST", path, body, http.StatusCreated, &v)
		if v.ID == "" {
			t.Fatalf("POST %s: no id", path)
		}
		return v.ID
	}
	permissions := func(accessToken string) []string {
		t.Helper()
		parts := strings.Split(accessToken, ".")
		if len(parts) != 3 {
			t.Fatalf("the access token has %d parts", len(parts))
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var c struct{ Permissions []string }
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return c.Permissions
	}

	tenant := "/api/v1/tenants/" + create("/api/v1/tenants", map[string]any{"slug": "groups", "name": "Groups"})
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	call("POST", tenant+"/applications", map[string]any{"name": "api", "type": "confidential"}, http.StatusCreated, &app)
	p.hide(app.ClientSecret)
	const email, password = "ada@example.test", "a long enough password 1"
	user := create(tenant+"/users", map[string]any{"email": email, "password": password})
	create(tenant+"/permissions", map[string]any{"name": "orders:read"})
	role := create(tenant+"/roles", map[string]any{"name": "reader", "permissions": []string{"orders:read"}})
	group := tenant + "/groups/" + create(tenant+"/groups", map[string]any{"name": "sales"})
	call("PUT", group+"/roles/"+role, nil, http.StatusNoContent, nil)
	call("PUT", group+"/members/"+user, nil, http.StatusNoContent, nil)

	type tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	asApp := func(more map[string]any) map[string]any {
		more["client_id"], more["client_secret"] = app.ClientID, app.ClientSecret
		return more
	}
	introspected := func(accessToken string) []string {
		t.Helper()
		var v struct {
			Active      bool
			Permissions []string
		}
		call("POST", "/api/v1/auth/introspect", asApp(map[string]any{"token": accessToken}), http.StatusOK, &v)
		if !v.Active {
			t.Fatal("introspection: the token is not active")
		}
		return v.Permissions
	}

	var first tokens
	call("POST", "/api/v1/auth/login", asApp(map[string]any{"email": email, "password": password}), http.StatusOK, &first)
	p.hide(first.AccessToken, first.RefreshToken)
	want := []string{"orders:read"}
	if got := permissions(first.AccessToken); !slices.Equal(got, want) {
		t.Fatalf("a member's token has the permissions %v, want %v", got, want)
	}
	if got := introspected(first.AccessToken); !slices.Equal(got, want) {
		t.Fatalf("introspection of a member's token: %v, want %v", got, want)
	}

	call("DELETE", group+"/members/"+user, nil, http.StatusNoContent, nil)
	if got := introspected(first.AccessToken); len(got) != 0 {
		t.Errorf("introspection after the removal: %v, want none", got)
	}
	var next tokens
	call("POST", "/api/v1/auth/refresh", asApp(map[string]any{"refresh_token": first.RefreshToken}), http.StatusOK, &next)
	p.hide(next.AccessToken, next.RefreshToken)
	if got := permissions(next.AccessToken); len(got) != 0 {
		t.Errorf("the refreshed token still has the permissions %v", got)
	}
}
