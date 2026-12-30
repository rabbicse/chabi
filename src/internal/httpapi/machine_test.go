package httpapi_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// claimsOf reads a token's payload without checking its signature.
func claimsOf(t *testing.T, token any) map[string]any {
	t.Helper()
	s, _ := token.(string)
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %v", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// names returns a JSON array of strings, and nil when the value is absent.
func names(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

type machine struct {
	h              *harness
	tid, base      string
	id, app, basic string // application ID, its path and its "client_id:secret"
	roleID         string
}

// machineClient makes a tenant with the role ledger-writer and a confidential
// application that does not hold it yet.
func machineClient(t *testing.T, h *harness, slug string) machine {
	t.Helper()
	tid, _ := h.tenant(slug)
	m := machine{h: h, tid: tid, base: "/api/v1/tenants/" + tid}
	for _, p := range []string{"ledger:read", "ledger:write", "users:delete"} {
		h.expect(h.do("POST", m.base+"/permissions", adminKey, M{"name": p}), 201, "")
	}
	role := h.expect(h.do("POST", m.base+"/roles", adminKey, M{"name": "ledger-writer", "permissions": []string{"ledger:write", "ledger:read"}}), 201, "")
	m.roleID = role.get(t, "id")
	app := h.expect(h.do("POST", m.base+"/applications", adminKey, M{"name": "ledger-job"}), 201, "")
	m.id = app.get(t, "id")
	m.app = m.base + "/applications/" + m.id
	m.basic = app.get(t, "client_id") + ":" + app.get(t, "client_secret")
	return m
}

// grant asks for a client-credentials token. A scope of "-" sends none.
func (m machine) grant(scope string) (int, map[string]any) {
	m.h.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "-" {
		form.Set("scope", scope)
	}
	return m.h.token(form, m.basic)
}

func TestMachineScopes(t *testing.T) {
	h := newHarness(t, nil)
	m := machineClient(t, h, "acme")
	both := []string{"ledger:read", "ledger:write"}

	h.expect(h.do("PUT", m.app+"/roles/"+m.roleID, adminKey, nil), 204, "")
	h.expect(h.do("PUT", m.app+"/roles/"+m.roleID, adminKey, nil), 204, "") // idempotent

	var roles []struct{ ID, Name string }
	json.Unmarshal(h.expect(h.do("GET", m.app+"/roles", adminKey, nil), 200, "").Body.Data, &roles)
	if len(roles) != 1 || roles[0].ID != m.roleID || roles[0].Name != "ledger-writer" {
		t.Fatalf("application roles: %v", roles)
	}
	var effective []struct {
		Permission string
		Roles      []struct{ ID, Name string }
	}
	json.Unmarshal(h.expect(h.do("GET", m.app+"/effective-permissions", adminKey, nil), 200, "").Body.Data, &effective)
	if len(effective) != 2 || effective[0].Permission != "ledger:read" || effective[1].Permission != "ledger:write" ||
		len(effective[0].Roles) != 1 || effective[0].Roles[0].ID != m.roleID || effective[1].Roles[0].Name != "ledger-writer" {
		t.Fatalf("effective permissions: %v", effective)
	}

	full := func(label string, status int, body map[string]any) {
		t.Helper()
		if status != 200 || body["scope"] != "ledger:read ledger:write" {
			t.Fatalf("%s: %d %v", label, status, body)
		}
		c := claimsOf(t, body["access_token"])
		if c["scope"] != "ledger:read ledger:write" || !slices.Equal(names(c["permissions"]), both) ||
			!slices.Equal(names(c["roles"]), []string{"ledger-writer"}) {
			t.Fatalf("%s claims: %v", label, c)
		}
	}
	status, body := m.grant("-")
	full("no scope", status, body)
	token := body["access_token"]

	status, body = m.grant("ledger:read")
	if status != 200 || body["scope"] != "ledger:read" {
		t.Fatalf("narrowed: %d %v", status, body)
	}
	narrowed := claimsOf(t, body["access_token"])
	if _, ok := narrowed["roles"]; ok || narrowed["scope"] != "ledger:read" || !slices.Equal(names(narrowed["permissions"]), []string{"ledger:read"}) {
		t.Fatalf("narrowed claims: %v", narrowed)
	}

	status, body = m.grant("users:delete")
	if status != 400 || len(body) != 2 || body["error"] != "invalid_scope" || body["error_description"] == nil {
		t.Fatalf("scope not held: %d %v", status, body)
	}

	// A scope in the query string is not read.
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/v1/oauth/token?scope=ledger:read", strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id, secret, _ := strings.Cut(m.basic, ":")
	req.SetBasicAuth(id, secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var queried map[string]any
	json.Unmarshal(raw, &queried)
	full("scope in the query", res.StatusCode, queried)

	// The other grants do not read scope.
	h.user(m.basic, "ada@example.com")
	login := h.expect(h.do("POST", "/api/v1/auth/login", m.basic, M{"email": "ada@example.com", "password": password}), 200, "")
	status, body = h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {login.get(t, "refresh_token")}, "scope": {"users:delete"}}, m.basic)
	if _, ok := body["scope"]; status != 200 || ok {
		t.Fatalf("refresh with a scope: %d %v", status, body)
	}

	// Refusals.
	spa := h.expect(h.do("POST", m.base+"/applications", adminKey, M{"name": "spa", "type": "public", "redirect_uris": []string{"https://spa.test/cb"}}), 201, "")
	h.expect(h.do("PUT", m.base+"/applications/"+spa.get(t, "id")+"/roles/"+m.roleID, adminKey, nil), 400, "not_confidential")
	var all []struct{ ID, Name string }
	json.Unmarshal(h.expect(h.do("GET", m.base+"/roles", adminKey, nil), 200, "").Body.Data, &all)
	i := slices.IndexFunc(all, func(r struct{ ID, Name string }) bool { return r.Name == "chabi-admin" })
	if i < 0 {
		t.Fatalf("no admin role: %v", all)
	}
	h.expect(h.do("PUT", m.app+"/roles/"+all[i].ID, adminKey, nil), 403, "reserved")
	h.expect(h.do("PUT", m.app+"/roles/unknown", adminKey, nil), 404, "not_found")
	h.expect(h.do("PUT", m.base+"/applications/unknown/roles/"+m.roleID, adminKey, nil), 404, "not_found")
	h.expect(h.do("GET", m.base+"/applications/unknown/roles", adminKey, nil), 404, "not_found")
	h.expect(h.do("GET", m.base+"/applications/unknown/effective-permissions", adminKey, nil), 404, "not_found")

	// Introspection, by another application of the tenant.
	rs := h.expect(h.do("POST", m.base+"/applications", adminKey, M{"name": "resource-server"}), 201, "")
	introspect := func() map[string]any {
		t.Helper()
		r := h.expect(h.do("POST", "/api/v1/auth/introspect", rs.get(t, "client_id")+":"+rs.get(t, "client_secret"), M{"token": token}), 200, "")
		var out map[string]any
		json.Unmarshal(r.Body.Data, &out)
		if out["active"] != true {
			t.Fatalf("introspection: %s", r.Raw)
		}
		return out
	}
	in := introspect()
	if in["scope"] != "ledger:read ledger:write" || !slices.Equal(names(in["permissions"]), both) || !slices.Equal(names(in["roles"]), []string{"ledger-writer"}) {
		t.Fatalf("introspection: %v", in)
	}

	h.expect(h.do("DELETE", m.app+"/roles/"+m.roleID, adminKey, nil), 204, "")
	h.expect(h.do("DELETE", m.app+"/roles/"+m.roleID, adminKey, nil), 404, "not_found")
	in = introspect()
	for _, member := range []string{"permissions", "roles", "scope"} {
		if _, ok := in[member]; ok {
			t.Fatalf("%s is still reported: %v", member, in)
		}
	}
}

func TestMachineScopeOfAnApplicationWithoutRoles(t *testing.T) {
	h := newHarness(t, nil)
	m := machineClient(t, h, "acme")

	status, body := m.grant("ledger:read")
	if status != 400 || body["error"] != "invalid_scope" {
		t.Fatalf("with a scope: %d %v", status, body)
	}
	if status, body = m.grant("-"); status != 200 || body["access_token"] == nil {
		t.Fatalf("without a scope: %d %v", status, body)
	}
}

func TestMachineTokenIsRefusedByTheManagementAPI(t *testing.T) {
	h := newHarness(t, nil)
	m := machineClient(t, h, "acme")
	h.expect(h.do("PUT", m.app+"/roles/"+m.roleID, adminKey, nil), 204, "")
	status, body := m.grant("-")
	token, _ := body["access_token"].(string)
	if status != 200 || body["scope"] != "ledger:read ledger:write" {
		t.Fatalf("token: %d %v", status, body)
	}
	for _, c := range [][2]string{
		{"GET", m.base + "/applications"},
		{"PUT", m.app + "/roles/" + m.roleID},
		{"GET", "/api/v1/users/me"},
	} {
		h.expect(h.do(c[0], c[1], token, nil), 401, "invalid_token")
	}
}
