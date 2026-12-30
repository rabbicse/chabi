package httpapi_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestTokenTooLarge(t *testing.T) {
	h := newHarness(t, nil)
	m := machineClient(t, h, "acme")
	uid, _, refresh := h.user(m.basic, "ada@example.com")

	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("huge%03d:%s", i, strings.Repeat("x", 90))
		h.expect(h.do("POST", m.base+"/permissions", adminKey, M{"name": names[i]}), 201, "")
	}
	role := h.expect(h.do("POST", m.base+"/roles", adminKey, M{"name": "huge", "permissions": names}), 201, "").get(t, "id")
	spa := h.expect(h.do("POST", m.base+"/applications", adminKey,
		M{"name": "spa", "type": "public", "redirect_uris": []string{redirectURI}}), 201, "").get(t, "client_id")
	code := signIn(t, h, spa)
	h.expect(h.do("PUT", m.base+"/users/"+uid+"/roles/"+role, adminKey, nil), 204, "")
	h.expect(h.do("PUT", m.app+"/roles/"+role, adminKey, nil), 204, "")

	// The refusals name neither the user's fields nor their values.
	h.giveCanaries(strings.TrimPrefix(m.base, "/api/v1/tenants/"), uid)
	login := M{"email": "ada@example.com", "password": password}
	tellsNothing(t, h.expect(h.do("POST", "/api/v1/auth/login", m.basic, login), 422, "token_too_large"))
	tellsNothing(t, h.expect(h.do("POST", "/api/v1/auth/refresh", m.basic, M{"refresh_token": refresh}), 422, "token_too_large"))

	for _, c := range []struct {
		form  url.Values
		basic string
	}{
		{url.Values{"grant_type": {"client_credentials"}}, m.basic},
		{url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, m.basic},
		{exchange(spa, code), ""},
	} {
		form := c.form
		status, header, raw := h.form("/api/v1/oauth/token", form, c.basic)
		tellsNothing(t, response{Status: status, Header: header, Raw: string(raw)})
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		if status != 400 || len(body) != 2 || body["error"] != "token_too_large" ||
			!strings.Contains(fmt.Sprint(body["error_description"]), "reduce the roles or permissions") {
			t.Fatalf("%s: %d %v", form.Get("grant_type"), status, body)
		}
	}
}
