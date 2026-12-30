package httpapi_test

import (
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
	h.expect(h.do("PUT", m.base+"/users/"+uid+"/roles/"+role, adminKey, nil), 204, "")
	h.expect(h.do("PUT", m.app+"/roles/"+role, adminKey, nil), 204, "")

	login := M{"email": "ada@example.com", "password": password}
	h.expect(h.do("POST", "/api/v1/auth/login", m.basic, login), 422, "token_too_large")
	h.expect(h.do("POST", "/api/v1/auth/refresh", m.basic, M{"refresh_token": refresh}), 422, "token_too_large")

	for _, form := range []url.Values{
		{"grant_type": {"client_credentials"}},
		{"grant_type": {"refresh_token"}, "refresh_token": {refresh}},
	} {
		status, body := h.token(form, m.basic)
		if status != 422 || len(body) != 2 || body["error"] != "token_too_large" ||
			!strings.Contains(fmt.Sprint(body["error_description"]), "reduce the roles or permissions") {
			t.Fatalf("%s: %d %v", form.Get("grant_type"), status, body)
		}
	}
}
