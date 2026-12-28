package httpapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
)

const (
	revokePath     = "/api/v1/oauth/revoke"
	plainIntroPath = "/api/v1/oauth/introspect"
	formType       = "application/x-www-form-urlencoded"
)

// post sends body as it is. basic is "id:secret" for HTTP Basic, or empty.
func (h *harness) post(path, body, basic string, headers ...string) (status int, hdr http.Header, raw []byte) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(body))
	if id, secret, ok := strings.Cut(basic, ":"); ok {
		req.SetBasicAuth(id, secret)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ = io.ReadAll(res.Body)
	return res.StatusCode, res.Header, raw
}

// form posts a form-encoded body, as an OAuth library does.
func (h *harness) form(path string, form url.Values, basic string, headers ...string) (status int, hdr http.Header, raw []byte) {
	h.t.Helper()
	return h.post(path, form.Encode(), basic, append([]string{"Content-Type", formType}, headers...)...)
}

// oauthErr decodes the plain error object of the OAuth routes and fails if
// the answer has any member of the Chabi envelope.
func oauthErr(t *testing.T, raw []byte) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %q", raw)
	}
	code, isString := m["error"].(string)
	if _, has := m["data"]; has || !isString {
		t.Fatalf("not the plain error object: %s", raw)
	}
	if _, has := m["meta"]; has {
		t.Fatalf("not the plain error object: %s", raw)
	}
	if _, has := m["active"]; has {
		t.Fatalf("an error says something about the token: %s", raw)
	}
	return code
}

// wantOAuthError checks the status and the code, and the challenge of a 401.
func wantOAuthError(t *testing.T, status int, hdr http.Header, raw []byte, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("got %d, want %d %s\nbody: %s", status, wantStatus, wantCode, raw)
	}
	if code := oauthErr(t, raw); code != wantCode {
		t.Fatalf("got %d %q, want %d %q\nbody: %s", status, code, wantStatus, wantCode, raw)
	}
	if challenge := hdr.Get("WWW-Authenticate"); (wantStatus == 401) != (challenge == `Basic realm="chabi"`) {
		t.Fatalf("status %d with WWW-Authenticate %q", status, challenge)
	}
}

// wantRevoked checks the success answer of the revocation route.
func wantRevoked(t *testing.T, status int, hdr http.Header, raw []byte) {
	t.Helper()
	if status != 200 || len(raw) != 0 || hdr.Get("Content-Type") != "" || hdr.Get("Content-Length") != "0" {
		t.Fatalf("revocation answered %d %q, headers %v", status, raw, hdr)
	}
}

// revocationSetup is a tenant with a confidential application and a
// signed-in user.
func revocationSetup(t *testing.T) (h *harness, tenantID, client, access, refresh string) {
	t.Helper()
	h = newHarness(t, nil)
	tenantID, client = h.tenant("acme")
	_, access, refresh = h.user(client, "ada@example.com")
	return h, tenantID, client, access, refresh
}

// clientCredentialsToken is an access token without a session.
func clientCredentialsToken(t *testing.T, h *harness, client string) string {
	t.Helper()
	status, tok := h.token(url.Values{"grant_type": {"client_credentials"}}, client)
	token, _ := tok["access_token"].(string)
	if status != 200 || token == "" {
		t.Fatalf("client credentials: %d %v", status, tok)
	}
	return token
}

func TestRevocationEndpoint(t *testing.T) {
	sessionIsOver := func(t *testing.T, h *harness, client, access, refresh string) {
		t.Helper()
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 401, "invalid_token")
		h.expect(h.do("POST", "/api/v1/auth/refresh", client, M{"refresh_token": refresh}), 401, "invalid_refresh_token")
	}

	t.Run("refresh_token", func(t *testing.T) {
		h, _, client, access, refresh := revocationSetup(t)
		status, hdr, raw := h.form(revokePath, url.Values{"token": {refresh}}, client)
		wantRevoked(t, status, hdr, raw)
		if hdr.Get("Pragma") != "no-cache" || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("cache headers: %v", hdr)
		}
		sessionIsOver(t, h, client, access, refresh)
	})

	t.Run("access_token", func(t *testing.T) {
		h, _, client, access, refresh := revocationSetup(t)
		status, hdr, raw := h.form(revokePath, url.Values{"token": {access}, "token_type_hint": {"access_token"}}, client)
		wantRevoked(t, status, hdr, raw)
		sessionIsOver(t, h, client, access, refresh)
	})

	t.Run("public_client", func(t *testing.T) {
		h, _, clientID := pkceSetup(t)
		status, tok := h.token(exchange(clientID, signIn(t, h, clientID)), "")
		if status != 200 {
			t.Fatalf("token: %d %v", status, tok)
		}
		access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
		status, hdr, raw := h.form(revokePath, url.Values{"token": {refresh}, "client_id": {clientID}}, "")
		wantRevoked(t, status, hdr, raw)
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 401, "invalid_token")
		if status, tok = h.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {refresh}}, ""); status != 400 || tok["error"] != "invalid_grant" {
			t.Fatalf("refresh after revocation: %d %v", status, tok)
		}
	})

	t.Run("basic_and_post", func(t *testing.T) {
		h, _, client, access, refresh := revocationSetup(t)
		id, secret, _ := strings.Cut(client, ":")
		login := h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": "ada@example.com", "password": password}), 200, "")
		access2, refresh2 := login.get(t, "access_token"), login.get(t, "refresh_token")

		status, hdr, raw := h.form(revokePath, url.Values{"token": {refresh}}, client)
		wantRevoked(t, status, hdr, raw)
		sessionIsOver(t, h, client, access, refresh)
		h.expect(h.do("GET", "/api/v1/users/me", access2, nil), 200, "")

		status, hdr, raw = h.form(revokePath, url.Values{"token": {refresh2}, "client_id": {id}, "client_secret": {secret}}, "")
		wantRevoked(t, status, hdr, raw)
		sessionIsOver(t, h, client, access2, refresh2)
	})

	t.Run("unknown_token", func(t *testing.T) {
		h, _, client, access, _ := revocationSetup(t)
		status, hdr, raw := h.form(revokePath, url.Values{"token": {"chr_no-such-token"}}, client)
		wantRevoked(t, status, hdr, raw)
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	})

	// R9: a confidential application must prove its secret.
	t.Run("needs_the_client", func(t *testing.T) {
		h, _, client, access, refresh := revocationSetup(t)
		id, _, _ := strings.Cut(client, ":")
		for name, send := range map[string]func() (int, http.Header, []byte){
			"no secret": func() (int, http.Header, []byte) {
				return h.form(revokePath, url.Values{"token": {refresh}, "client_id": {id}}, "")
			},
			"wrong secret in the body": func() (int, http.Header, []byte) {
				return h.form(revokePath, url.Values{"token": {refresh}, "client_id": {id}, "client_secret": {"nope"}}, "")
			},
			"wrong secret as Basic": func() (int, http.Header, []byte) {
				return h.form(revokePath, url.Values{"token": {refresh}}, id+":nope")
			},
			"no client at all": func() (int, http.Header, []byte) {
				return h.form(revokePath, url.Values{"token": {refresh}}, "")
			},
			"no client and the access token": func() (int, http.Header, []byte) {
				return h.form(revokePath, url.Values{"token": {access}, "token_type_hint": {"access_token"}}, "")
			},
		} {
			status, hdr, raw := send()
			wantOAuthError(t, status, hdr, raw, 401, "invalid_client")
			if !strings.Contains(string(raw), `"error_description":"client authentication failed"`) {
				t.Errorf("%s: %s", name, raw)
			}
			h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
		}
		h.expect(h.do("POST", "/api/v1/auth/refresh", client, M{"refresh_token": refresh}), 200, "")
	})

	t.Run("no_token", func(t *testing.T) {
		h, _, client, access, refresh := revocationSetup(t)
		status, hdr, raw := h.form(revokePath, url.Values{}, client)
		wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
		status, hdr, raw = h.form(revokePath, url.Values{"token_type_hint": {"refresh_token"}}, client)
		wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
		// A JSON body is not a form: the token in it is not read.
		body, _ := json.Marshal(M{"token": refresh})
		status, hdr, raw = h.post(revokePath, string(body), client, "Content-Type", "application/json")
		wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	})

	t.Run("client_credentials_token", func(t *testing.T) {
		h, _, client, _, _ := revocationSetup(t)
		token := clientCredentialsToken(t, h, client)
		status, hdr, raw := h.form(revokePath, url.Values{"token": {token}}, client)
		wantOAuthError(t, status, hdr, raw, 400, "unsupported_token_type")
		if strings.Contains(string(raw), token) {
			t.Fatalf("the answer repeats the token: %s", raw)
		}
	})

	t.Run("not_enveloped", func(t *testing.T) {
		h, _, client, _, refresh := revocationSetup(t)
		id, _, _ := strings.Cut(client, ":")
		// oauthErr refuses data and meta, and an error that is not a string.
		_, _, raw := h.form(revokePath, url.Values{}, client)
		oauthErr(t, raw)
		_, _, raw = h.form(revokePath, url.Values{"token": {refresh}}, id+":nope")
		oauthErr(t, raw)
		_, _, raw = h.form(revokePath, url.Values{"token": {clientCredentialsToken(t, h, client)}}, client)
		oauthErr(t, raw)
		var m map[string]any
		json.Unmarshal(raw, &m)
		if description, _ := m["error_description"].(string); len(m) != 2 || description == "" {
			t.Fatalf("error object: %s", raw)
		}
		if _, _, raw = h.form(revokePath, url.Values{"token": {refresh}}, client); len(raw) != 0 {
			t.Fatalf("success has a body: %s", raw)
		}
	})

	t.Run("audited", func(t *testing.T) {
		h, tenantID, client, _, refresh := revocationSetup(t)
		_, access2, refresh2 := h.user(client, "bob@example.com")
		for _, form := range []url.Values{
			{"token": {refresh}},
			{"token": {access2}, "token_type_hint": {"access_token"}},
			{"token": {"chr_no-such-token"}},
			{"token": {refresh}}, // already revoked: nothing more to record
		} {
			status, hdr, raw := h.form(revokePath, form, client)
			wantRevoked(t, status, hdr, raw)
		}
		audit := h.expect(h.do("GET", "/api/v1/tenants/"+tenantID+"/audit-events?type=token.revoked", adminKey, nil), 200, "")
		if audit.Body.Meta.Pagination == nil || audit.Body.Meta.Pagination.Total != 2 {
			t.Fatalf("audit trail: %s", audit.Raw)
		}
		all := h.expect(h.do("GET", "/api/v1/tenants/"+tenantID+"/audit-events?limit=100", adminKey, nil), 200, "")
		for _, token := range []string{refresh, access2, refresh2, "chr_no-such-token"} {
			if strings.Contains(audit.Raw, token) || strings.Contains(all.Raw, token) {
				t.Fatalf("a token is in the audit trail: %s", all.Raw)
			}
		}

		// The export has the same events, with only the session and the kind of token.
		h.env.Clock.Advance(time.Minute)
		export := "/api/v1/tenants/" + tenantID + "/audit-events/export"
		whole := h.do("GET", export, adminKey, nil)
		exportLines(t, whole)
		for _, token := range []string{refresh, access2, refresh2, "chr_no-such-token"} {
			if strings.Contains(whole.Raw, token) {
				t.Fatalf("a token is in the audit export: %s", whole.Raw)
			}
		}
		clientID, _, _ := strings.Cut(client, ":")
		r := h.do("GET", export+"?type=token.revoked&actor_id="+clientID, adminKey, nil)
		if lines := exportLines(t, r); len(lines) != 2 {
			t.Fatalf("the export has %d revocations, want 2: %s", len(lines), r.Raw)
		}
		kinds := map[string]bool{}
		for _, raw := range strings.Split(strings.TrimSuffix(r.Raw, "\n"), "\n") {
			var l struct {
				ActorType string            `json:"actor_type"`
				TargetID  string            `json:"target_id"`
				Metadata  map[string]string `json:"metadata"`
			}
			if err := json.Unmarshal([]byte(raw), &l); err != nil {
				t.Fatal(err)
			}
			if l.ActorType != "application" || l.TargetID == "" || len(l.Metadata) != 2 || len(l.Metadata["session_id"]) != 36 {
				t.Fatalf("exported revocation: %s", raw)
			}
			kinds[l.Metadata["token_type"]] = true
		}
		if len(kinds) != 2 || !kinds["refresh_token"] || !kinds["access_token"] {
			t.Fatalf("kinds of token %v", kinds)
		}
	})
}

func TestPlainIntrospection(t *testing.T) {
	h, tenantID, client, access, _ := revocationSetup(t)
	id, secret, _ := strings.Cut(client, ":")
	me := h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")

	check := func(status int, hdr http.Header, raw []byte) {
		t.Helper()
		if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") ||
			hdr.Get("Pragma") != "no-cache" || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("introspection: %d %v %s", status, hdr, raw)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("not JSON: %s", raw)
		}
		for _, member := range []string{"data", "meta", "error"} {
			if _, has := m[member]; has {
				t.Fatalf("the plain answer has %q: %s", member, raw)
			}
		}
		if m["active"] != true || m["sub"] != me.get(t, "id") || m["tid"] != tenantID || m["client_id"] != id ||
			m["email"] != "ada@example.com" || m["iss"] != "https://id.test" || m["token_type"] != "Bearer" {
			t.Fatalf("introspection: %s", raw)
		}
		for _, member := range []string{"sid", "jti"} {
			if s, _ := m[member].(string); s == "" {
				t.Fatalf("no %s: %s", member, raw)
			}
		}
		for _, member := range []string{"exp", "iat", "nbf"} {
			if n, _ := m[member].(float64); n <= 0 {
				t.Fatalf("no %s: %s", member, raw)
			}
		}
		if !reflect.DeepEqual(m["aud"], []any{id}) {
			t.Fatalf("aud must be an array holding the client ID: %s", raw)
		}
		// The user signed in with a password at the moment the token was issued.
		if !reflect.DeepEqual(m["amr"], []any{"pwd"}) || m["auth_time"] != m["iat"] {
			t.Fatalf("amr and auth_time must say how and when the user signed in: %s", raw)
		}
	}
	check(h.form(plainIntroPath, url.Values{"token": {access}}, client))
	check(h.form(plainIntroPath, url.Values{"token": {access}, "client_id": {id}, "client_secret": {secret}}, ""))
	// The hint is accepted and ignored.
	check(h.form(plainIntroPath, url.Values{"token": {access}, "token_type_hint": {"refresh_token"}}, client))
	check(h.form(plainIntroPath, url.Values{"token": {access}, "token_type_hint": {"no-such-kind"}}, client))

	status, hdr, raw := h.form(plainIntroPath, url.Values{}, client)
	wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
	body, _ := json.Marshal(M{"token": access})
	status, hdr, raw = h.post(plainIntroPath, string(body), client, "Content-Type", "application/json")
	wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
}

// Nobody signed in for a client-credentials token: its answer has the token's
// own members and no session, amr or auth_time.
func TestPlainIntrospectionOfAClientCredentialsToken(t *testing.T) {
	h, _, client, _, _ := revocationSetup(t)
	id, _, _ := strings.Cut(client, ":")
	_, _, raw := h.form(plainIntroPath, url.Values{"token": {clientCredentialsToken(t, h, client)}}, client)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m["active"] != true || m["sub"] != id || m["token_type"] != "Bearer" ||
		!reflect.DeepEqual(m["aud"], []any{id}) || m["jti"] == nil || m["nbf"] == nil {
		t.Fatalf("introspection: %s", raw)
	}
	for _, member := range []string{"amr", "auth_time", "sid", "email"} {
		if _, has := m[member]; has {
			t.Errorf("a client-credentials token has %s: %s", member, raw)
		}
	}
}

// The tenant's MFA rule and token revocation together. A session the rule
// stopped is inactive on both introspection routes, with nothing said about
// how the user signed in. It is not revoked: it comes back when the rule is
// turned off, unless its refresh or access token was revoked meanwhile.
func TestRevocationUnderTheMFARule(t *testing.T) {
	h := newMFAHarness(t, nil)
	rule := func(v string) {
		t.Helper()
		h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/policy", adminKey, M{"mfa_required": v}), 200, "")
	}
	introspect := func(token string) (plain, enveloped string) {
		t.Helper()
		status, _, raw := h.form(plainIntroPath, url.Values{"token": {token}}, h.client)
		if status != 200 {
			t.Fatalf("plain introspection: %d %s", status, raw)
		}
		env := h.expect(h.do("POST", "/api/v1/auth/introspect", h.client, M{"token": token}), 200, "")
		return strings.TrimSpace(string(raw)), string(env.Body.Data)
	}
	type session struct{ name, access, refresh, revoke string }
	var sessions []session
	for _, name := range []string{"kept", "by_refresh_token", "by_access_token"} {
		_, access, refresh := h.user(h.client, name+"@example.com")
		s := session{name: name, access: access, refresh: refresh}
		switch name {
		case "by_refresh_token":
			s.revoke = refresh
		case "by_access_token":
			s.revoke = access
		}
		sessions = append(sessions, s)
		if plain, enveloped := introspect(access); !strings.Contains(plain, `"amr":["pwd"]`) || !strings.Contains(plain, `"token_type":"Bearer"`) || plain != enveloped {
			t.Fatalf("%s before the rule:\nplain:     %s\nenveloped: %s", name, plain, enveloped)
		}
	}

	rule("all")
	for _, s := range sessions {
		if plain, enveloped := introspect(s.access); plain != `{"active":false}` || enveloped != plain {
			t.Errorf("%s under the rule:\nplain:     %s\nenveloped: %s", s.name, plain, enveloped)
		}
		if s.revoke != "" {
			status, hdr, raw := h.form(revokePath, url.Values{"token": {s.revoke}}, h.client)
			wantRevoked(t, status, hdr, raw)
		}
	}

	rule("off")
	for _, s := range sessions {
		live := s.revoke == ""
		if plain, _ := introspect(s.access); strings.Contains(plain, `"active":true`) != live {
			t.Errorf("%s after the rule: %s, want active %v", s.name, plain, live)
		}
		status, _ := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}}, h.client)
		if (status == 200) != live {
			t.Errorf("%s after the rule: refresh answered %d, want live %v", s.name, status, live)
		}
	}
}

// The precedence this pins: when a request carries an HTTP Basic header, the
// application is identified from that header alone, and client_id and
// client_secret in the body are not consulted. A wrong secret in Basic is
// therefore refused even when the body holds the right one, on both routes.
func TestPlainEndpointsBasicWinsOverTheBody(t *testing.T) {
	h, _, client, access, refresh := revocationSetup(t)
	id, secret, _ := strings.Cut(client, ":")
	wrong := id + ":not-the-secret"
	for name, path := range map[string]string{"revoke": revokePath, "introspect": plainIntroPath} {
		t.Run(name, func(t *testing.T) {
			for _, token := range []string{refresh, access} {
				body := url.Values{"token": {token}, "client_id": {id}, "client_secret": {secret}}
				status, hdr, raw := h.form(path, body, wrong)
				wantOAuthError(t, status, hdr, raw, 401, "invalid_client")
			}
		})
	}
	// Nothing was revoked by the refused requests.
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	if status, tok := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, client); status != 200 {
		t.Fatalf("refresh after refused revocations: %d %v", status, tok)
	}
}

// R17: the plain route and the enveloped one carry the same object.
func TestPlainIntrospectionMatchesTheEnvelope(t *testing.T) {
	h, _, client, access, _ := revocationSetup(t)
	_, revoked, refresh2 := h.user(client, "bob@example.com")
	status, hdr, raw := h.form(revokePath, url.Values{"token": {refresh2}}, client)
	wantRevoked(t, status, hdr, raw)

	for name, token := range map[string]string{"active": access, "revoked": revoked} {
		status, _, raw := h.form(plainIntroPath, url.Values{"token": {token}}, client)
		var plain, enveloped map[string]any
		if err := json.Unmarshal(raw, &plain); err != nil || status != 200 {
			t.Fatalf("%s: plain answer %d %s", name, status, raw)
		}
		env := h.expect(h.do("POST", "/api/v1/auth/introspect", client, M{"token": token}), 200, "")
		if err := json.Unmarshal(env.Body.Data, &enveloped); err != nil {
			t.Fatalf("%s: enveloped answer %s", name, env.Raw)
		}
		if plain["active"] != (name == "active") {
			t.Fatalf("%s: %s", name, raw)
		}
		if !reflect.DeepEqual(plain, enveloped) {
			t.Errorf("%s: the two routes disagree\nplain:     %s\nenveloped: %s", name, raw, env.Body.Data)
		}
	}
}

// R10: only a confidential application that proves its secret may ask.
func TestPlainIntrospectionNeedsAConfidentialClient(t *testing.T) {
	h := newHarness(t, nil)
	_, backend, spa := spaSetup(h)
	backendID, _, _ := strings.Cut(backend, ":")
	status, tok := h.token(exchange(spa, signIn(t, h, spa)), "")
	if status != 200 {
		t.Fatalf("token: %d %v", status, tok)
	}
	access := tok["access_token"].(string)

	for name, send := range map[string]func() (int, http.Header, []byte){
		"public application": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}, "client_id": {spa}}, "")
		},
		"public application from its origin": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}, "client_id": {spa}}, "", "Origin", "https://app.example.com")
		},
		"no credentials": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}}, "")
		},
		"no secret": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}, "client_id": {backendID}}, "")
		},
		"wrong secret": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}}, backendID+":nope")
		},
		"wrong secret in the body": func() (int, http.Header, []byte) {
			return h.form(plainIntroPath, url.Values{"token": {access}, "client_id": {backendID}, "client_secret": {"nope"}}, "")
		},
	} {
		status, hdr, raw := send()
		if status != 401 {
			t.Errorf("%s: got %d %s", name, status, raw)
			continue
		}
		// oauthErr refuses an answer with an active member.
		wantOAuthError(t, status, hdr, raw, 401, "invalid_client")
	}
}

// R11: an inactive answer is these bytes and nothing else.
func TestPlainIntrospectionInactiveSaysNothingElse(t *testing.T) {
	h, _, client, access, refresh := revocationSetup(t)
	_, other := h.tenant("globex")
	_, foreign, _ := h.user(other, "eve@example.com")
	_, revoked, refresh2 := h.user(client, "bob@example.com")
	status, hdr, raw := h.form(revokePath, url.Values{"token": {refresh2}}, client)
	wantRevoked(t, status, hdr, raw)

	inactive := func(name, token string) {
		t.Helper()
		status, _, raw := h.form(plainIntroPath, url.Values{"token": {token}}, client)
		if status != 200 || strings.TrimSpace(string(raw)) != `{"active":false}` {
			t.Errorf("%s: got %d %s", name, status, raw)
		}
	}
	inactive("a token of another tenant", foreign)
	inactive("a token whose session was revoked", revoked)
	inactive("a refresh token", refresh)
	inactive("garbage", "garbage")

	// The token is active until the clock passes its expiry.
	if _, _, raw := h.form(plainIntroPath, url.Values{"token": {access}}, client); !strings.Contains(string(raw), `"active":true`) {
		t.Fatalf("the token should be active first: %s", raw)
	}
	h.env.Clock.Advance(24 * time.Hour)
	inactive("an expired token", access)
}

// R12: asking about a refresh token does not spend it.
func TestIntrospectionLeavesRefreshTokensAlone(t *testing.T) {
	h, _, client, access, refresh := revocationSetup(t)
	status, _, raw := h.form(plainIntroPath, url.Values{"token": {refresh}}, client)
	if status != 200 || strings.TrimSpace(string(raw)) != `{"active":false}` {
		t.Fatalf("plain: %d %s", status, raw)
	}
	status, _, raw = h.form(plainIntroPath, url.Values{"token": {refresh}, "token_type_hint": {"refresh_token"}}, client)
	if status != 200 || strings.TrimSpace(string(raw)) != `{"active":false}` {
		t.Fatalf("plain with a hint: %d %s", status, raw)
	}
	in := h.expect(h.do("POST", "/api/v1/auth/introspect", client, M{"token": refresh}), 200, "")
	if !strings.Contains(in.Raw, `"active":false`) {
		t.Fatalf("enveloped: %s", in.Raw)
	}
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	h.expect(h.do("POST", "/api/v1/auth/refresh", client, M{"refresh_token": refresh}), 200, "")
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
}

// R13: the token and the client credentials are read from the body only.
func TestPlainEndpointsIgnoreTheQueryString(t *testing.T) {
	h, _, client, access, refresh := revocationSetup(t)
	id, secret, _ := strings.Cut(client, ":")
	alive := func() {
		t.Helper()
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	}

	everything := "?" + url.Values{"token": {refresh}, "client_id": {id}, "client_secret": {secret}}.Encode()
	status, hdr, raw := h.form(revokePath+everything, url.Values{}, "")
	wantOAuthError(t, status, hdr, raw, 401, "invalid_client")
	alive()
	status, hdr, raw = h.form(revokePath+"?"+url.Values{"token": {refresh}}.Encode(), url.Values{}, client)
	wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
	alive()
	status, hdr, raw = h.form(revokePath+"?"+url.Values{"token": {access}, "token_type_hint": {"access_token"}}.Encode(), url.Values{}, client)
	wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
	alive()
	// With a token in the body the same request is fine, and the body's
	// token is the one that is used.
	status, hdr, raw = h.form(revokePath+"?token=chr_other", url.Values{"token": {"chr_no-such-token"}}, client)
	wantRevoked(t, status, hdr, raw)
	alive()

	everything = "?" + url.Values{"token": {access}, "client_id": {id}, "client_secret": {secret}}.Encode()
	status, hdr, raw = h.form(plainIntroPath+everything, url.Values{}, "")
	wantOAuthError(t, status, hdr, raw, 401, "invalid_client")
	status, hdr, raw = h.form(plainIntroPath+"?"+url.Values{"token": {access}}.Encode(), url.Values{}, client)
	wantOAuthError(t, status, hdr, raw, 400, "invalid_request")
	// The body's token is the one that is answered for.
	status, _, raw = h.form(plainIntroPath+"?"+url.Values{"token": {access}}.Encode(), url.Values{"token": {"garbage"}}, client)
	if status != 200 || strings.TrimSpace(string(raw)) != `{"active":false}` {
		t.Fatalf("a token in the query string was read: %d %s", status, raw)
	}
	h.expect(h.do("POST", "/api/v1/auth/refresh", client, M{"refresh_token": refresh}), 200, "")
}

// R14: both routes are limited before anything is checked.
func TestRevocationAndIntrospectionAreThrottled(t *testing.T) {
	for _, path := range []string{revokePath, plainIntroPath} {
		h := newHarness(t, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
		limited := false
		for range 5 {
			status, hdr, raw := h.form(path, url.Values{"token": {"x"}}, "")
			var body struct {
				Error struct{ Code string }
			}
			json.Unmarshal(raw, &body)
			limited = limited || status == 429 && body.Error.Code == "rate_limited" && hdr.Get("Retry-After") != ""
		}
		if !limited {
			t.Errorf("%s is not rate limited", path)
		}
	}
}

func TestExistingLogoutAndIntrospectUnchanged(t *testing.T) {
	h, _, client, access, refresh := revocationSetup(t)

	// A form body is still refused on both.
	status, _, raw := h.form("/api/v1/auth/introspect", url.Values{"token": {access}}, client)
	if status != 400 || !strings.Contains(string(raw), `"code":"unsupported_media_type"`) {
		t.Fatalf("form body on /auth/introspect: %d %s", status, raw)
	}
	status, _, raw = h.form("/api/v1/auth/logout", url.Values{"refresh_token": {refresh}}, client)
	if status != 400 || !strings.Contains(string(raw), `"code":"unsupported_media_type"`) {
		t.Fatalf("form body on /auth/logout: %d %s", status, raw)
	}

	in := h.expect(h.do("POST", "/api/v1/auth/introspect", client, M{"token": access}), 200, "")
	var data map[string]any
	if err := json.Unmarshal(in.Body.Data, &data); err != nil || data["active"] != true || in.Body.Meta.RequestID == "" {
		t.Fatalf("enveloped introspection: %s", in.Raw)
	}
	id, _, _ := strings.Cut(client, ":")
	h.expect(h.do("POST", "/api/v1/auth/introspect", id+":nope", M{"token": access}), 401, "invalid_client")

	out := h.expect(h.do("POST", "/api/v1/auth/logout", client, M{"refresh_token": refresh}), 204, "")
	if out.Raw != "" {
		t.Fatalf("logout has a body: %s", out.Raw)
	}
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 401, "invalid_token")
	h.expect(h.do("POST", "/api/v1/auth/logout", client, M{"refresh_token": "chr_no-such-token"}), 204, "")
}
