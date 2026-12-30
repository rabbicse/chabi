package httpapi_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

const (
	testIssuer    = "https://id.test"
	dpopChallenge = `DPoP realm="chabi", error="invalid_dpop_proof", algs="ES256"`
)

func dpopKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// proofAt signs a new proof for method and url, with the ath of accessToken
// unless that is "".
func (h *harness) proofAt(key *ecdsa.PrivateKey, method, url, accessToken string) string {
	h.t.Helper()
	c := jwt.DPoPClaims{ID: rand.Text(), Method: method, URL: url, IssuedAt: h.env.Clock.Now().Unix()}
	if accessToken != "" {
		c.AccessTokenHash = jwt.AccessTokenHash(accessToken)
	}
	p, err := jwt.SignDPoP(key, c)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// proof is proofAt for a path of the issuer.
func (h *harness) proof(key *ecdsa.PrivateKey, method, path, accessToken string) string {
	h.t.Helper()
	return h.proofAt(key, method, testIssuer+path, accessToken)
}

// bound is do with a token under the DPoP scheme and a new proof for it.
func (h *harness) bound(key *ecdsa.PrivateKey, method, path, token string, body any) response {
	h.t.Helper()
	return h.do(method, path, "", body, "Authorization", "DPoP "+token, "DPoP", h.proof(key, method, path, token))
}

// boundLogin signs in with a proof by key.
func (h *harness) boundLogin(client, email string, key *ecdsa.PrivateKey) (access, refresh string) {
	h.t.Helper()
	r := h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": email, "password": password},
		"DPoP", h.proof(key, "POST", "/api/v1/auth/login", "")), 200, "")
	h.wantBound(r.get(h.t, "token_type"), r.get(h.t, "access_token"), key)
	return r.get(h.t, "access_token"), r.get(h.t, "refresh_token")
}

func jkt(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	s, err := jwt.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *harness) wantBound(tokenType, access string, key *ecdsa.PrivateKey) {
	h.t.Helper()
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		h.t.Fatal("not a JWT")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		CNF struct{ JKT string } `json:"cnf"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		h.t.Fatal(err)
	}
	if tokenType != "DPoP" || c.CNF.JKT != jkt(h.t, key) {
		h.t.Fatalf("token_type %q, cnf %+v: not bound to the key", tokenType, c.CNF)
	}
}

// refused checks the answer to a bad proof on an enveloped route.
func (h *harness) refused(r response, reason string) {
	h.t.Helper()
	h.expect(r, 401, "invalid_dpop_proof")
	if got := r.Body.Error.Details["reason"]; got != reason {
		h.t.Fatalf("reason %q, want %q", got, reason)
	}
	if got := r.Header.Get("WWW-Authenticate"); got != dpopChallenge {
		h.t.Fatalf("WWW-Authenticate %q, want %q", got, dpopChallenge)
	}
}

// publicClient makes a public application and returns its client ID with an
// empty secret.
func (h *harness) publicClient(tenantID string) string {
	h.t.Helper()
	app := h.expect(h.do("POST", "/api/v1/tenants/"+tenantID+"/applications", adminKey,
		M{"name": "spa", "type": "public", "redirect_uris": []string{redirectURI}}), 201, "")
	return app.get(h.t, "client_id") + ":"
}

func TestDPoPOverREST(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)

	for _, path := range []string{"/api/v1/users/me", "/api/v1/oauth/userinfo"} {
		t.Run(path, func(t *testing.T) {
			h := &harness{t: t, env: h.env, srv: h.srv}
			good := h.proof(key, "GET", path, token)
			h.expect(h.do("GET", path, "", nil, "Authorization", "DPoP "+token, "DPoP", good), 200, "")
			h.refused(h.do("GET", path, "", nil, "Authorization", "DPoP "+token, "DPoP", good), "replayed")
			h.refused(h.do("GET", path, token, nil, "DPoP", h.proof(key, "GET", path, token)), "missing")
			h.refused(h.do("GET", path, "", nil, "Authorization", "DPoP "+token), "missing")
			h.refused(h.do("GET", path, token, nil), "missing")
			h.refused(h.bound(dpopKey(t), "GET", path, token, nil), "key_mismatch")
			h.refused(h.do("GET", path, "", nil, "Authorization", "DPoP "+token, "DPoP", h.proof(key, "GET", path, "")), "token")
			h.refused(h.do("GET", path, "", nil, "Authorization", "DPoP "+token, "DPoP", h.proof(key, "POST", path, token)), "method")
		})
	}

	t.Run("two proofs", func(t *testing.T) {
		req, _ := http.NewRequest("GET", h.srv.URL+"/api/v1/users/me", nil)
		req.Header.Set("Authorization", "DPoP "+token)
		for range 2 {
			req.Header.Add("DPoP", h.proof(key, "GET", "/api/v1/users/me", token))
		}
		(&harness{t: t}).refused(send(t, req), "malformed")
	})

	t.Run("refresh", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		spa := h.publicClient(tid)
		const path = "/api/v1/auth/refresh"
		_, refresh := h.boundLogin(spa, "ada@example.com", key)
		h.refused(h.do("POST", path, spa, M{"refresh_token": refresh}), "missing")
		_, refresh = h.boundLogin(spa, "ada@example.com", key)
		r := h.expect(h.do("POST", path, spa, M{"refresh_token": refresh}, "DPoP", h.proof(key, "POST", path, "")), 200, "")
		h.wantBound(r.get(t, "token_type"), r.get(t, "access_token"), key)
	})

	t.Run("introspection", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		want := `"cnf":{"jkt":"` + jkt(t, key) + `"}`
		r := h.expect(h.do("POST", "/api/v1/auth/introspect", client, M{"token": token}), 200, "")
		if !strings.Contains(r.Raw, want) || r.get(t, "token_type") != "DPoP" {
			t.Fatalf("got %s", r.Raw)
		}
	})

	t.Run("bearer", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		l := h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": "ada@example.com", "password": password}), 200, "")
		access := l.get(t, "access_token")
		if l.get(t, "token_type") != "Bearer" {
			t.Fatalf("got %s", l.Raw)
		}
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
		for name, r := range map[string]response{
			"bad token":              h.do("GET", "/api/v1/users/me", access+"x", nil),
			"bearer token as DPoP":   h.bound(key, "GET", "/api/v1/users/me", access, nil),
			"bad token, stray proof": h.do("GET", "/api/v1/users/me", access+"x", nil, "DPoP", "garbage"),
		} {
			h.expect(r, 401, "invalid_token")
			if got := r.Header.Get("WWW-Authenticate"); got != `Bearer realm="chabi"` {
				t.Fatalf("%s: WWW-Authenticate %q", name, got)
			}
		}
		// The root key has no binding under either scheme.
		h.expect(h.do("GET", "/api/v1/tenants", "", nil, "Authorization", "DPoP "+adminKey), 200, "")
	})
}

func send(t *testing.T, req *http.Request) response {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := response{Status: res.StatusCode, Header: res.Header, Raw: string(raw)}
	_ = json.Unmarshal(raw, &out.Body)
	return out
}

// tokenCall posts a form to a token endpoint, with a DPoP header for each
// proof, and returns the answer with its members.
func (h *harness) tokenCall(path, client string, form url.Values, proofs ...string) (response, M) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id, secret, _ := strings.Cut(client, ":")
	req.SetBasicAuth(id, secret)
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	r := send(h.t, req)
	m := M{}
	_ = json.Unmarshal([]byte(r.Raw), &m)
	return r, m
}

func TestTokenEndpointReportsProofErrors(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	spa := h.publicClient(tid)
	key := dpopKey(t)
	const path = "/api/v1/oauth/token"
	strict := h.expect(h.do("POST", "/api/v1/tenants/"+tid+"/applications", adminKey, M{"name": "strict", "require_dpop": true}), 201, "")
	strictClient := strict.get(t, "client_id") + ":" + strict.get(t, "client_secret")

	refused := func(reason string) func(response, M) {
		return func(r response, m M) {
			t.Helper()
			want := M{"error": "invalid_dpop_proof",
				"error_description": "the DPoP proof is missing, invalid or was already used (reason: " + reason + ")"}
			if r.Status != 400 || !maps.Equal(m, want) {
				t.Fatalf("got %d %s, want %v", r.Status, r.Raw, want)
			}
			if got := r.Header.Values("WWW-Authenticate"); len(got) != 0 {
				t.Fatalf("WWW-Authenticate %q", got)
			}
		}
	}
	issued := func(r response, m M) {
		t.Helper()
		if r.Status != 200 {
			t.Fatalf("got %d %s", r.Status, r.Raw)
		}
		tokenType, _ := m["token_type"].(string)
		access, _ := m["access_token"].(string)
		h.wantBound(tokenType, access, key)
	}

	_, refresh := h.boundLogin(spa, "ada@example.com", key)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	refused("missing")(h.tokenCall(path, spa, form))
	refused("malformed")(h.tokenCall(path, spa, form, "garbage"))
	refused("url")(h.tokenCall(path, spa, form, h.proof(key, "POST", "/other", "")))
	refused("key_mismatch")(h.tokenCall(path, spa, form, h.proof(dpopKey(t), "POST", path, "")))
	stale := h.proof(key, "POST", path, "")
	h.env.Clock.Advance(service.DPoPMaxAge + time.Second)
	refused("time")(h.tokenCall(path, spa, form, stale))
	issued(h.tokenCall(path, spa, form, h.proof(key, "POST", path, "")))

	machine := url.Values{"grant_type": {"client_credentials"}}
	refused("missing")(h.tokenCall(path, strictClient, machine))
	good := h.proof(key, "POST", path, "")
	issued(h.tokenCall(path, strictClient, machine, good))
	refused("replayed")(h.tokenCall(path, strictClient, machine, good))

	r, m := h.tokenCall(path, spa, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"chr_unknown"}}, h.proof(key, "POST", path, ""))
	if r.Status != 400 || m["error"] != "invalid_grant" {
		t.Fatalf("got %d %s", r.Status, r.Raw)
	}
}

// The issuer may have a path, which a proxy in front of Chabi strips: a proof
// names the address the client knows.
func TestProofURLKeepsTheIssuerPath(t *testing.T) {
	const issuer = "https://host.test/auth"
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) { o.Issuer = issuer })
	h := &harness{t: t, env: env, srv: newServer(t, env, func(*httpapi.Config) {})}
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	const login, me = "/api/v1/auth/login", "/api/v1/users/me"
	body := M{"email": "ada@example.com", "password": password}

	h.refused(h.do("POST", login, client, body, "DPoP", h.proofAt(key, "POST", "https://host.test"+login, "")), "url")
	r := h.expect(h.do("POST", login, client, body, "DPoP", h.proofAt(key, "POST", issuer+login, "")), 200, "")
	token := r.get(t, "access_token")
	h.wantBound(r.get(t, "token_type"), token, key)

	get := func(url string) response {
		return h.do("GET", me, "", nil, "Authorization", "DPoP "+token, "DPoP", h.proofAt(key, "GET", url, token))
	}
	h.refused(get("https://host.test"+me), "url")
	h.refused(get("https://host.test/other"+me), "url")
	h.expect(get(issuer+me), 200, "")
}

// GET routes answer HEAD too, and its proof must name HEAD.
func TestHEADNeedsAHEADProof(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)
	const path = "/api/v1/users/me"
	head := func(method string) response {
		return h.do("HEAD", path, "", nil, "Authorization", "DPoP "+token, "DPoP", h.proof(key, method, path, token))
	}
	// An answer to HEAD has no body, so the challenge tells the error.
	if r := head("GET"); r.Status != 401 || r.Header.Get("WWW-Authenticate") != dpopChallenge {
		t.Fatalf("a GET proof: got %d, WWW-Authenticate %q", r.Status, r.Header.Get("WWW-Authenticate"))
	}
	if r := head("HEAD"); r.Status != 200 {
		t.Fatalf("a HEAD proof: got %d", r.Status)
	}
}

// The compatibility introspection reports a binding, and its answer for an
// unbound token is what it always was.
func TestLegacyIntrospectionReportsTheBinding(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	uid, bearer, _ := h.user(client, "ada@example.com")
	id, _, _ := strings.Cut(client, ":")
	h.srv = newServer(t, h.env, func(c *httpapi.Config) { c.LegacyClientID = id })
	key := dpopKey(t)
	bound, _ := h.boundLogin(client, "ada@example.com", key)
	exp := h.env.Clock.Now().Unix() + 900

	base := fmt.Sprintf(`"client_id":"%s","exp":%d,"sub":"%s"`, id, exp, uid)
	for token, want := range map[string]string{
		bearer: `{"active":true,` + base + "}\n",
		bound: `{"active":true,` + fmt.Sprintf(`"client_id":"%s","cnf":{"jkt":"%s"},"exp":%d,"sub":"%s"`, id, jkt(t, key), exp, uid) +
			`,"token_type":"DPoP"}` + "\n",
		"x": `{"active":false}` + "\n",
	} {
		if r := h.do("POST", "/oauth/introspect", client, M{"token": token}); r.Status != 200 || r.Raw != want {
			t.Fatalf("got %d %s, want %s", r.Status, r.Raw, want)
		}
	}
}

// A request that carries a DPoP value never gets a bearer token, although the
// application does not require a proof.
func TestGarbageProofIsNeverAnsweredWithABearerToken(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	_, _, refresh := h.user(client, "ada@example.com")
	key := dpopKey(t)
	for name, values := range map[string][]string{
		"garbage": {"garbage"}, "empty": {""},
		"two": {h.proof(key, "POST", "/api/v1/auth/login", ""), h.proof(key, "POST", "/api/v1/auth/login", "")},
	} {
		t.Run(name, func(t *testing.T) {
			h := &harness{t: t, env: h.env, srv: h.srv}
			for path, body := range map[string]M{
				"/api/v1/auth/login":   {"email": "ada@example.com", "password": password},
				"/api/v1/auth/refresh": {"refresh_token": refresh},
			} {
				raw, _ := json.Marshal(body)
				req, _ := http.NewRequest("POST", h.srv.URL+path, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				id, secret, _ := strings.Cut(client, ":")
				req.SetBasicAuth(id, secret)
				req.Header["Dpop"] = values
				r := send(t, req)
				if strings.Contains(r.Raw, "access_token") {
					t.Fatalf("%s issued a token", path)
				}
				h.refused(r, "malformed")
			}
			for _, form := range []url.Values{{"grant_type": {"client_credentials"}}, {"grant_type": {"refresh_token"}, "refresh_token": {refresh}}} {
				r, m := h.tokenCall("/api/v1/oauth/token", client, form, values...)
				if r.Status != 400 || m["error"] != "invalid_dpop_proof" || m["access_token"] != nil {
					t.Fatalf("%v: got %d %s", form, r.Status, r.Raw)
				}
			}
		})
	}
	// Nothing was spent.
	h.expect(h.do("POST", "/api/v1/auth/refresh", client, M{"refresh_token": refresh}), 200, "")
}

func TestProofURLComesFromTheIssuer(t *testing.T) {
	h := newHarness(t, func(c *httpapi.Config) { c.TrustProxyHeaders = true })
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)
	const path = "/api/v1/users/me"

	for name, edit := range map[string]func(*http.Request){
		"Host": func(r *http.Request) { r.Host = "evil.test" },
		"X-Forwarded": func(r *http.Request) {
			r.Header.Set("X-Forwarded-Host", "evil.test")
			r.Header.Set("X-Forwarded-Proto", "http")
			r.Header.Set("Forwarded", "host=evil.test;proto=http")
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := &harness{t: t, env: h.env, srv: h.srv}
			get := func(proof string) response {
				req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
				req.Header.Set("Authorization", "DPoP "+token)
				req.Header.Set("DPoP", proof)
				edit(req)
				return send(t, req)
			}
			for _, base := range []string{"https://evil.test", "http://evil.test", h.srv.URL, "http://id.test"} {
				h.refused(get(h.proofAt(key, "GET", base+path, token)), "url")
			}
			h.expect(get(h.proof(key, "GET", path, token)), 200, "")
		})
	}
}

// The path is compared as it was sent: decoded, a %3F would end it early.
func TestProofURLKeepsTheEscapedPath(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)
	const short, sent = "/api/v1/users/me/sessions/abc", "/api/v1/users/me/sessions/abc%3Fx"

	del := func(proofPath string) response {
		return h.do("DELETE", sent, "", nil, "Authorization", "DPoP "+token, "DPoP", h.proof(key, "DELETE", proofPath, token))
	}
	h.refused(del(short), "url")
	// Accepted; there is no such session.
	h.expect(del(sent), 404, "not_found")
}

func TestProofIsReadOncePerRESTRequest(t *testing.T) {
	env := testutil.NewEnv(t, memory.New(), nil)
	a := httpapi.New(env.Svc, httpapi.Config{AdminKey: adminKey}, testutil.Logger())
	// A mounted handler, as GraphQL is, that identifies its caller twice.
	a.Mount("POST /twice", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 2 {
			if _, _, err := a.Gate().User(r.Context(), httpapi.BearerToken(r), httpapi.RequestMeta(r)); err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
		}
	}))
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	h := &harness{t: t, env: env, srv: srv}
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)

	h.expect(h.bound(key, "POST", "/twice", token, nil), 200, "")
	h.expect(h.bound(key, "POST", "/api/v1/auth/logout", token, nil), 204, "")
	h.expect(h.bound(key, "GET", "/api/v1/users/me", token, nil), 401, "invalid_token")
}

// The log of a refused proof names the request, and no log holds the proof or
// the token.
func TestRefusedProofIsLoggedWithTheRequestID(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	clock := testutil.NewClock()
	svc, err := service.New(memory.New(), testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: testIssuer, PBKDF2Iterations: 1000, Clock: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	a := httpapi.New(svc, httpapi.Config{AdminKey: adminKey}, log)
	h := &harness{t: t, env: &testutil.Env{Svc: svc, Clock: clock}, srv: httptest.NewServer(a)}
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, "ada@example.com", key)
	const path = "/api/v1/users/me"
	raw := h.proof(key, "GET", path, token)
	for range 2 {
		h.do("GET", path, "", nil, "Authorization", "DPoP "+token, "DPoP", raw, "X-Request-ID", "trace-77")
	}
	h.srv.Close() // waits for the access log
	out := buf.String()
	if !strings.Contains(out, "reason=replayed request_id=trace-77") {
		t.Fatalf("no refusal with its request ID in %s", out)
	}
	for _, secret := range append(strings.Split(raw, "."), strings.Split(token, ".")[1:]...) {
		if strings.Contains(out, secret) {
			t.Fatal("the log holds part of a proof or token")
		}
	}
}

func TestCORSAllowsTheDPoPHeader(t *testing.T) {
	h := newHarness(t, nil)
	preflight := func(origin string) []string {
		t.Helper()
		r := h.do("OPTIONS", "/api/v1/users/me", "", nil, "Origin", origin, "Access-Control-Request-Method", "GET",
			"Access-Control-Request-Headers", "dpop")
		if r.Status != 204 {
			t.Fatalf("preflight: %d %s", r.Status, r.Raw)
		}
		return r.Header.Values("Access-Control-Allow-Headers")
	}
	if got := preflight("https://console.test"); len(got) != 1 || !contains(strings.Split(got[0], ", "), "DPoP") {
		t.Fatalf("Access-Control-Allow-Headers %q lacks DPoP", got)
	}
	if got := preflight("https://evil.test"); len(got) != 0 {
		t.Fatalf("a stranger's origin got Access-Control-Allow-Headers %q", got)
	}

	// The browser's script must be able to read the challenge.
	r := h.expect(h.do("GET", "/api/v1/users/me", "", nil, "Origin", "https://console.test"), 401, "unauthenticated")
	if got := r.Header.Get("Access-Control-Expose-Headers"); !contains(strings.Split(got, ", "), "WWW-Authenticate") {
		t.Fatalf("Access-Control-Expose-Headers %q lacks WWW-Authenticate", got)
	}
	r = h.expect(h.do("GET", "/api/v1/users/me", "", nil, "Origin", "https://evil.test"), 401, "unauthenticated")
	if got := r.Header.Values("Access-Control-Expose-Headers"); len(got) != 0 {
		t.Fatalf("a stranger's origin got Access-Control-Expose-Headers %q", got)
	}
}

func TestRequireDPoPNeedsATenantAdmin(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	otherID, otherClient := h.tenant("globex")
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, adminID)
	_, user, _ := h.user(client, "ada@example.com")
	foreignID, foreign, _ := h.user(otherClient, "admin@globex.example")
	h.makeAdmin(otherID, foreignID)

	apps := "/api/v1/tenants/" + tid + "/applications"
	setting := func(id string) bool {
		t.Helper()
		r := h.expect(h.do("GET", apps+"/"+id, adminKey, nil), 200, "")
		var app struct {
			RequireDPoP *bool `json:"require_dpop"`
		}
		if err := json.Unmarshal(r.Body.Data, &app); err != nil || app.RequireDPoP == nil {
			t.Fatalf("no require_dpop in %s", r.Raw)
		}
		return *app.RequireDPoP
	}
	for name, auth := range map[string]string{"root": adminKey, "admin": admin} {
		app := h.expect(h.do("POST", apps, auth, M{"name": name + "-created", "require_dpop": true}), 201, "").get(t, "id")
		if !setting(app) {
			t.Fatalf("%s: not set at creation", name)
		}
		for _, on := range []bool{false, true} {
			h.expect(h.do("PATCH", apps+"/"+app, auth, M{"require_dpop": on}), 200, "")
			if setting(app) != on {
				t.Fatalf("%s: not set to %v", name, on)
			}
		}
	}
	app := h.expect(h.do("POST", apps, adminKey, M{"name": "plain"}), 201, "").get(t, "id")
	for name, auth := range map[string]string{"user": user, "other tenant's admin": foreign} {
		h.expect(h.do("POST", apps, auth, M{"name": name, "require_dpop": true}), 403, "forbidden")
		h.expect(h.do("PATCH", apps+"/"+app, auth, M{"require_dpop": true}), 403, "forbidden")
	}
	if setting(app) {
		t.Fatal("a refused update changed the setting, or it is on by default")
	}
}

// The compatibility API names the type of the token it returns, and takes no
// login token under the DPoP scheme.
func TestLegacyAPIWithDPoP(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	id, _, _ := strings.Cut(client, ":")
	h.srv = newServer(t, h.env, func(c *httpapi.Config) { c.LegacyClientID = id })
	key := dpopKey(t)
	_, refresh := h.boundLogin(client, "ada@example.com", key)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}

	r, m := h.tokenCall("/token", client, form, "garbage")
	if r.Status != 400 || m["error"] != "invalid dpop proof" {
		t.Fatalf("got %d %s", r.Status, r.Raw)
	}
	r, m = h.tokenCall("/token", client, form, h.proof(key, "POST", "/token", ""))
	if r.Status != 200 {
		t.Fatalf("got %d %s", r.Status, r.Raw)
	}
	h.wantBound(m["token_type"].(string), m["access_token"].(string), key)
	_, m = h.tokenCall("/token", client, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {m["refresh_token"].(string)}})
	if m["token_type"] != "Bearer" {
		t.Fatalf("got %v", m)
	}

	r = h.do("GET", "/authorize", "", nil, "Authorization", "DPoP some-login-token")
	if r.Status != 401 || !strings.Contains(r.Raw, "missing login token") {
		t.Fatalf("got %d %s", r.Status, r.Raw)
	}
}
