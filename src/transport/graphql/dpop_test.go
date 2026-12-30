package graphqlapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	graphql "github.com/graph-gophers/graphql-go"
	"github.com/graph-gophers/graphql-go/ast"

	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
)

const (
	// graphqlURL is what a proof must name: the issuer of testutil and the route.
	graphqlURL = "https://id.test/graphql"

	meQuery         = `{ me { user { id } } }`
	refreshMutation = `mutation($rt: String!) { refresh(refreshToken: $rt) { accessToken tokenType refreshToken } }`
	bindingQuery    = `query($token: String!) { introspectToken(token: $token) { active tokenType confirmationJkt } }`
)

func dpopKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jkt(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	s, err := jwt.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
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

func (h *harness) proof(key *ecdsa.PrivateKey, accessToken string) string {
	h.t.Helper()
	return h.proofAt(key, "POST", graphqlURL, accessToken)
}

// dpop executes a document with a token under the DPoP scheme and a DPoP
// header for each proof.
func (h *harness) dpop(token, query string, vars M, proofs ...string) result {
	h.t.Helper()
	headers := []string{"Authorization", "DPoP " + token}
	for _, p := range proofs {
		headers = append(headers, "DPoP", p)
	}
	return h.gql("", query, vars, headers...)
}

// refused requires exactly one error, invalid_dpop_proof with the reason.
func (h *harness) refused(r result, reason string) {
	h.t.Helper()
	h.fails(r, "invalid_dpop_proof")
	if got := r.Errors[0].Extensions.Details["reason"]; got != reason {
		h.t.Fatalf("reason %q, want %q", got, reason)
	}
}

// wantBound requires tokens at path, bound to key.
func (r result) wantBound(path string, key *ecdsa.PrivateKey) {
	r.t.Helper()
	cnf, _ := jwtClaims(r.t, r.str(path+".accessToken"))["cnf"].(M)
	if r.str(path+".tokenType") != "DPoP" || cnf["jkt"] != jkt(r.t, key) {
		r.t.Fatalf("tokenType %q, cnf %v: not bound to the key", r.str(path+".tokenType"), cnf)
	}
}

// boundLogin signs ada in with a proof by key.
func (h *harness) boundLogin(client string, key *ecdsa.PrivateKey) (access, refresh string) {
	h.t.Helper()
	r := h.ok(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}, "DPoP", h.proof(key, "")))
	r.wantBound("login.tokens", key)
	return r.str("login.tokens.accessToken"), r.str("login.tokens.refreshToken")
}

func TestDPoP(t *testing.T) {
	h, _, spa, backend := pkceSetup(t)
	spa += ":" // a public application has no secret
	key := dpopKey(t)
	token, _ := h.boundLogin(backend, key)

	t.Run("access token", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		good := h.proof(key, token)
		h.ok(h.dpop(token, meQuery, nil, good))
		h.refused(h.dpop(token, meQuery, nil, good), "replayed")
		h.refused(h.gql(token, meQuery, nil), "missing")
		h.refused(h.gql(token, meQuery, nil, "DPoP", h.proof(key, token)), "missing")
		h.refused(h.dpop(token, meQuery, nil), "missing")
		h.refused(h.dpop(token, meQuery, nil, "garbage"), "malformed")
		h.refused(h.dpop(token, meQuery, nil, h.proof(key, token), h.proof(key, token)), "malformed")
		h.refused(h.dpop(token, meQuery, nil, h.proof(dpopKey(t), token)), "key_mismatch")
		h.refused(h.dpop(token, meQuery, nil, h.proof(key, "")), "token")
		h.refused(h.dpop(token, meQuery, nil, h.proofAt(key, "GET", graphqlURL, token)), "method")
		h.refused(h.dpop(token, meQuery, nil, h.proofAt(key, "POST", "https://id.test/api/v1/users/me", token)), "url")
		// The issuer, not the address the request went to.
		h.refused(h.dpop(token, meQuery, nil, h.proofAt(key, "POST", h.srv.URL+"/graphql", token)), "url")
		stale := h.proof(key, token)
		h.env.Clock.Advance(service.DPoPMaxAge + time.Second)
		h.refused(h.dpop(token, meQuery, nil, stale), "time")
		h.ok(h.dpop(token, `{ userinfo { sub } }`, nil, h.proof(key, token)))
	})

	t.Run("refresh", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		_, refresh := h.boundLogin(spa, key)
		grant := M{"in": M{"grantType": "REFRESH_TOKEN", "refreshToken": refresh}}
		// Not invalid_grant from the token endpoint, and nothing is spent.
		for query, vars := range map[string]M{refreshMutation: {"rt": refresh}, tokenMutation: grant} {
			h.refused(h.gql(spa, query, vars), "missing")
			h.refused(h.gql(spa, query, vars, "DPoP", h.proof(dpopKey(t), "")), "key_mismatch")
		}
		r := h.ok(h.gql(spa, refreshMutation, M{"rt": refresh}, "DPoP", h.proof(key, "")))
		r.wantBound("refresh", key)
		grant = M{"in": M{"grantType": "REFRESH_TOKEN", "refreshToken": r.str("refresh.refreshToken")}}
		h.ok(h.gql(spa, tokenMutation, grant, "DPoP", h.proof(key, ""))).wantBound("token", key)
	})

	t.Run("other grants", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		id := strings.TrimSuffix(spa, ":")
		h.ok(h.gql("", tokenMutation, M{"in": exchange(id, signIn(t, h, id))}, "DPoP", h.proof(key, ""))).wantBound("token", key)
		h.ok(h.gql(backend, tokenMutation, M{"in": M{"grantType": "CLIENT_CREDENTIALS"}}, "DPoP", h.proof(key, ""))).wantBound("token", key)
	})

	t.Run("introspection", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		r := h.ok(h.gql(backend, bindingQuery, M{"token": token}))
		if r.str("introspectToken.tokenType") != "DPoP" || r.str("introspectToken.confirmationJkt") != jkt(t, key) {
			t.Fatalf("a bound token: %s", r.Raw)
		}
		r = h.ok(h.gql(backend, bindingQuery, M{"token": "x"}))
		if r.at("introspectToken.active") != false || r.at("introspectToken.tokenType") != nil || r.at("introspectToken.confirmationJkt") != nil {
			t.Fatalf("an inactive token: %s", r.Raw)
		}
	})

	t.Run("bearer", func(t *testing.T) {
		h := &harness{t: t, env: h.env, srv: h.srv}
		l := h.ok(h.gql(backend, loginMutation, M{"email": "ada@example.com", "password": password}))
		access := l.str("login.tokens.accessToken")
		if _, bound := jwtClaims(t, access)["cnf"]; bound || l.str("login.tokens.tokenType") != "Bearer" {
			t.Fatalf("not a bearer token: %s", l.Raw)
		}
		h.ok(h.gql(access, meQuery, nil))
		h.ok(h.gql(access, meQuery, nil, "DPoP", "garbage")) // a stray header is not read
		h.fails(h.dpop(access, meQuery, nil, h.proof(key, access)), "invalid_token")
		r := h.ok(h.gql(backend, bindingQuery, M{"token": access}))
		if r.str("introspectToken.tokenType") != "Bearer" || r.at("introspectToken.confirmationJkt") != nil {
			t.Fatalf("a bearer token: %s", r.Raw)
		}
		// The root key has no binding under either scheme.
		h.ok(h.dpop(adminKey, `{ tenants { total } }`, nil))
	})
}

// A document that carries a DPoP value never gets a bearer token, although the
// application does not require a proof, and it spends nothing.
func TestGarbageProofIsNeverAnsweredWithABearerToken(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.Service = func(o *service.Options) {
			o.MFAKey = strings.Repeat("m", 32)
			o.WebAuthn, o.Passkeys = fidotest.Verifier{}, true
			o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
			o.SocialKey, o.Social = bytes.Repeat([]byte{8}, 32), socialtest.New(t).Client(5*time.Second)
		}
	})
	tid, client := h.tenant("acme")
	_, _, refresh := h.user(client, "ada@example.com")
	spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "spa", type: "public", redirectUris: [$uri]}) { application { clientId } }
	}`, M{"t": tid, "uri": redirectURI})).str("createApplication.application.clientId")
	code := signIn(t, h, spa)
	id, _, _ := strings.Cut(client, ":")

	type call struct {
		auth, query string
		vars        M
	}
	const tokens = ` { tokens { accessToken } }`
	calls := map[string][]call{
		"login":               {{client, loginMutation, M{"email": "ada@example.com", "password": password}}},
		"loginMfa":            {{client, `mutation { loginMfa(mfaToken: "x", mfaCode: "123456")` + tokens + ` }`, nil}},
		"finishPasskeyLogin":  {{client, `mutation { finishPasskeyLogin(challengeId: "x", credential: "{}")` + tokens + ` }`, nil}},
		"finishOpaqueLogin":   {{client, `mutation { finishOpaqueLogin(loginId: "x", ke3: "AAAA")` + tokens + ` }`, nil}},
		"finishExternalLogin": {{client, `mutation($id: String!) { finishExternalLogin(provider: "google", state: "x", code: "y", clientId: $id)` + tokens + ` }`, M{"id": id}}},
		"refresh":             {{client, refreshMutation, M{"rt": refresh}}},
		"token": {
			{client, tokenMutation, M{"in": M{"grantType": "REFRESH_TOKEN", "refreshToken": refresh}}},
			{client, tokenMutation, M{"in": M{"grantType": "CLIENT_CREDENTIALS"}}},
			{"", tokenMutation, M{"in": exchange(spa, code)}},
		},
	}
	// Every field that can return tokens is in the list.
	schema := graphql.MustParseSchema(graphqlapi.Schema, nil, graphql.UseStringDescriptions())
	for _, f := range schema.AST().Types["Mutation"].(*ast.ObjectTypeDefinition).Fields {
		if typ := f.Type.String(); (typ == "Tokens" || typ == "LoginResult") && calls[f.Name] == nil {
			t.Errorf("Mutation.%s returns tokens and is not in the list", f.Name)
		}
	}

	key := dpopKey(t)
	for name, values := range map[string][]string{
		"garbage": {"garbage"}, "empty": {""}, "two": {h.proof(key, ""), h.proof(key, "")},
	} {
		var headers []string
		for _, v := range values {
			headers = append(headers, "DPoP", v)
		}
		for field, list := range calls {
			t.Run(name+"/"+field, func(t *testing.T) {
				h := &harness{t: t, env: h.env, srv: h.srv}
				for _, c := range list {
					h.refused(h.gql(c.auth, c.query, c.vars, headers...), "malformed")
				}
			})
		}
	}
	h.ok(h.gql(client, refreshMutation, M{"rt": refresh}))
	h.ok(h.gql("", tokenMutation, M{"in": exchange(spa, code)}))
}

// proofCounter counts the proofs that were recorded.
type proofCounter struct {
	store.Store
	n atomic.Int32
}

func (s *proofCounter) UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error {
	s.n.Add(1)
	return s.Store.UseDPoPProof(ctx, id, expiresAt)
}

// One proof covers every field of one request, and no field of the next one.
func TestOneProofServesOneDocument(t *testing.T) {
	st := &proofCounter{Store: memory.New()}
	h := newHarness(t, func(s *setup) { s.Store = st })
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, key)
	id, secret, _ := strings.Cut(client, ":")

	// The fields of a query run in parallel, those of a mutation in turn.
	query := `{ a: me { user { id } } b: me { user { id } } mySessions { total } }`
	login := `login(email: "ada@example.com", password: "` + password + `", clientId: $id, clientSecret: $s) { tokens { accessToken tokenType } }`
	mutation := `mutation($id: String!, $s: String!) { a: ` + login + ` updateMe(name: "Ada L.") { id } b: ` + login + ` }`
	vars := M{"id": id, "s": secret}
	for name, c := range map[string]struct {
		query  string
		vars   M
		fields []string
	}{
		"query":    {query, nil, []string{"a", "b", "mySessions"}},
		"mutation": {mutation, vars, []string{"a", "updateMe", "b"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := &harness{t: t, env: h.env, srv: h.srv}
			proof, before := h.proof(key, token), st.n.Load()
			r := h.ok(h.dpop(token, c.query, c.vars, proof))
			if n := st.n.Load() - before; n != 1 {
				t.Fatalf("the proof was recorded %d times, want 1", n)
			}
			if name == "mutation" {
				r.wantBound("a.tokens", key)
				r.wantBound("b.tokens", key)
			}

			r = h.dpop(token, c.query, c.vars, proof)
			if len(r.Errors) != len(c.fields) {
				t.Fatalf("the proof again: %s", r.Raw)
			}
			for _, e := range r.Errors {
				if e.Extensions.Code != "invalid_dpop_proof" || e.Extensions.Details["reason"] != "replayed" {
					t.Fatalf("the proof again: %s", r.Raw)
				}
			}
			for _, f := range c.fields {
				if r.at(f) != nil || r.codeAt(f) == "" {
					t.Fatalf("%s resolved with a used proof: %s", f, r.Raw)
				}
			}
		})
	}

	// A sign-in needs no ath, so a proof without one serves the sign-in and
	// not the access token beside it.
	r := h.dpop(token, mutation, vars, h.proof(key, ""))
	r.wantBound("a.tokens", key)
	r.wantBound("b.tokens", key)
	if len(r.Errors) != 1 || r.codeAt("updateMe") != "invalid_dpop_proof" || r.Errors[0].Extensions.Details["reason"] != "token" {
		t.Fatalf("a proof without ath: %s", r.Raw)
	}
}

func TestApplicationRequireDpop(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	create := func(input string) result {
		t.Helper()
		return h.ok(h.gql(adminKey, `mutation($t: ID!) { createApplication(tenantId: $t, input: `+input+`) { application { id clientId requireDpop } clientSecret } }`, M{"t": tid}))
	}
	if r := create(`{name: "plain"}`); r.at("createApplication.application.requireDpop") != false {
		t.Fatalf("on by default: %s", r.Raw)
	}
	app := create(`{name: "strict", requireDpop: true}`)
	id := app.str("createApplication.application.id")
	setting := func() any {
		t.Helper()
		return h.ok(h.gql(adminKey, `query($t: ID!, $id: ID!) { application(tenantId: $t, id: $id) { requireDpop } }`, M{"t": tid, "id": id})).at("application.requireDpop")
	}
	if app.at("createApplication.application.requireDpop") != true || setting() != true {
		t.Fatalf("not set at creation: %s", app.Raw)
	}

	strict := app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret")
	ada := M{"email": "ada@example.com", "password": password}
	h.refused(h.gql(strict, loginMutation, ada), "missing")
	h.boundLogin(strict, dpopKey(t))

	for _, c := range []struct {
		input M
		want  bool
	}{
		{M{"name": "stricter"}, true}, // left out: the stored value stays
		{M{"requireDpop": nil}, true},
		{M{"requireDpop": false}, false},
		{M{"name": "strict"}, false},
		{M{"requireDpop": true}, true},
	} {
		r := h.ok(h.gql(adminKey, `mutation($t: ID!, $id: ID!, $in: ApplicationInput!) { updateApplication(tenantId: $t, id: $id, input: $in) { requireDpop } }`,
			M{"t": tid, "id": id, "in": c.input}))
		if r.at("updateApplication.requireDpop") != c.want || setting() != c.want {
			t.Fatalf("after %v: %s, stored %v, want %v", c.input, r.Raw, setting(), c.want)
		}
	}
}

// A refusal is logged once for a document, with the request's ID, and neither
// a log nor an answer holds the proof or the token.
func TestRefusedProofIsLoggedOncePerDocument(t *testing.T) {
	logs, clock := &logBuffer{}, testutil.NewClock()
	svc, err := service.New(memory.New(), testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: clock.Now},
		slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, env: &testutil.Env{Svc: svc, Clock: clock}, logs: logs}
	h.srv = h.serve(nil)
	_, client := h.tenant("acme")
	h.user(client, "ada@example.com")
	key := dpopKey(t)
	token, _ := h.boundLogin(client, key)
	proof := h.proof(dpopKey(t), token)

	r := h.gql("", `{ a: me { user { id } } b: me { user { id } } mySessions { total } }`, nil,
		"Authorization", "DPoP "+token, "DPoP", proof, "X-Request-ID", "trace-77")
	if len(r.Errors) != 3 || r.Errors[0].Extensions.Details["reason"] != "key_mismatch" {
		t.Fatalf("got %s", r.Raw)
	}
	h.srv.Close() // waits for the access log
	out := logs.String()
	if n := strings.Count(out, `"msg":"dpop proof refused","reason":"key_mismatch","request_id":"trace-77"`); n != 1 {
		t.Fatalf("%d refusals logged, want 1, in %s", n, out)
	}
	for _, secret := range append(strings.Split(proof, "."), strings.Split(token, ".")[1:]...) {
		if strings.Contains(out, secret) || strings.Contains(r.Raw, secret) {
			t.Fatal("a log or the answer holds part of a proof or token")
		}
	}
}
