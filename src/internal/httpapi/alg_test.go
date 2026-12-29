package httpapi_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// tokenHeader decodes a token's header without verifying anything.
func tokenHeader(t *testing.T, token string) (h struct{ Alg, Kid string }) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// atHash works out at_hash (OpenID Connect Core section 3.1.3.6) without
// Chabi's code. The hash is the one in the ID token's algorithm.
func atHash(idAlg jwt.Algorithm, accessToken string) string {
	var sum []byte
	switch idAlg {
	case jwt.RS256:
		s := sha256.Sum256([]byte(accessToken))
		sum = s[:]
	case jwt.RS384:
		s := sha512.Sum384([]byte(accessToken))
		sum = s[:]
	}
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// Every way of getting a token must use the configured algorithms, the JWKS
// must publish the key each token names for that same algorithm, and the
// discovery document must advertise the ID token algorithm really in use.
func TestConfiguredAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		mod        func(*service.Options)
		access, id jwt.Algorithm
	}{
		"defaults": {nil, jwt.RS512, jwt.RS256},
		"chosen": {func(o *service.Options) { o.AccessTokenAlg, o.IDTokenAlg = jwt.RS256, jwt.RS384 },
			jwt.RS256, jwt.RS384},
	} {
		t.Run(name, func(t *testing.T) {
			env := testutil.NewEnv(t, memory.New(), tc.mod)
			h := &harness{t: t, env: env, srv: newServer(t, env, func(*httpapi.Config) {})}
			_, backend, clientID := spaSetup(h)
			published := map[string]string{}
			for _, k := range h.jwks().Keys {
				published[k.Kid] = k.Alg
			}
			check := func(what, token string, want jwt.Algorithm) {
				t.Helper()
				got := tokenHeader(t, token)
				if got.Alg != string(want) || published[got.Kid] != got.Alg {
					t.Errorf("%s: alg %q, kid %q published for %q; want %s", what, got.Alg, got.Kid, published[got.Kid], want)
				}
				if _, err := jwt.Verify(token, h.jwks().KeyFunc(), jwt.Validation{Now: h.env.Clock.Now}); err != nil {
					t.Errorf("%s: %v", what, err)
				}
			}

			body := authBody(clientID, "ada@example.com", password)
			body["scope"] = "openid"
			_, tok := h.token(exchange(clientID, h.expect(h.authorize(body), 200, "").get(t, "code")), "")
			access, _ := tok["access_token"].(string)
			id, _ := tok["id_token"].(string)
			check("authorization code access token", access, tc.access)
			check("ID token", id, tc.id)
			if c, err := jwt.Verify(id, h.jwks().KeyFunc(), jwt.Validation{Now: h.env.Clock.Now}); err != nil ||
				c.AccessTokenHash != atHash(tc.id, access) {
				t.Errorf("at_hash: got %+v, %v; want %s", c, err, atHash(tc.id, access))
			}
			if c, err := jwt.Verify(access, h.jwks().KeyFunc(), jwt.Validation{Now: h.env.Clock.Now}); err != nil ||
				c.AccessTokenHash != "" {
				t.Errorf("the access token has an at_hash: %+v, %v", c, err)
			}
			h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")

			refresh, _ := tok["refresh_token"].(string)
			_, tok = h.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {refresh}}, "")
			access, _ = tok["access_token"].(string)
			check("refreshed access token", access, tc.access)

			_, tok = h.token(url.Values{"grant_type": {"client_credentials"}}, backend)
			access, _ = tok["access_token"].(string)
			check("client credentials access token", access, tc.access)

			var d struct {
				Algs   []string `json:"id_token_signing_alg_values_supported"`
				Claims []string `json:"claims_supported"`
			}
			res, err := http.Get(h.srv.URL + "/.well-known/openid-configuration")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if err := json.NewDecoder(res.Body).Decode(&d); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(d.Algs, []string{string(tc.id)}) {
				t.Errorf("discovery advertises %v, want [%s]", d.Algs, tc.id)
			}
			if !slices.Contains(d.Claims, "at_hash") {
				t.Errorf("discovery does not list at_hash: %v", d.Claims)
			}
			if !slices.Contains(d.Claims, "amr") || !slices.Contains(d.Claims, "auth_time") {
				t.Errorf("discovery does not list amr and auth_time: %v", d.Claims)
			}
		})
	}
}
