package chabigin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/rabbicse/chabi/src/guard"
	"github.com/rabbicse/chabi/src/jwt"
)

func TestGinChecksTheBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jwt.JWKS{Keys: []jwt.JWK{jwt.PublicJWK("k1", &key.PublicKey)}})
	}))
	defer jwks.Close()
	g, err := guard.New(guard.Config{Issuer: jwks.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := jwt.Thumbprint(&holder.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	token := func(cnf *jwt.Confirmation) string {
		tok, err := jwt.Signer{Key: key, KeyID: "k1"}.Sign(jwt.Claims{Issuer: jwks.URL, Subject: "user-1", Audience: jwt.Audience{"app-1"},
			ExpiresAt: time.Now().Add(time.Hour).Unix(), Confirmation: cnf})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	bearer, bound := token(nil), token(&jwt.Confirmation{JKT: jkt})
	proof := func(tok string) string {
		p, err := jwt.SignDPoP(holder, jwt.DPoPClaims{ID: "p", Method: "GET", URL: "http://api.test/me",
			IssuedAt: time.Now().Unix(), AccessTokenHash: jwt.AccessTokenHash(tok)})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	r := gin.New()
	r.GET("/me", Authenticate(g), func(c *gin.Context) { c.Status(204) })
	for name, tc := range map[string]struct {
		authorization, proof string
		want                 int
	}{
		"bound without proof":        {"Bearer " + bound, "", 401},
		"bound under Bearer":         {"Bearer " + bound, proof(bound), 401},
		"bound with a wrong proof":   {"DPoP " + bound, proof(bearer), 401},
		"bound with proof":           {"DPoP " + bound, proof(bound), 204},
		"bearer":                     {"Bearer " + bearer, "", 204},
		"unbound under DPoP":         {"DPoP " + bearer, proof(bearer), 401},
		"unbound under DPoP, no key": {"DPoP " + bearer, "", 401},
	} {
		req := httptest.NewRequest("GET", "http://api.test/me", nil)
		req.Header.Set("Authorization", tc.authorization)
		if tc.proof != "" {
			req.Header.Set("DPoP", tc.proof)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d (%s)", name, rec.Code, tc.want, rec.Body)
		}
		if tc.want == 401 && (rec.Header().Get("WWW-Authenticate") != `DPoP error="invalid_dpop_proof", algs="ES256"` ||
			!strings.Contains(rec.Body.String(), `"code":"invalid_dpop_proof"`)) {
			t.Errorf("%s: %q %s", name, rec.Header().Get("WWW-Authenticate"), rec.Body)
		}
	}

	// The proof is for /me. This Host would cut the path off the URL it is compared with.
	r.GET("/admin", Authenticate(g), func(c *gin.Context) { c.Status(204) })
	req := httptest.NewRequest("GET", "http://api.test/admin", nil)
	req.Host = "api.test/me?"
	req.Header.Set("Authorization", "DPoP "+bound)
	req.Header.Set("DPoP", proof(bound))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"code":"invalid_dpop_proof"`) {
		t.Errorf("a forged Host: got %d %s, want 401 invalid_dpop_proof", rec.Code, rec.Body)
	}
}

func TestGinAdapter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jwt.JWKS{Keys: []jwt.JWK{jwt.PublicJWK("k1", &key.PublicKey)}})
	}))
	defer jwks.Close()
	g, err := guard.New(guard.Config{Issuer: jwks.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	token := func(perms []string, exp time.Duration) string {
		tok, _ := jwt.Signer{Key: key, KeyID: "k1"}.Sign(jwt.Claims{Issuer: jwks.URL, Subject: "user-1", Audience: jwt.Audience{"app-1"},
			ExpiresAt: time.Now().Add(exp).Unix(), Roles: []string{"editor"}, Permissions: perms})
		return tok
	}

	r := gin.New()
	api := r.Group("/", Authenticate(g))
	api.GET("/me", func(c *gin.Context) {
		claims, _ := Claims(c)
		fromCtx, _ := guard.ClaimsFromContext(c.Request.Context())
		c.JSON(200, gin.H{"sub": claims.Subject, "same": claims == fromCtx})
	})
	api.GET("/orders", RequirePermission("orders:read"), func(c *gin.Context) { c.Status(204) })
	api.GET("/admin", RequireRole("admin"), func(c *gin.Context) { c.Status(204) })
	r.GET("/unguarded", RequirePermission("orders:read"), func(c *gin.Context) { c.Status(204) })

	for name, tc := range map[string]struct {
		path, token string
		want        int
	}{
		"valid":               {"/me", token(nil, time.Hour), 200},
		"missing":             {"/me", "", 401},
		"expired":             {"/me", token(nil, -time.Minute), 401},
		"garbage":             {"/me", "x.y.z", 401},
		"permission granted":  {"/orders", token([]string{"orders:read"}, time.Hour), 204},
		"permission missing":  {"/orders", token(nil, time.Hour), 403},
		"role missing":        {"/admin", token(nil, time.Hour), 403},
		"authz without authn": {"/unguarded", token([]string{"orders:read"}, time.Hour), 401},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d (%s)", name, rec.Code, tc.want, rec.Body)
		}
		if name == "valid" && rec.Body.String() != `{"same":true,"sub":"user-1"}` {
			t.Errorf("claims not exposed consistently: %s", rec.Body)
		}
	}
}
