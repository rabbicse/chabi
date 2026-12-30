package guard

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// fakeChabi serves a JWKS and counts how often it is fetched.
type fakeChabi struct {
	srv     *httptest.Server
	fetches atomic.Int64
	set     atomic.Pointer[jwt.JWKS]
	down    atomic.Bool
}

func newFakeChabi(t *testing.T) *fakeChabi {
	f := &fakeChabi{}
	f.set.Store(&jwt.JWKS{})
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		if f.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(f.set.Load())
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeChabi) addKey(t *testing.T, kid string) jwt.Signer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set := jwt.JWKS{Keys: append(append([]jwt.JWK{}, f.set.Load().Keys...), jwt.PublicJWK(kid, &k.PublicKey))}
	f.set.Store(&set)
	return jwt.Signer{Key: k, KeyID: kid}
}

func (f *fakeChabi) token(t *testing.T, s jwt.Signer, mod func(*jwt.Claims)) string {
	c := jwt.Claims{Issuer: f.srv.URL, Subject: "user-1", Audience: jwt.Audience{"app-1"}, ExpiresAt: time.Now().Add(time.Hour).Unix(),
		Roles: []string{"editor"}, Permissions: []string{"orders:read"}}
	if mod != nil {
		mod(&c)
	}
	tok, err := s.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func call(h http.Handler, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMiddleware(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL + "/", Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := ClaimsFromContext(r.Context())
		w.Write([]byte(c.Subject))
	})
	protected := g.Middleware(ok)

	if rec := call(protected, f.token(t, signer, nil)); rec.Code != 200 || rec.Body.String() != "user-1" {
		t.Fatalf("valid token: %d %s", rec.Code, rec.Body)
	}
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := map[string]struct {
		token string
		code  string
	}{
		"missing":        {"", "missing_token"},
		"garbage":        {"abc", "invalid_token"},
		"expired":        {f.token(t, signer, func(c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Minute).Unix() }), "token_expired"},
		"other audience": {f.token(t, signer, func(c *jwt.Claims) { c.Audience = jwt.Audience{"app-2"} }), "invalid_token"},
		"other issuer":   {f.token(t, signer, func(c *jwt.Claims) { c.Issuer = "https://evil.test" }), "invalid_token"},
		"forged key":     {f.token(t, jwt.Signer{Key: stranger, KeyID: "k1"}, nil), "invalid_token"},
	}
	for name, tc := range cases {
		rec := call(protected, tc.token)
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"code":"`+tc.code+`"`) || rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}

	tok := f.token(t, signer, nil)
	for name, tc := range map[string]struct {
		mw   func(http.Handler) http.Handler
		want int
	}{
		"has permission":      {RequirePermission("orders:read"), 200},
		"lacks permission":    {RequirePermission("orders:write"), 403},
		"needs all listed":    {RequirePermission("orders:read", "orders:write"), 403},
		"has one of roles":    {RequireRole("admin", "editor"), 200},
		"has none of roles":   {RequireRole("admin"), 403},
		"no permission named": {RequirePermission(), 200},
	} {
		if rec := call(g.Middleware(tc.mw(ok)), tok); rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d", name, rec.Code, tc.want)
		}
	}
	// Used without Middleware, the checks fail closed.
	if rec := call(RequirePermission("orders:read")(ok), tok); rec.Code != 401 {
		t.Fatalf("authorization without authentication returned %d", rec.Code)
	}
}

func TestKeyCachingRotationAndOutage(t *testing.T) {
	f := newFakeChabi(t)
	k1 := f.addKey(t, "k1")
	g, _ := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	clock := time.Now()
	g.now = func() time.Time { return clock }
	verify := func(tok string) error { _, err := g.Verify(t.Context(), tok); return err }

	for i := 0; i < 50; i++ {
		if err := verify(f.token(t, k1, nil)); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.fetches.Load(); n != 1 {
		t.Fatalf("JWKS fetched %d times for 50 verifications, want 1", n)
	}

	// Tokens naming unknown keys must not turn into a fetch per request.
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	for i := 0; i < 50; i++ {
		if verify(f.token(t, jwt.Signer{Key: stranger, KeyID: "made-up"}, nil)) == nil {
			t.Fatal("token with unknown key accepted")
		}
	}
	if n := f.fetches.Load(); n != 1 {
		t.Fatalf("unknown key IDs caused %d fetches inside the refetch window", n)
	}

	// Rotation: a new key is picked up as soon as the refetch window allows.
	k2 := f.addKey(t, "k2")
	clock = clock.Add(minRefetch + time.Second)
	if err := verify(f.token(t, k2, nil)); err != nil {
		t.Fatalf("token signed with a rotated key rejected: %v", err)
	}
	if err := verify(f.token(t, k1, nil)); err != nil {
		t.Fatalf("old key stopped working after rotation: %v", err)
	}

	// Chabi outage after the cache expires: keep verifying with known keys.
	f.down.Store(true)
	clock = clock.Add(10 * time.Minute)
	if err := verify(f.token(t, k2, func(c *jwt.Claims) { c.ExpiresAt = clock.Add(time.Hour).Unix() })); err != nil {
		t.Fatalf("verification failed during a Chabi outage despite cached keys: %v", err)
	}

	cold, _ := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if _, err := cold.Verify(t.Context(), f.token(t, k2, nil)); err == nil {
		t.Fatal("token accepted with no keys available")
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{Issuer: "https://id.test"}); err == nil {
		t.Fatal("guard created without an audience")
	}
	if _, err := New(Config{Audience: "app"}); err == nil {
		t.Fatal("guard created without an issuer")
	}
	for header, want := range map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "Basic abc": "", "Bearer ": "", "abc": ""} {
		if got, _ := BearerToken(header); got != want {
			t.Errorf("BearerToken(%q) = %q, want %q", header, got, want)
		}
	}
}

// machine returns a mod that turns the fake token into the client-credentials
// token of application app in tenant tid.
func machine(app, tid string, permissions ...string) func(*jwt.Claims) {
	return func(c *jwt.Claims) {
		c.Subject, c.ClientID, c.Audience = app, app, jwt.Audience{app}
		c.TokenUse, c.SessionID, c.TenantID = jwt.UseAccess, "", tid
		c.Roles, c.Permissions = nil, permissions
	}
}

func TestGuardRefusesMachineTokensByDefault(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app_web"})
	if err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*jwt.Claims){
		"with_permissions":    machine("app_job", "t1", "ledger:read"),
		"without_permissions": machine("app_job", "t1"),
		"without_a_tenant":    machine("app_job", "", "ledger:read"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := g.Verify(t.Context(), f.token(t, signer, mod)); !errors.Is(err, jwt.ErrAudience) {
				t.Fatalf("got %v, want ErrAudience", err)
			}
		})
	}
}

// A machine token of the application named by Audience needs no
// MachineTenantID. IsMachine tells it apart from a user's token.
func TestGuardAcceptsTheMachineTokenOfItsOwnAudience(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app_web"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := g.Verify(t.Context(), f.token(t, signer, machine("app_web", "t1", "ledger:read")))
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsMachine() || !c.HasPermission("ledger:read") {
		t.Fatalf("claims: %+v", c)
	}
}

func TestGuardAcceptsMachineTokensOnlyOfItsTenant(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app_web", MachineTenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	// job is a machine token of tenant t1, then changed by mod.
	job := func(mod func(*jwt.Claims)) string {
		return f.token(t, signer, func(c *jwt.Claims) {
			machine("app_job", "t1", "ledger:read")(c)
			if mod != nil {
				mod(c)
			}
		})
	}
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	t.Run("its_tenant", func(t *testing.T) {
		if rec := call(g.Middleware(RequirePermission("ledger:read")(ok)), job(nil)); rec.Code != 200 {
			t.Fatalf("held permission: %d %s", rec.Code, rec.Body)
		}
		if rec := call(g.Middleware(RequirePermission("ledger:write")(ok)), job(nil)); rec.Code != 403 {
			t.Fatalf("permission not held: %d %s", rec.Code, rec.Body)
		}
	})
	for name, mod := range map[string]func(*jwt.Claims){
		"another_tenant": func(c *jwt.Claims) { c.TenantID = "t2" },
		"no_tenant":      func(c *jwt.Claims) { c.TenantID = "" },
		"user_token_of_another_application": func(c *jwt.Claims) {
			c.Subject, c.SessionID = "user-1", "s1"
			c.ClientID, c.Audience = "app_other", jwt.Audience{"app_other"}
		},
		// Everything but the session would make this a machine token.
		"has_a_session":             func(c *jwt.Claims) { c.SessionID = "s1" },
		"subject_is_not_the_client": func(c *jwt.Claims) { c.Subject = "user-1" },
		"two_audiences":             func(c *jwt.Claims) { c.Audience = jwt.Audience{"app_job", "app_other"} },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := g.Verify(t.Context(), job(mod)); !errors.Is(err, jwt.ErrAudience) {
				t.Fatalf("got %v, want ErrAudience", err)
			}
		})
	}
	t.Run("user_token_of_the_audience", func(t *testing.T) {
		user := f.token(t, signer, func(c *jwt.Claims) {
			c.Audience, c.ClientID = jwt.Audience{"app_web"}, "app_web"
			c.TokenUse, c.SessionID, c.TenantID = jwt.UseAccess, "s1", "t1"
		})
		if _, err := g.Verify(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("id_token", func(t *testing.T) {
		for _, aud := range []string{"app_web", "app_job"} {
			id := job(func(c *jwt.Claims) { c.TokenUse, c.Audience = jwt.UseID, jwt.Audience{aud} })
			if _, err := g.Verify(t.Context(), id); !errors.Is(err, ErrIDToken) {
				t.Fatalf("audience %s: got %v, want ErrIDToken", aud, err)
			}
		}
	})
	t.Run("expired", func(t *testing.T) {
		old := job(func(c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Minute).Unix() })
		if _, err := g.Verify(t.Context(), old); !errors.Is(err, jwt.ErrExpired) {
			t.Fatalf("got %v, want ErrExpired", err)
		}
	})
}
