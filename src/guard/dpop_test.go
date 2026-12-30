package guard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

const proofChallenge = `DPoP error="invalid_dpop_proof", algs="ES256"`

// holder is a client that holds a key and signs proofs with it.
type holder struct {
	key *ecdsa.PrivateKey
	jkt string
	n   int
}

func newHolder(t *testing.T) *holder {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := jwt.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &holder{key: key, jkt: jkt}
}

// proof signs a proof for a GET of url with this access token, changed by mod.
func (h *holder) proof(t *testing.T, url, token string, mod func(*jwt.DPoPClaims)) string {
	t.Helper()
	h.n++
	c := jwt.DPoPClaims{ID: "proof-" + strconv.Itoa(h.n), Method: "GET", URL: url,
		IssuedAt: time.Now().Unix(), AccessTokenHash: jwt.AccessTokenHash(token)}
	if mod != nil {
		mod(&c)
	}
	p, err := jwt.SignDPoP(h.key, c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// bind returns a mod that binds the fake token to the holder's key.
func (h *holder) bind() func(*jwt.Claims) {
	return func(c *jwt.Claims) { c.Confirmation = &jwt.Confirmation{JKT: h.jkt} }
}

// tokenWithCNF is the fake token with this JSON text as its cnf claim, which
// may be one that jwt.Signer cannot write.
func (f *fakeChabi) tokenWithCNF(t *testing.T, s jwt.Signer, cnf string) string {
	t.Helper()
	b64 := base64.RawURLEncoding
	parts := strings.Split(f.token(t, s, nil), ".")
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	payload = append(payload[:len(payload)-1], `,"cnf":`+cnf+`}`...)
	input := parts[0] + "." + b64.EncodeToString(payload)
	sum := sha512.Sum512([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, s.Key, crypto.SHA512, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

// send serves a GET of target with this Authorization value and these DPoP headers.
func send(h http.Handler, target, authorization string, proofs ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("Authorization", authorization)
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantProofRefusal(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"code":"invalid_dpop_proof"`) ||
		rec.Header().Get("WWW-Authenticate") != proofChallenge {
		t.Errorf("got %d %q %s, want 401 invalid_dpop_proof with a DPoP challenge",
			rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body)
	}
}

func TestGuardRefusesBoundTokenWithoutProof(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client, thief := newHolder(t), newHolder(t)
	bound := f.token(t, signer, client.bind())
	const url = "http://api.test/orders"

	if c, err := g.Verify(t.Context(), bound); c != nil || !errors.Is(err, ErrProofRequired) {
		t.Errorf("Verify of a bound token: %+v, %v, want ErrProofRequired", c, err)
	}

	reached := false
	protected := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	for name, tc := range map[string]struct {
		scheme string
		proofs []string
		want   error
	}{
		"bearer_scheme":           {"Bearer ", nil, ErrProofRequired},
		"bearer_scheme_and_proof": {"Bearer ", []string{client.proof(t, url, bound, nil)}, ErrProofRequired},
		"no_proof":                {"DPoP ", nil, ErrProofRequired},
		"two_proofs":              {"DPoP ", []string{client.proof(t, url, bound, nil), client.proof(t, url, bound, nil)}, ErrProofRequired},
		"garbage":                 {"DPoP ", []string{"x"}, ErrProof},
		"another_key":             {"DPoP ", []string{thief.proof(t, url, bound, nil)}, ErrProof},
		"no_ath":                  {"DPoP ", []string{client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.AccessTokenHash = "" })}, ErrProof},
		"ath_of_another_token":    {"DPoP ", []string{client.proof(t, url, "another", nil)}, ErrProof},
		"another_path":            {"DPoP ", []string{client.proof(t, "http://api.test/users", bound, nil)}, ErrProof},
		"another_method":          {"DPoP ", []string{client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.Method = "POST" })}, ErrProof},
		"too_old":                 {"DPoP ", []string{client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.IssuedAt -= 90 })}, ErrProof},
	} {
		t.Run(name, func(t *testing.T) {
			reached = false
			wantProofRefusal(t, send(protected, url, tc.scheme+bound, tc.proofs...))
			if reached {
				t.Error("the handler ran")
			}
			req := httptest.NewRequest("GET", url, nil)
			req.Header.Set("Authorization", tc.scheme+bound)
			req.Header["Dpop"] = tc.proofs
			if c, err := g.VerifyRequest(req); c != nil || !errors.Is(err, tc.want) {
				t.Errorf("VerifyRequest: %+v, %v, want %v", c, err, tc.want)
			}
		})
	}
}

// Chabi writes cnf only with a key in it. Whatever else is there says that the
// token was not meant to be a bearer token, so it is never taken for one.
func TestGuardRefusesATokenWithAnUnusableBinding(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	const url = "http://api.test/orders"
	protected := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") }))
	for name, cnf := range map[string]string{
		"null": `null`, "empty": `{}`, "no_jkt": `{"x5t#S256":"x"}`, "empty_jkt": `{"jkt":""}`, "null_jkt": `{"jkt":null}`,
		"null_after_a_key": `{"jkt":"` + client.jkt + `"},"cnf":null`,
	} {
		t.Run(name, func(t *testing.T) {
			tok := f.tokenWithCNF(t, signer, cnf)
			if _, err := g.Verify(t.Context(), tok); !errors.Is(err, ErrProofRequired) {
				t.Errorf("Verify: %v, want ErrProofRequired", err)
			}
			wantProofRefusal(t, send(protected, url, "Bearer "+tok))
			wantProofRefusal(t, send(protected, url, "DPoP "+tok, client.proof(t, url, tok, nil)))
		})
	}
	// These cannot be decoded into the claims at all.
	for name, cnf := range map[string]string{"text": `"x"`, "list": `[]`, "number": `7`, "false": `false`, "jkt_not_text": `{"jkt":7}`} {
		t.Run(name, func(t *testing.T) {
			tok := f.tokenWithCNF(t, signer, cnf)
			if _, err := g.Verify(t.Context(), tok); !errors.Is(err, jwt.ErrMalformed) {
				t.Errorf("Verify: %v, want ErrMalformed", err)
			}
			if rec := send(protected, url, "Bearer "+tok); rec.Code != 401 || !strings.Contains(rec.Body.String(), "invalid_token") {
				t.Errorf("Middleware: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestGuardAcceptsBoundTokenWithProof(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	client := newHolder(t)
	bound := f.token(t, signer, client.bind())
	newGuard := func(mod func(*Config)) http.Handler {
		cfg := Config{Issuer: f.srv.URL, Audience: "app-1"}
		if mod != nil {
			mod(&cfg)
		}
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _ := ClaimsFromContext(r.Context())
			if c.Confirmation == nil {
				t.Error("the claims have no Confirmation")
				return
			}
			w.Write([]byte(c.Subject + " " + c.Confirmation.JKT))
		}))
	}
	accepted := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != 200 || rec.Body.String() != "user-1 "+client.jkt {
			t.Errorf("got %d %s", rec.Code, rec.Body)
		}
	}
	const url = "http://api.test/orders"

	t.Run("default_url", func(t *testing.T) {
		h := newGuard(nil)
		accepted(t, send(h, url+"?page=2", "DPoP "+bound, client.proof(t, url, bound, nil)))
		accepted(t, send(h, url, "dpop  "+bound, client.proof(t, url, bound, nil)))
	})
	t.Run("default_url_over_tls", func(t *testing.T) {
		h := newGuard(nil)
		overTLS := func(proof string) *httptest.ResponseRecorder {
			req := httptest.NewRequest("GET", url, nil)
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Authorization", "DPoP "+bound)
			req.Header.Set("DPoP", proof)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}
		accepted(t, overTLS(client.proof(t, "https://api.test/orders", bound, nil)))
		wantProofRefusal(t, overTLS(client.proof(t, url, bound, nil)))
	})
	t.Run("fixed_url", func(t *testing.T) {
		h := newGuard(func(c *Config) {
			c.DPoPURL = func(r *http.Request) string { return "https://public.test" + r.URL.EscapedPath() }
		})
		accepted(t, send(h, "http://anything.test/orders", "DPoP "+bound, client.proof(t, "https://public.test/orders", bound, nil)))
		wantProofRefusal(t, send(h, url, "DPoP "+bound, client.proof(t, url, bound, nil)))
	})
	t.Run("leeway", func(t *testing.T) {
		ahead := func(by int64) string {
			return client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.IssuedAt += by })
		}
		accepted(t, send(newGuard(nil), url, "DPoP "+bound, ahead(5)))
		wantProofRefusal(t, send(newGuard(nil), url, "DPoP "+bound, ahead(30)))
		// Config.Leeway is added to the 10 seconds a proof always has.
		lenient := newGuard(func(c *Config) { c.Leeway = 30 * time.Second })
		accepted(t, send(lenient, url, "DPoP "+bound, ahead(35)))
		wantProofRefusal(t, send(lenient, url, "DPoP "+bound, ahead(60)))
	})
	t.Run("replay_checked", func(t *testing.T) {
		seen := map[string]time.Time{}
		h := newGuard(func(c *Config) {
			c.DPoPReplay = func(_ context.Context, id string, expires time.Time) bool {
				if _, again := seen[id]; again {
					return false
				}
				seen[id] = expires
				return true
			}
		})
		iat := time.Now().Unix()
		proof := client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.ID, c.IssuedAt = "once", iat })
		accepted(t, send(h, url, "DPoP "+bound, proof))
		wantProofRefusal(t, send(h, url, "DPoP "+bound, proof))
		sum := sha256.Sum256([]byte(client.jkt + "\nonce"))
		expires, ok := seen[hex.EncodeToString(sum[:])]
		if !ok || len(seen) != 1 {
			t.Fatalf("recorded %v, want one SHA-256 of the thumbprint and the jti", seen)
		}
		if want := time.Unix(iat+70, 0); !expires.Equal(want) {
			t.Errorf("expires %v, want %v", expires, want)
		}
		// Only a proof that is good in every other way is recorded.
		wantProofRefusal(t, send(h, url, "DPoP "+bound, client.proof(t, url, "another", nil)))
		wantProofRefusal(t, send(h, url, "DPoP "+bound, newHolder(t).proof(t, url, bound, nil)))
		if len(seen) != 1 {
			t.Errorf("a refused proof was recorded: %v", seen)
		}
	})
	t.Run("replay_not_checked", func(t *testing.T) {
		h := newGuard(nil)
		proof := client.proof(t, url, bound, nil)
		accepted(t, send(h, url, "DPoP "+bound, proof))
		accepted(t, send(h, url, "DPoP "+bound, proof))
	})
}

// The decoded path would be cut at the "?" and match a proof for /x.
func TestGuardDefaultURLKeepsTheEscapedPath(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	bound := f.token(t, signer, client.bind())
	protected := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	wantProofRefusal(t, send(protected, "http://api.test/x%3Fy", "DPoP "+bound, client.proof(t, "http://api.test/x", bound, nil)))
	if rec := send(protected, "http://api.test/x%3Fy", "DPoP "+bound, client.proof(t, "http://api.test/x%3Fy", bound, nil)); rec.Code != 200 {
		t.Errorf("a proof for the escaped path: %d %s", rec.Code, rec.Body)
	}
}

func TestGuardChecksTheMethodOfTheProof(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	bound := f.token(t, signer, client.bind())
	const url = "http://api.test/orders"
	for method, want := range map[string]error{"GET": ErrProof, "POST": nil} {
		req := httptest.NewRequest("POST", url, nil)
		req.Header.Set("Authorization", "DPoP "+bound)
		req.Header.Set("DPoP", client.proof(t, url, bound, func(c *jwt.DPoPClaims) { c.Method = method }))
		if _, err := g.VerifyRequest(req); !errors.Is(err, want) {
			t.Errorf("a POST with a proof for %s: %v, want %v", method, err, want)
		}
	}
}

// A Host that holds more than a host would move into the path or cut it off,
// and a proof for one path would pass on another.
func TestGuardDefaultURLRefusesAForgedHost(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	bound := f.token(t, signer, client.bind())
	verify := func(host, path, proofURL string) error {
		req := httptest.NewRequest("GET", "http://api.test/admin", nil)
		req.Host, req.URL.Path = host, path
		req.Header.Set("Authorization", "DPoP "+bound)
		req.Header.Set("DPoP", client.proof(t, proofURL, bound, nil))
		_, err := g.VerifyRequest(req)
		return err
	}
	for _, tc := range []struct{ host, path, proofURL string }{
		{"api.test/a?", "/admin", "http://api.test/a"},
		{"api.test/a#", "/admin", "http://api.test/a"},
		{"api.test/a", "/admin", "http://api.test/a/admin"},
		{"api.test?", "/admin", "http://api.test/"},
		{"user@api.test", "/admin", "http://api.test/admin"},
		{`api.test\a`, "/admin", "http://api.test/admin"},
		{"api.test%2Fa", "/admin", "http://api.test/admin"},
		{"api.test:", "/admin", "http://api.test/admin"},
		{"api.test:x", "/admin", "http://api.test/admin"},
		{"[::1", "/admin", "http://[::1]/admin"},
		{"[::1]/a?", "/admin", "http://[::1]/a"},
		{"api.test\n", "/admin", "http://api.test/admin"},
		{"", "/admin", "http://api.test/admin"},
		{"api.test", "", "http://api.test/"},
		{"api.test", "*", "http://api.test/*"},
		{"api", ".test/admin", "http://api.test/admin"},
	} {
		if err := verify(tc.host, tc.path, tc.proofURL); !errors.Is(err, ErrProof) {
			t.Errorf("host %q, path %q, a proof for %s: %v, want ErrProof", tc.host, tc.path, tc.proofURL, err)
		}
	}
	for _, host := range []string{"api.test", "API.test", "api.test:8443", "my_api-1.test", "127.0.0.1:8080", "[::1]", "[::1]:8443", "[::ffff:127.0.0.1]:80"} {
		if err := verify(host, "/admin", "http://"+host+"/admin"); err != nil {
			t.Errorf("host %q: %v", host, err)
		}
	}
}

// Go's HTTP/2 server lets such an :authority through, and Go's client does not
// send one, so the request is written by hand.
func TestGuardRefusesAForgedAuthorityOverHTTP2(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	bound := f.token(t, signer, client.bind())

	type seen struct {
		proto, host, path string
		err               error
	}
	got := make(chan seen, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := g.VerifyRequest(r)
		got <- seen{r.Proto, r.Host, r.URL.Path, err}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate()) // it is for example.com

	for _, tc := range []struct {
		authority string
		want      error
	}{{"api.test", nil}, {"api.test/admin?", ErrProof}, {"api.test/admin#", ErrProof}} {
		// The honest request is for the path its proof names, the others are not.
		path := "/admin"
		if tc.want != nil {
			path = "/other"
		}
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		var block []byte
		for _, h := range [][2]string{
			{":method", "GET"}, {":scheme", "https"}, {":authority", tc.authority}, {":path", path},
			{"authorization", "DPoP " + bound}, {"dpop", client.proof(t, "https://api.test/admin", bound, nil)},
		} {
			// HPACK: a literal field that is not indexed, both strings plain.
			block = appendHPACKString(append(block, 0), h[0])
			block = appendHPACKString(block, h[1])
		}
		// The preface, an empty SETTINGS, and HEADERS with END_STREAM and END_HEADERS.
		msg := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		msg = append(msg, 0, 0, 0, 4, 0, 0, 0, 0, 0)
		msg = append(msg, byte(len(block)>>16), byte(len(block)>>8), byte(len(block)), 1, 0x5, 0, 0, 0, 1)
		if _, err := conn.Write(append(msg, block...)); err != nil {
			t.Fatal(err)
		}
		select {
		case s := <-got:
			if s.proto != "HTTP/2.0" || s.host != tc.authority || s.path != path {
				t.Errorf("the server saw %+v, want :authority %q and path %s over HTTP/2", s, tc.authority, path)
			}
			if !errors.Is(s.err, tc.want) {
				t.Errorf(":authority %q: %v, want %v", tc.authority, s.err, tc.want)
			}
		case <-time.After(10 * time.Second):
			t.Errorf(":authority %q did not reach the handler", tc.authority)
		}
		conn.Close()
	}
}

// appendHPACKString appends a string that is not Huffman coded: its length as
// an integer with a 7-bit prefix, then its bytes.
func appendHPACKString(b []byte, s string) []byte {
	n := len(s)
	if n < 127 {
		return append(append(b, byte(n)), s...)
	}
	b = append(b, 127)
	for n -= 127; n >= 128; n >>= 7 {
		b = append(b, byte(n)|128)
	}
	return append(append(b, byte(n)), s...)
}

func TestGuardBearerIsUnchanged(t *testing.T) {
	f := newFakeChabi(t)
	signer := f.addKey(t, "k1")
	replayAsked := false
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1",
		DPoPReplay: func(context.Context, string, time.Time) bool { replayAsked = true; return true }})
	if err != nil {
		t.Fatal(err)
	}
	client := newHolder(t)
	const url = "http://api.test/orders"
	protected := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := ClaimsFromContext(r.Context())
		w.Write([]byte(c.Subject))
	}))
	token := f.token(t, signer, nil)
	if c, err := g.Verify(t.Context(), token); err != nil || c.Subject != "user-1" || c.Confirmation != nil {
		t.Fatalf("Verify: %+v, %v", c, err)
	}
	// A stray DPoP header next to a bearer token is not read.
	for name, proofs := range map[string][]string{"alone": nil, "stray header": {"x"}, "two stray headers": {"x", "y"}} {
		if rec := send(protected, url, "Bearer "+token, proofs...); rec.Code != 200 || rec.Body.String() != "user-1" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	expired := f.token(t, signer, func(c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Minute).Unix() })
	for authorization, code := range map[string]string{
		"": "missing_token", "Basic abc": "missing_token", "Bearer ": "missing_token", "DPoP ": "missing_token",
		"Bearer abc": "invalid_token", "Bearer " + expired: "token_expired", "DPoP " + expired: "token_expired",
	} {
		rec := send(protected, url, authorization)
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"code":"`+code+`"`) ||
			rec.Header().Get("WWW-Authenticate") != `Bearer error="`+code+`"` {
			t.Errorf("%.12q: got %d %q %s, want %s", authorization, rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body, code)
		}
	}
	// It is not a DPoP token, even with a good proof.
	wantProofRefusal(t, send(protected, url, "DPoP "+token))
	wantProofRefusal(t, send(protected, url, "DPoP "+token, client.proof(t, url, token, nil)))
	if replayAsked {
		t.Error("a request with an unbound token recorded a proof")
	}

	req := httptest.NewRequest("GET", url, nil)
	if _, err := g.VerifyRequest(req); !errors.Is(err, ErrMissingToken) {
		t.Errorf("no credential: %v, want ErrMissingToken", err)
	}
	var body struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal(send(protected, url, "").Body.Bytes(), &body); err != nil || body.Error.Message != "a bearer access token is required" {
		t.Errorf("the body of a 401: %+v, %v", body, err)
	}
}
