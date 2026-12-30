package socialtest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/jwt"
)

func TestFakeConcurrentCounters(t *testing.T) {
	f := socialtest.New(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, f.Endpoints.GoogleJWKS, nil)
			req.Header.Set("User-Agent", "chabi")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			post, _ := http.NewRequest(http.MethodPost, f.Endpoints.GitHubToken, strings.NewReader(url.Values{"code": {"x"}}.Encode()))
			post.Header.Set("User-Agent", "chabi")
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if resp, err := http.DefaultClient.Do(post); err == nil {
				resp.Body.Close()
			}
			_ = f.JWKSFetches()
			_ = f.TokenRequests()
		}()
	}
	wg.Wait()
	if f.JWKSFetches() != 20 || len(f.TokenRequests()) != 20 {
		t.Fatalf("fetches=%d requests=%d", f.JWKSFetches(), len(f.TokenRequests()))
	}
}

func TestFakeRotateKeyServesOnlyTheNewKey(t *testing.T) {
	f := socialtest.New(t)
	if kid := f.RotateKey(); kid == "k1" || kid == "" {
		t.Fatalf("kid = %q", kid)
	}
	req, _ := http.NewRequest(http.MethodGet, f.Endpoints.GoogleJWKS, nil)
	req.Header.Set("User-Agent", "chabi")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if strings.Contains(b.String(), `"k1"`) || !strings.Contains(b.String(), `"k2"`) {
		t.Fatalf("jwks = %s", b.String())
	}
	_ = time.Now
}

const (
	oidcRedirect = "https://app.example.com/callback"
	oidcVerifier = "verifier-verifier-verifier-verifier-verifier"
)

// oidcCode consents to an authorization request for client "client-1".
func oidcCode(f *socialtest.OIDCFake) string {
	sum := sha256.Sum256([]byte(oidcVerifier))
	code, _ := f.Consent(f.Issuer+"/auth?"+url.Values{
		"client_id":             {"client-1"},
		"redirect_uri":          {oidcRedirect},
		"state":                 {"st"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode(), socialtest.OIDCUser{Sub: "1234", Email: "alice@example.com", EmailVerified: true})
	return code
}

// oidcToken redeems code with the right client credentials.
func oidcToken(t *testing.T, f *socialtest.OIDCFake, code, verifier string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {oidcRedirect}}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	req, err := http.NewRequest(http.MethodPost, f.Issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("client-1", socialtest.DefaultClientSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

func getJSON(t *testing.T, u string, v any) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCFakeServesDiscoveryAndSignsTokens(t *testing.T) {
	f := socialtest.NewOIDC(t)
	server, ok := strings.CutSuffix(f.Issuer, "/oidc")
	if !ok {
		t.Fatalf("issuer = %q, want a path /oidc", f.Issuer)
	}
	var doc struct {
		Issuer        string `json:"issuer"`
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		JWKS          string `json:"jwks_uri"`
	}
	getJSON(t, f.Issuer+"/.well-known/openid-configuration", &doc)
	if doc.Issuer != f.Issuer {
		t.Fatalf("issuer = %q", doc.Issuer)
	}
	for _, u := range []string{doc.Authorization, doc.Token, doc.JWKS} {
		if !strings.HasPrefix(u, server+"/") {
			t.Fatalf("endpoint = %q", u)
		}
	}
	status, body := oidcToken(t, f, oidcCode(f), oidcVerifier)
	idToken, _ := body["id_token"].(string)
	if status != http.StatusOK || idToken == "" {
		t.Fatalf("token answer: %d %v", status, body)
	}
	var set jwt.JWKS
	getJSON(t, doc.JWKS, &set)
	claims, err := jwt.Verify(idToken, set.KeyFunc(), jwt.Validation{Issuer: f.Issuer, Audience: "client-1"})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "1234" {
		t.Fatalf("sub = %q", claims.Subject)
	}
}

func TestOIDCFakeRequiresPKCE(t *testing.T) {
	f := socialtest.NewOIDC(t)
	for name, verifier := range map[string]string{"missing": "", "wrong": oidcVerifier + "x"} {
		status, body := oidcToken(t, f, oidcCode(f), verifier)
		if status != http.StatusBadRequest || body["id_token"] != nil {
			t.Fatalf("%s verifier: %d %v", name, status, body)
		}
	}
	code := oidcCode(f)
	if status, body := oidcToken(t, f, code, oidcVerifier); status != http.StatusOK {
		t.Fatalf("first use: %d %v", status, body)
	}
	status, body := oidcToken(t, f, code, oidcVerifier)
	if status != http.StatusBadRequest || body["id_token"] != nil {
		t.Fatalf("second use: %d %v", status, body)
	}
}

func TestOIDCFakeCountsHits(t *testing.T) {
	f := socialtest.NewOIDC(t)
	urls := map[string]string{
		"discovery": f.Issuer + "/.well-known/openid-configuration",
		"jwks":      f.Issuer + "/jwks",
		"token":     f.Issuer + "/token",
	}
	var wg sync.WaitGroup
	for name, u := range urls {
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := http.Get(u)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				_ = f.Hits(name)
				_ = f.TokenRequests()
				_ = f.Issued()
			}()
		}
	}
	wg.Wait()
	for name := range urls {
		if got := f.Hits(name); got != 50 {
			t.Errorf("Hits(%s) = %d, want 50", name, got)
		}
	}
}
