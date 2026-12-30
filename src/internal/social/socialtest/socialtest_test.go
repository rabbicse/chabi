package socialtest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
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

func authRequest(verifier string) url.Values {
	sum := sha256.Sum256([]byte(verifier))
	return url.Values{
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"client_id":             {"client-1"},
		"redirect_uri":          {oidcRedirect},
		"state":                 {"st"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
}

var oidcAlice = socialtest.OIDCUser{Sub: "1234", Email: "alice@example.com", EmailVerified: true}

// oidcCode consents to an authorization request for client "client-1".
func oidcCode(f *socialtest.OIDCFake) string {
	code, _ := f.Consent(f.Issuer+"/auth?"+authRequest(oidcVerifier).Encode(), oidcAlice)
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

func TestOIDCFakeRefusesBadAuthorizationRequests(t *testing.T) {
	f := socialtest.NewOIDC(t)
	consent := func(endpoint string, change func(q url.Values)) (string, string) {
		q := authRequest(oidcVerifier)
		change(q)
		return f.Consent(endpoint+"?"+q.Encode(), oidcAlice)
	}
	if code, state := consent(f.Issuer+"/auth", func(url.Values) {}); code == "" || state != "st" {
		t.Fatalf("a good request: code %q state %q", code, state)
	}
	cases := map[string]func(q url.Values){
		"response_type":     func(q url.Values) { q.Set("response_type", "id_token") },
		"no response_type":  func(q url.Values) { q.Del("response_type") },
		"scope":             func(q url.Values) { q.Set("scope", "email openidx") },
		"no client_id":      func(q url.Values) { q.Del("client_id") },
		"no redirect_uri":   func(q url.Values) { q.Del("redirect_uri") },
		"no code_challenge": func(q url.Values) { q.Del("code_challenge") },
	}
	for name, change := range cases {
		if code, state := consent(f.Issuer+"/auth", change); code != "" || state != "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, endpoint := range []string{f.Issuer + "/token", "https://login.example.com/oidc/auth"} {
		if code, _ := consent(endpoint, func(url.Values) {}); code != "" {
			t.Errorf("endpoint %s: accepted", endpoint)
		}
	}
}

func tokenForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {oidcRedirect}, "code_verifier": {verifier},
	}
}

// postToken sends form, with Basic authentication when basic.
func postToken(t *testing.T, f *socialtest.OIDCFake, form url.Values, basic bool) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.Issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth("client-1", socialtest.DefaultClientSecret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func idTokenPart(t *testing.T, body string, part int) map[string]any {
	t.Helper()
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal([]byte(body), &tok); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok.IDToken, ".")
	if len(parts) != 3 {
		t.Fatalf("answer = %s", body)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[part])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOIDCFakeLeavesOutAnUnsentNonce(t *testing.T) {
	f := socialtest.NewOIDC(t)
	q := authRequest(oidcVerifier)
	q.Del("nonce")
	code, _ := f.Consent(f.Issuer+"/auth?"+q.Encode(), oidcAlice)
	_, body := postToken(t, f, tokenForm(code, oidcVerifier), true)
	if v, ok := idTokenPart(t, body, 1)["nonce"]; ok {
		t.Fatalf("nonce = %v", v)
	}
}

func TestOIDCFakeRefusesTwoAuthentications(t *testing.T) {
	f := socialtest.NewOIDC(t)
	f.AuthMethods = []string{"client_secret_basic", "client_secret_post"}
	form := tokenForm(oidcCode(f), oidcVerifier)
	form.Set("client_id", "client-1")
	form.Set("client_secret", socialtest.DefaultClientSecret)
	if status, body := postToken(t, f, form, true); status != http.StatusBadRequest {
		t.Fatalf("both: %d %s", status, body)
	}
	for _, basic := range []bool{true, false} {
		form.Set("code", oidcCode(f))
		if basic {
			form.Del("client_secret")
		} else {
			form.Set("client_secret", socialtest.DefaultClientSecret)
		}
		if status, body := postToken(t, f, form, basic); status != http.StatusOK {
			t.Fatalf("basic %v: %d %s", basic, status, body)
		}
	}
}

func TestOIDCFakeChecksTheVerifierLength(t *testing.T) {
	f := socialtest.NewOIDC(t)
	for n, want := range map[int]int{42: 400, 43: 200, 128: 200, 129: 400} {
		verifier := strings.Repeat("v", n)
		code, _ := f.Consent(f.Issuer+"/auth?"+authRequest(verifier).Encode(), oidcAlice)
		if status, _ := postToken(t, f, tokenForm(code, verifier), true); status != want {
			t.Errorf("%d characters: %d, want %d", n, status, want)
		}
	}
}

func TestOIDCFakeSignsWithTheChosenAlgorithm(t *testing.T) {
	for _, alg := range jwt.Algorithms() {
		f := socialtest.NewOIDC(t)
		f.Alg = string(alg)
		_, body := postToken(t, f, tokenForm(oidcCode(f), oidcVerifier), true)
		var set jwt.JWKS
		getJSON(t, f.Issuer+"/jwks", &set)
		if len(set.Keys) != 1 || set.Keys[0].Alg != string(alg) || idTokenPart(t, body, 0)["alg"] != string(alg) {
			t.Fatalf("%s: keys %+v", alg, set.Keys)
		}
		var tok struct {
			IDToken string `json:"id_token"`
		}
		if err := json.Unmarshal([]byte(body), &tok); err != nil {
			t.Fatal(err)
		}
		if _, err := jwt.Verify(tok.IDToken, set.KeyFunc(), jwt.Validation{Algorithms: []jwt.Algorithm{alg}}); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
}

func TestOIDCFakeServesEditedAnswers(t *testing.T) {
	f := socialtest.NewOIDC(t)
	f.TamperJWKS = func(set map[string]any) {
		set["keys"].([]any)[0].(map[string]any)["use"] = "enc"
		set["extra"] = strings.Repeat("a", 1<<20)
	}
	var set struct {
		Keys  []jwt.JWK `json:"keys"`
		Extra string    `json:"extra"`
	}
	getJSON(t, f.Issuer+"/jwks", &set)
	if len(set.Keys) != 1 || set.Keys[0].Use != "enc" || set.Keys[0].N == "" || len(set.Extra) != 1<<20 {
		t.Fatalf("edited set not served: %d keys", len(set.Keys))
	}

	const body = `{"error":"invalid_grant","error_description":"chosen"}`
	f.TokenBody, f.Fail["token"] = body, http.StatusTeapot
	if status, got := postToken(t, f, url.Values{}, true); status != http.StatusTeapot || got != body {
		t.Fatalf("error body: %d %s", status, got)
	}
	f.Fail["token"] = 0
	if status, got := postToken(t, f, url.Values{}, true); status != http.StatusOK || got != body {
		t.Fatalf("200 body: %d %s", status, got)
	}
}
