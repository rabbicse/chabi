package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// The test vectors of CONTRACT.md section 3.2.
const (
	vectorSession = "AAECAwQFBgcICQoLTIA6TaaDoBQylQb0C-HkQ21XtL0YyDgF8h8DayDZnDNcPFmjGmVV_o7AUOlmJTtCS47iHgHg3DW7Q5ArXdL00MukAbjNFOOYRYmz83Ih-IWBTeJgHSU4A63KGXBEPOd4Dg"
	vectorMFA     = "AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur"
)

func mustSealer(t *testing.T, info string) *Sealer {
	t.Helper()
	s, err := NewSealer(testSecret, info)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealerKeysMatchTheContract(t *testing.T) {
	for info, want := range map[string]string{
		sessionInfo: "24d39f60f708e88e737e43929fa57625dd7273a99d5bb5e2f003483104a6a223",
		mfaInfo:     "efc7666b2ca36e27ba1927631ce7a7c3ca3a1a02031b5b2c7e94df38d02114e6",
	} {
		if got := hex.EncodeToString(mustSealer(t, info).key); got != want {
			t.Errorf("%s key %s, want %s", info, got, want)
		}
	}
}

// contractSession is the full-stack examples' session payload, without the
// console's tenant: the contract vector is sealed from one.
type contractSession struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	SessionID    string `json:"session_id"`
}

func (s *contractSession) valid() bool {
	return s.AccessToken != "" && s.RefreshToken != "" && s.ExpiresAt > 0 && s.SessionID != ""
}

func TestSealerOpensTheVectorsOnlyUnderTheirNames(t *testing.T) {
	s, m := mustSealer(t, sessionInfo), mustSealer(t, mfaInfo)
	var cs contractSession
	if err := s.Open("chabi-vite-go", vectorSession, &cs); err != nil {
		t.Fatal(err)
	}
	if cs != (contractSession{AccessToken: "a", RefreshToken: "r", ExpiresAt: 1700000000, SessionID: "s"}) {
		t.Errorf("session payload %+v", cs)
	}
	// It has no tenant, so it is not a console session.
	var sd sessionData
	if s.Open("chabi-vite-go", vectorSession, &sd) == nil {
		t.Error("a session payload without a tenant opened as a console session")
	}
	var md mfaData
	if err := m.Open("chabi-vite-go-mfa", vectorMFA, &md); err != nil {
		t.Fatal(err)
	}
	if md != (mfaData{MFAToken: "m", ExpiresAt: 1700000300}) {
		t.Errorf("mfa payload %+v", md)
	}
	// Each value under the other name, and under the __Host- name.
	if s.Open("chabi-vite-go-mfa", vectorSession, &sd) == nil || s.Open("__Host-chabi-vite-go", vectorSession, &sd) == nil {
		t.Error("the session vector opened under another cookie name")
	}
	if m.Open("chabi-vite-go", vectorMFA, &md) == nil {
		t.Error("the MFA vector opened under the session cookie name")
	}
	// And with the other key.
	if m.Open("chabi-vite-go", vectorSession, &sd) == nil {
		t.Error("the session vector opened with the MFA key")
	}
}

func TestSealerSealsWithTheContractLayout(t *testing.T) {
	s := mustSealer(t, sessionInfo)
	s.rand = bytes.NewReader([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	got, err := s.sealBytes("chabi-vite-go", []byte(`{"access_token":"a","refresh_token":"r","expires_at":1700000000,"session_id":"s"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got != vectorSession {
		t.Errorf("sealed %s, want the contract vector", got)
	}
}

func TestSealerRoundTripUsesAFreshNonce(t *testing.T) {
	s := mustSealer(t, sessionInfo)
	in := sessionData{AccessToken: "at", RefreshToken: "rt", ExpiresAt: 42, SessionID: "sid", TenantID: "t1"}
	a, err := s.Seal("chabi-vite-go", in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.Seal("chabi-vite-go", in)
	if a == b {
		t.Error("two seals of the same payload are equal: the nonce is reused")
	}
	if strings.ContainsAny(a, "=+/") {
		t.Errorf("sealed value %q is not unpadded base64url", a)
	}
	var out sessionData
	if err := s.Open("chabi-vite-go", a, &out); err != nil || out != in {
		t.Fatalf("round trip = %+v, %v", out, err)
	}
}

func TestSealerRefusesTamperedValues(t *testing.T) {
	s := mustSealer(t, sessionInfo)
	var sd sessionData
	v := vectorSession
	// Flip one character in each region: nonce, ciphertext, tag.
	for _, i := range []int{3, len(v) / 2, len(v) - 3} {
		b := []byte(v)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		if err := s.Open("chabi-vite-go", string(b), &sd); err == nil {
			t.Errorf("a value changed at %d opened", i)
		}
	}
	for name, bad := range map[string]string{
		"padding":         v + "==",
		"standard base64": strings.ReplaceAll(strings.ReplaceAll(v, "-", "+"), "_", "/"),
		"space":           v[:10] + " " + v[10:],
		"short":           v[:38], // 28 bytes: one less than nonce + tag + 1
		"empty":           "",
		"truncated":       v[:len(v)-1],
	} {
		if err := s.Open("chabi-vite-go", bad, &sd); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// A bit flip that keeps the plaintext valid JSON: without the tag check
// (AES in counter mode alone) it would open as access_token "b".
func TestSealerRefusesAFlipThatKeepsValidJSON(t *testing.T) {
	s := mustSealer(t, sessionInfo)
	raw, err := base64.RawURLEncoding.DecodeString(vectorSession)
	if err != nil {
		t.Fatal(err)
	}
	// The plaintext starts {"access_token":"a": the a is byte 17.
	raw[nonceSize+17] ^= 'a' ^ 'b'
	var sd sessionData
	if err := s.Open("chabi-vite-go", base64.RawURLEncoding.EncodeToString(raw), &sd); err == nil {
		t.Fatalf("a modified value opened: %+v", sd)
	}
}

func TestSealerRefusesPayloadsThatAreNotTheExpectedObject(t *testing.T) {
	s := mustSealer(t, sessionInfo)
	for _, p := range []string{`null`, `[]`, `"x"`, `{"access_token":1,"refresh_token":"r","expires_at":1,"session_id":"s"}`,
		`{"refresh_token":"r","expires_at":1,"session_id":"s"}`, `{"access_token":"a","refresh_token":"r","session_id":"s"}`,
		`{"access_token":"a","refresh_token":"r","expires_at":1.5,"session_id":"s"}`,
		`{"access_token":"a","refresh_token":"r","expires_at":1}`,
		`{"access_token":"a","refresh_token":"r","expires_at":1,"session_id":"s"}`,
		`{"access_token":"a","refresh_token":"r","expires_at":1,"session_id":"s","tenant_id":""}`} {
		v, err := s.sealBytes("chabi-vite-go", []byte(p))
		if err != nil {
			t.Fatal(err)
		}
		var sd sessionData
		if err := s.Open("chabi-vite-go", v, &sd); err == nil {
			t.Errorf("payload %s opened", p)
		}
	}
	// Unknown members are ignored.
	v, _ := s.sealBytes("chabi-vite-go", []byte(`{"access_token":"a","refresh_token":"r","expires_at":1,"session_id":"s","tenant_id":"t","extra":[1]}`))
	var sd sessionData
	if err := s.Open("chabi-vite-go", v, &sd); err != nil {
		t.Errorf("unknown member refused: %v", err)
	}
}

func TestNewSealerRefusesAShortSecret(t *testing.T) {
	if _, err := NewSealer(strings.Repeat("x", 31), sessionInfo); err == nil {
		t.Error("a 31-byte secret was accepted")
	}
	if _, err := NewSealer(strings.Repeat("x", 32), sessionInfo); err != nil {
		t.Errorf("a 32-byte secret was refused: %v", err)
	}
	// Counted in UTF-8 bytes: 11 three-byte characters are 33 bytes.
	if _, err := NewSealer(strings.Repeat("€", 11), sessionInfo); err != nil {
		t.Errorf("33 UTF-8 bytes refused: %v", err)
	}
}

func TestMFACookieExpires(t *testing.T) {
	h := newHarness(t, nil)
	v, err := h.app.cookies.mfa.Seal(h.app.cookies.mfaName, mfaData{MFAToken: "m", ExpiresAt: h.clock.Now().Add(300 * time.Second).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	cookie := "Cookie: " + h.app.cookies.mfaName + "=" + v
	h.fake.loginMFA = func(mt, code string) (chabiTokens, error) { return h.tokens(), nil }
	h.clock.Add(301 * time.Second)
	w := h.post("POST", "/bff/signin/mfa", `{"code":"123456"}`, cookie)
	if w.Code != 401 || errorCode(t, w) != "invalid_mfa_token" {
		t.Fatalf("expired MFA cookie: %d %s", w.Code, w.Body)
	}
	if h.fake.n("LoginMFA") != 0 {
		t.Error("an expired MFA cookie reached Chabi")
	}
	if c := setCookies(w)[h.app.cookies.mfaName]; c == nil || c.MaxAge >= 0 {
		t.Error("the expired MFA cookie was not cleared")
	}
}

func TestCookieAttributes(t *testing.T) {
	for _, tc := range []struct {
		origin, name string
		secure       bool
	}{{"http://localhost:3010", "chabi_admin_console", false}, {"https://app.example.com", "__Host-chabi_admin_console", true}} {
		h := newHarness(t, func(c *Config) { c.AppOrigin = tc.origin })
		h.fake.login = func(e, p string) (chabiTokens, error) { return h.tokens(), nil }
		w := h.do("POST", "/bff/signin", `{"email":"ada@example.com","password":"pw"}`,
			"Origin: "+tc.origin, "Content-Type: application/json")
		if w.Code != 200 {
			t.Fatalf("%s: sign-in %d %s", tc.origin, w.Code, w.Body)
		}
		line := w.Header().Get("Set-Cookie")
		if !strings.HasPrefix(line, tc.name+"=") {
			t.Fatalf("Set-Cookie %q, want name %s", line, tc.name)
		}
		for _, attr := range []string{"Path=/", "Max-Age=2592000", "HttpOnly", "SameSite=Lax"} {
			if !strings.Contains(line, "; "+attr) {
				t.Errorf("%s: Set-Cookie lacks %s: %q", tc.origin, attr, line)
			}
		}
		if strings.Contains(line, "Secure") != tc.secure {
			t.Errorf("%s: Secure attribute wrong: %q", tc.origin, line)
		}
		if strings.Contains(line, "Domain") || strings.Contains(line, "Partitioned") {
			t.Errorf("Domain or Partitioned set: %q", line)
		}
		if strings.Contains(line, "at-1") || strings.Contains(line, "rt-1") {
			t.Errorf("a token is readable in the cookie: %q", line)
		}
	}
}
