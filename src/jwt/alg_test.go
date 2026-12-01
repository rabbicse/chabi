package jwt

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// headerOf decodes a token's header without verifying anything.
func headerOf(t *testing.T, token string) header {
	t.Helper()
	raw, err := b64.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDefaultAlgorithmIsRS512(t *testing.T) {
	tok := sign(t, valid())
	if h := headerOf(t, tok); h.Alg != "RS512" {
		t.Fatalf("signed with %q, want RS512", h.Alg)
	}
	if jwk := PublicJWK("k1", &testKey.PublicKey); jwk.Alg != "RS512" {
		t.Fatalf("published for %q, want RS512", jwk.Alg)
	}
	if _, err := Verify(tok, keys, check()); err != nil {
		t.Fatal(err)
	}
}

func TestEachAlgorithmRoundTrips(t *testing.T) {
	for _, alg := range []Algorithm{RS256, RS384, RS512} {
		t.Run(string(alg), func(t *testing.T) {
			tok, err := Signer{Key: testKey, KeyID: "k1", Algorithm: alg}.Sign(valid())
			if err != nil {
				t.Fatal(err)
			}
			if h := headerOf(t, tok); h.Alg != string(alg) {
				t.Fatalf("header says %q", h.Alg)
			}
			if _, err := Verify(tok, keys, check()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHalfHash(t *testing.T) {
	// The RS256 value is the example in OpenID Connect Core, appendix A.
	const token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
	if got, ok := RS256.HalfHash(token); !ok || got != "77QmUPtjPfzWtF2AnpK9RQ" {
		t.Errorf("RS256: got %q, %v", got, ok)
	}
	for alg, size := range map[Algorithm]int{RS256: 16, RS384: 24, RS512: 32} {
		got, ok := alg.HalfHash(token)
		if raw, err := b64.DecodeString(got); !ok || err != nil || len(raw) != size {
			t.Errorf("%s: got %q, %v (%d bytes, want %d)", alg, got, ok, len(raw), size)
		}
	}
	for _, alg := range []Algorithm{"", "none", "HS256", "rs256"} {
		if got, ok := alg.HalfHash(token); ok || got != "" {
			t.Errorf("%q: got %q, %v", alg, got, ok)
		}
	}
}

func TestSignerRefusesUnsupportedAlgorithms(t *testing.T) {
	for _, alg := range []Algorithm{"none", "HS256", "HS512", "PS512", "ES256", "rs512"} {
		if tok, err := (Signer{Key: testKey, KeyID: "k1", Algorithm: alg}).Sign(valid()); !errors.Is(err, ErrAlgorithm) || tok != "" {
			t.Errorf("%s: token %q, error %v", alg, tok, err)
		}
	}
}

// Changing only the header must never let a signature made with one hash
// pass as another, whichever pair is involved.
func TestVerifyRejectsARelabelledAlgorithm(t *testing.T) {
	for _, from := range Algorithms() {
		tok, err := Signer{Key: testKey, KeyID: "k1", Algorithm: from}.Sign(valid())
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(tok, ".")
		for _, to := range Algorithms() {
			if to == from {
				continue
			}
			h, _ := json.Marshal(header{Alg: string(to), Typ: "JWT", Kid: "k1"})
			if _, err := Verify(b64.EncodeToString(h)+"."+parts[1]+"."+parts[2], keys, check()); !errors.Is(err, ErrSignature) {
				t.Errorf("%s relabelled %s: %v", from, to, err)
			}
		}
	}
}

func TestValidationLimitsAlgorithms(t *testing.T) {
	v := check()
	v.Algorithms = []Algorithm{RS512}
	for _, alg := range Algorithms() {
		tok, _ := Signer{Key: testKey, KeyID: "k1", Algorithm: alg}.Sign(valid())
		_, err := Verify(tok, keys, v)
		if alg == RS512 && err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		if alg != RS512 && !errors.Is(err, ErrAlgorithm) {
			t.Errorf("%s: got %v, want ErrAlgorithm", alg, err)
		}
	}
	// Listing an algorithm this package does not implement never enables it.
	v.Algorithms = []Algorithm{"none", "HS256"}
	for _, alg := range []string{"none", "HS256"} {
		tok := forge(map[string]any{"alg": alg, "kid": "k1"}, valid(), func(string) []byte { return []byte("x") })
		if _, err := Verify(tok, keys, v); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("%s: got %v, want ErrAlgorithm", alg, err)
		}
	}
}

// A key published for one algorithm must not verify another, even when the
// same RSA key really did make the signature (RFC 8725 section 3.1).
func TestJWKSBindsEachKeyToItsAlgorithm(t *testing.T) {
	jwk := PublicJWK("k1", &testKey.PublicKey)
	for _, published := range Algorithms() {
		jwk.Alg = string(published)
		resolve := JWKS{Keys: []JWK{jwk}}.KeyFunc()
		for _, alg := range Algorithms() {
			tok, _ := Signer{Key: testKey, KeyID: "k1", Algorithm: alg}.Sign(valid())
			_, err := Verify(tok, resolve, check())
			if alg == published && err != nil {
				t.Errorf("published %s, signed %s: %v", published, alg, err)
			}
			if alg != published && !errors.Is(err, ErrUnknownKey) {
				t.Errorf("published %s, signed %s: got %v, want ErrUnknownKey", published, alg, err)
			}
		}
	}
	// "alg" is optional in a JWK. Without it the key serves any supported algorithm.
	jwk.Alg = ""
	if _, err := Verify(sign(t, valid()), JWKS{Keys: []JWK{jwk}}.KeyFunc(), check()); err != nil {
		t.Errorf("key without alg: %v", err)
	}
	// A key published for an algorithm outside this package is never used.
	jwk.Alg = "PS512"
	if _, err := Verify(sign(t, valid()), JWKS{Keys: []JWK{jwk}}.KeyFunc(), check()); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("PS512 key: got %v, want ErrUnknownKey", err)
	}
}
