package jwt

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifySignature(t *testing.T) {
	// Expired and from nobody in particular: no claim is looked at.
	good, err := Signer{Key: testKey, KeyID: "k1", Algorithm: RS256}.Sign(Claims{Issuer: "i", ExpiresAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := VerifySignature(good, keys)
	if err != nil || !strings.Contains(string(payload), `"iss":"i"`) {
		t.Fatalf("payload %q, error %v", payload, err)
	}
	if _, err := VerifySignature(good, keys, RS256); err != nil {
		t.Fatalf("RS256 allowed: %v", err)
	}
	if payload, err := VerifySignature(good, keys, RS512); !errors.Is(err, ErrAlgorithm) || payload != nil {
		t.Fatalf("RS512 only: %v", err)
	}
}

// VerifySignature refuses what Verify does, for the same reason.
func TestVerifySignatureAgreesWithVerify(t *testing.T) {
	good := sign(t, valid())
	parts := strings.Split(good, ".")
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	join := func(h, p, s string) string { return h + "." + p + "." + s }
	for name, tc := range map[string]struct {
		token string
		want  error
	}{
		"good":           {good, nil},
		"empty":          {"", ErrMalformed},
		"two parts":      {parts[0] + "." + parts[1], ErrMalformed},
		"four parts":     {good + ".x", ErrMalformed},
		"no signature":   {join(parts[0], parts[1], ""), ErrMalformed},
		"newline":        {good + "\n", ErrMalformed},
		"return":         {parts[0] + "\r." + parts[1] + "." + parts[2], ErrMalformed},
		"padded":         {good + "=", ErrMalformed},
		"header base64":  {join("!", parts[1], parts[2]), ErrMalformed},
		"header json":    {join(enc("x"), parts[1], parts[2]), ErrMalformed},
		"typ a number":   {join(enc(`{"alg":"RS512","kid":"k1","typ":7}`), parts[1], parts[2]), ErrMalformed},
		"none":           {join(enc(`{"alg":"none","kid":"k1"}`), parts[1], parts[2]), ErrAlgorithm},
		"HS256":          {join(enc(`{"alg":"HS256","kid":"k1"}`), parts[1], parts[2]), ErrAlgorithm},
		"another alg":    {join(enc(`{"alg":"RS256","kid":"k1"}`), parts[1], parts[2]), ErrSignature},
		"unknown key":    {join(enc(`{"alg":"RS512","kid":"x"}`), parts[1], parts[2]), ErrUnknownKey},
		"other payload":  {join(parts[0], enc(`{"iss":"other"}`), parts[2]), ErrSignature},
		"payload base64": {join(parts[0], "!", parts[2]), ErrSignature},
		"signature":      {join(parts[0], parts[1], enc("x")), ErrSignature},
		"too long":       {join(parts[0], parts[1]+strings.Repeat("A", MaxTokenBytes), parts[2]), ErrMalformed},
	} {
		payload, got := VerifySignature(tc.token, keys)
		if !errors.Is(got, tc.want) || (got == nil) != (payload != nil) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
		_, verify := Verify(tc.token, keys, Validation{Now: func() time.Time { return now }})
		if !errors.Is(verify, tc.want) {
			t.Errorf("%s: Verify says %v, want %v", name, verify, tc.want)
		}
	}
}

// RFC 7515 section 4.1.11: a crit member names extensions that must be
// understood, and none is.
func TestCriticalHeaderIsRefused(t *testing.T) {
	for _, crit := range []any{[]string{"exp"}, []string{}, "b64", nil} {
		token := forge(map[string]any{"alg": "RS256", "kid": "k1", "crit": crit}, valid(), rs256(testKey))
		if _, err := VerifySignature(token, keys); !errors.Is(err, ErrMalformed) {
			t.Errorf("crit %#v: VerifySignature error %v", crit, err)
		}
		if _, err := Verify(token, keys, check()); !errors.Is(err, ErrMalformed) {
			t.Errorf("crit %#v: Verify error %v", crit, err)
		}
	}
	// The same token without it is good.
	token := forge(map[string]any{"alg": "RS256", "kid": "k1"}, valid(), rs256(testKey))
	if _, err := Verify(token, keys, check()); err != nil {
		t.Fatal(err)
	}
}
