package social

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// verifySignature must accept and refuse what jwt.Verify does, for the same
// reason.
func TestVerifySignatureAgreesWithJWTVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := jwt.JWKS{Keys: []jwt.JWK{jwt.PublicJWK("k", &key.PublicKey)}}.KeyFunc()
	now := time.Unix(1_800_000_000, 0)
	good, err := jwt.Signer{Key: key, KeyID: "k"}.Sign(jwt.Claims{Issuer: "i", ExpiresAt: now.Unix() + 60})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	join := func(h, p, s string) string { return h + "." + p + "." + s }
	for name, token := range map[string]string{
		"good":           good,
		"empty":          "",
		"two parts":      parts[0] + "." + parts[1],
		"four parts":     good + ".x",
		"no signature":   join(parts[0], parts[1], ""),
		"newline":        good + "\n",
		"return":         parts[0] + "\r." + parts[1] + "." + parts[2],
		"padded":         good + "=",
		"header base64":  join("!", parts[1], parts[2]),
		"header json":    join(enc("x"), parts[1], parts[2]),
		"none":           join(enc(`{"alg":"none","kid":"k"}`), parts[1], parts[2]),
		"HS256":          join(enc(`{"alg":"HS256","kid":"k"}`), parts[1], parts[2]),
		"another alg":    join(enc(`{"alg":"RS256","kid":"k"}`), parts[1], parts[2]),
		"unknown key":    join(enc(`{"alg":"RS512","kid":"x"}`), parts[1], parts[2]),
		"other payload":  join(parts[0], enc(`{"iss":"other"}`), parts[2]),
		"payload base64": join(parts[0], "!", parts[2]),
		"signature":      join(parts[0], parts[1], enc("x")),
		"too long":       join(parts[0], parts[1]+strings.Repeat("A", jwt.MaxTokenBytes), parts[2]),
	} {
		_, want := jwt.Verify(token, keys, jwt.Validation{Now: func() time.Time { return now }})
		payload, got := verifySignature(token, keys)
		if !errors.Is(got, want) || (got == nil) != (payload != nil) {
			t.Errorf("%s: got %v, jwt.Verify says %v", name, got, want)
		}
		if (name == "good") != (got == nil) {
			t.Errorf("%s: error %v", name, got)
		}
	}
}
