package jwt

import (
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"
)

// Sign makes exactly the tokens Verify will look at: up to MaxTokenBytes.
func TestSignRefusesWhatVerifyWould(t *testing.T) {
	signer := Signer{Key: testKey, KeyID: "k1"}
	claims := func(n int) Claims {
		return Claims{Subject: strings.Repeat("s", n), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	}
	keys := KeyFunc(func(string, Algorithm) (*rsa.PublicKey, bool) { return &testKey.PublicKey, true })
	longest, refused := 0, false
	for n := 11000; n < 12500; n++ {
		token, err := signer.Sign(claims(n))
		if cerr := signer.Check(claims(n)); !errors.Is(cerr, err) {
			t.Fatalf("%d: Check says %v, Sign %v", n, cerr, err)
		}
		if errors.Is(err, ErrTooLarge) {
			refused = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		longest = len(token)
		if _, err := Verify(token, keys, Validation{}); err != nil {
			t.Fatalf("a token of %d bytes: %v", len(token), err)
		}
	}
	// One more byte of claims adds at most two characters.
	if !refused || longest < MaxTokenBytes-1 || longest > MaxTokenBytes {
		t.Fatalf("refused %v, longest token %d", refused, longest)
	}
}
