package jwt

import (
	"crypto/rsa"
	"encoding/json"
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

// Field values are in the token as they are, and count towards its length.
func TestFieldsRoundTripAndCount(t *testing.T) {
	signer := Signer{Key: testKey, KeyID: "k1"}
	c := valid()
	c.Fields = map[string]json.RawMessage{"badge": json.RawMessage(`9007199254740991`), "remote": json.RawMessage(`false`),
		"team": json.RawMessage(`"R&D <b>"`), "sub": json.RawMessage(`"someone else"`)}
	got, err := Verify(sign(t, c), keys, check())
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != c.Subject || len(got.Fields) != len(c.Fields) {
		t.Fatalf("got %+v", got)
	}
	for name, want := range c.Fields {
		if string(got.Fields[name]) != string(want) {
			t.Errorf("%s = %s, want %s", name, got.Fields[name], want)
		}
	}

	c.Fields = nil
	payload, err := VerifySignature(sign(t, c), keys)
	if err != nil || strings.Contains(string(payload), "fields") {
		t.Fatalf("a token without fields: %s, %v", payload, err)
	}

	// Each byte of a value is one byte of the token, also < > and &.
	fill := func(n int) Claims {
		c := valid()
		c.Fields = map[string]json.RawMessage{"note": json.RawMessage(`"` + strings.Repeat("<", n) + `"`)}
		return c
	}
	if err := signer.Check(fill(11000)); err != nil {
		t.Fatalf("11000 bytes: %v", err)
	}
	if err := signer.Check(fill(MaxTokenBytes * 3 / 4)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a value as long as a token: %v, want ErrTooLarge", err)
	}
}
