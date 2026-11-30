package security

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testClaims() jwt.Claims {
	return jwt.Claims{Subject: "u", ExpiresAt: time.Now().Add(time.Hour).Unix()}
}

// RS256 keeps the plain key ID, so tokens issued before the algorithm became
// configurable, and JWKS copies cached by other services, stay valid.
func TestKeyRingPublishesOneKeyIDPerAlgorithm(t *testing.T) {
	ring, err := NewKeyRing(&Key{ID: "b", Private: newRSAKey(t)}, &Key{ID: "a", Private: newRSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range ring.JWKS().Keys {
		got = append(got, k.Kid+" "+k.Alg)
	}
	want := []string{"a RS256", "a-rs384 RS384", "a-rs512 RS512", "b RS256", "b-rs384 RS384", "b-rs512 RS512"}
	if !slices.Equal(got, want) {
		t.Fatalf("published %v, want %v", got, want)
	}
	for alg, kid := range map[jwt.Algorithm]string{jwt.RS256: "b", jwt.RS384: "b-rs384", jwt.RS512: "b-rs512"} {
		s := ring.Signer(alg)
		if s.KeyID != kid || s.Algorithm != alg {
			t.Errorf("%s: signer uses key ID %q and %q", alg, s.KeyID, s.Algorithm)
		}
	}
}

func TestKeyRingBindsEachKeyIDToItsAlgorithm(t *testing.T) {
	ring, err := NewKeyRing(&Key{ID: "k", Private: newRSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	for name, resolve := range map[string]jwt.KeyFunc{"key ring": ring.PublicKey, "JWKS": ring.JWKS().KeyFunc()} {
		for _, alg := range jwt.Algorithms() {
			good := ring.Signer(alg)
			tok, err := good.Sign(testClaims())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := jwt.Verify(tok, resolve, jwt.Validation{}); err != nil {
				t.Errorf("%s, %s: %v", name, alg, err)
			}
			for _, other := range jwt.Algorithms() {
				if other == alg {
					continue
				}
				mixed := jwt.Signer{Key: good.Key, KeyID: good.KeyID, Algorithm: other}
				tok, _ := mixed.Sign(testClaims())
				if _, err := jwt.Verify(tok, resolve, jwt.Validation{}); !errors.Is(err, jwt.ErrUnknownKey) {
					t.Errorf("%s: %s token under the %s key ID: got %v, want ErrUnknownKey", name, other, alg, err)
				}
			}
		}
	}
}

// A file name that equals another key's published ID would make that ID
// ambiguous, so it is an error rather than a silent choice.
func TestKeyRingRejectsAmbiguousKeyIDs(t *testing.T) {
	for _, id := range []string{"k", "k-rs384", "k-rs512"} {
		if _, err := NewKeyRing(&Key{ID: "k", Private: newRSAKey(t)}, &Key{ID: id, Private: newRSAKey(t)}); err == nil {
			t.Errorf("accepted key IDs %q and %q together", "k", id)
		}
	}
}
