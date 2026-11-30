package guard

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/jwt"
)

// publish adds a key for one algorithm and returns its signer.
func (f *fakeChabi) publish(t *testing.T, kid string, alg jwt.Algorithm) jwt.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jwt.PublicJWK(kid, &k.PublicKey)
	jwk.Alg = string(alg)
	set := jwt.JWKS{Keys: append(append([]jwt.JWK{}, f.set.Load().Keys...), jwk)}
	f.set.Store(&set)
	return jwt.Signer{Key: k, KeyID: kid, Algorithm: alg}
}

func TestGuardAcceptsWhicheverAlgorithmChabiUses(t *testing.T) {
	f := newFakeChabi(t)
	signers := map[jwt.Algorithm]jwt.Signer{}
	for _, alg := range jwt.Algorithms() {
		signers[alg] = f.publish(t, "key-"+string(alg), alg)
	}
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	for alg, s := range signers {
		if _, err := g.Verify(t.Context(), f.token(t, s, nil)); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
	// The right key under the wrong algorithm is refused.
	s := signers[jwt.RS512]
	s.Algorithm = jwt.RS256
	if _, err := g.Verify(t.Context(), f.token(t, s, nil)); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Errorf("RS512 key used for RS256: got %v, want ErrUnknownKey", err)
	}
}

func TestGuardCanPinAlgorithms(t *testing.T) {
	f := newFakeChabi(t)
	old, current := f.publish(t, "old", jwt.RS256), f.publish(t, "current", jwt.RS512)
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1", Algorithms: []jwt.Algorithm{jwt.RS512}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Verify(t.Context(), f.token(t, current, nil)); err != nil {
		t.Errorf("RS512: %v", err)
	}
	if _, err := g.Verify(t.Context(), f.token(t, old, nil)); !errors.Is(err, jwt.ErrAlgorithm) {
		t.Errorf("RS256: got %v, want ErrAlgorithm", err)
	}

	for _, bad := range []jwt.Algorithm{"none", "HS256", "rs512", ""} {
		_, err := New(Config{Issuer: f.srv.URL, Audience: "app-1", Algorithms: []jwt.Algorithm{jwt.RS512, bad}})
		if err == nil || !strings.Contains(err.Error(), "Algorithms") {
			t.Errorf("%q: got %v, want an error about Algorithms", bad, err)
		}
	}
}
