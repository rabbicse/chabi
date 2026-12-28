package fakechabi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // RS256
	_ "crypto/sha512" // RS384 and RS512
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"

	"github.com/rabbicse/chabi/src/jwt"
)

// Key is one signing key. Like Chabi, the fake publishes it once per algorithm, each time
// under a key ID of its own: see PublishedID.
type Key struct {
	ID      string
	Private *rsa.PrivateKey
}

// PublishedID is the key ID Chabi gives a key for an algorithm
// (src/internal/security/keys.go, publishedKeyID).
func PublishedID(id, alg string) string {
	if alg == "RS256" {
		return id
	}
	return id + "-" + strings.ToLower(alg)
}

// JWKs are the entries of the key for a key set, one per algorithm.
func (k *Key) JWKs() []jwt.JWK {
	var out []jwt.JWK
	for _, alg := range jwt.Algorithms() {
		entry := jwt.PublicJWK(PublishedID(k.ID, string(alg)), &k.Private.PublicKey)
		entry.Alg = string(alg)
		out = append(out, entry)
	}
	return out
}

var (
	poolMu sync.Mutex
	pool   = map[[2]int]*rsa.PrivateKey{}
)

// RSAKey gives the nth key of a size. It is made once per test run: making one is the slow
// part of a test. The keys of different fakes are therefore the same.
func RSAKey(t testing.TB, bits, n int) *rsa.PrivateKey {
	t.Helper()
	poolMu.Lock()
	defer poolMu.Unlock()
	key := pool[[2]int{bits, n}]
	if key == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, bits); err != nil {
			t.Fatalf("fakechabi: making an RSA key: %v", err)
		}
		pool[[2]int{bits, n}] = key
	}
	return key
}

// Sign makes a token by hand, so that a test can sign what Chabi never would: a claim of
// the wrong type, a header that lies. alg names the hash (RS256, RS384 or RS512) and is
// the "alg" of the header. A member of header replaces the usual one, and nil removes it.
func Sign(key *Key, alg string, header, claims map[string]any) (string, error) {
	hash, ok := map[string]crypto.Hash{"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512}[alg]
	if !ok {
		return "", fmt.Errorf("fakechabi: cannot sign with %q", alg)
	}
	h, err := json.Marshal(merge(map[string]any{"alg": alg, "typ": "JWT", "kid": PublishedID(key.ID, alg)}, header))
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := hash.New()
	digest.Write([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, key.Private, hash, digest.Sum(nil))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// merge writes changes over base: a member that is nil is removed.
func merge(base, changes map[string]any) map[string]any {
	maps.Copy(base, changes)
	maps.DeleteFunc(base, func(_ string, v any) bool { return v == nil })
	return base
}
