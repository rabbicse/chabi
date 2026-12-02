package jwt

import (
	"crypto"
	_ "crypto/sha256" // RS256
	_ "crypto/sha512" // RS384 and RS512
)

// Algorithm is a JWS signing algorithm (the "alg" header).
type Algorithm string

// The supported algorithms: RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or
// SHA-512. They use the same RSA keys and differ only in the hash.
const (
	RS256 Algorithm = "RS256"
	RS384 Algorithm = "RS384"
	RS512 Algorithm = "RS512"
)

// DefaultAlgorithm signs when no algorithm is chosen.
const DefaultAlgorithm = RS512

// Algorithms returns every supported algorithm.
func Algorithms() []Algorithm { return []Algorithm{RS256, RS384, RS512} }

// Supported reports whether a is one of Algorithms. Names are case-sensitive.
func (a Algorithm) Supported() bool {
	_, ok := a.hash()
	return ok
}

// hash is the only place that maps an algorithm name to cryptography, so an
// algorithm missing here can be neither signed nor verified.
func (a Algorithm) hash() (crypto.Hash, bool) {
	switch a {
	case RS256:
		return crypto.SHA256, true
	case RS384:
		return crypto.SHA384, true
	case RS512:
		return crypto.SHA512, true
	}
	return 0, false
}

// HalfHash returns the left half of the value's hash, in base64url: the at_hash
// of an access token (OpenID Connect Core section 3.1.3.6). a is the algorithm
// of the ID token, not of the access token. ok is false if a is not supported,
// and then there is nothing to compare: never treat two empty hashes as equal.
func (a Algorithm) HalfHash(value string) (hash string, ok bool) {
	h, ok := a.hash()
	if !ok {
		return "", false
	}
	sum := digest(h, value)
	return b64.EncodeToString(sum[:len(sum)/2]), true
}

// digest hashes its input. h comes from Algorithm.hash.
func digest(h crypto.Hash, input string) []byte {
	d := h.New()
	d.Write([]byte(input))
	return d.Sum(nil)
}
