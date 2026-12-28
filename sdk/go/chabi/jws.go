package chabi

import (
	"crypto/rsa"
	"encoding/json"
	"errors"

	"github.com/rabbicse/chabi/src/jwt"
)

// This file is the only one that knows src/jwt, and no exported name mentions it.

// The algorithms Chabi signs access tokens with.
const (
	RS256 = string(jwt.RS256)
	RS384 = string(jwt.RS384)
	RS512 = string(jwt.RS512)
)

// keySet gives the key that a set publishes for a key ID and an algorithm, or nil. A nil
// keySet is no set at all, which is not the same as a set without keys.
type keySet func(kid, alg string) *rsa.PublicKey

// errNotAKeySet stands for every answer that is not a key set. It does not quote it.
var errNotAKeySet = errors.New("not a key set")

// parseKeySet reads a key set in the format of RFC 7517. Which keys are usable, and for
// what, is decided by src/jwt; those that are not are left out. A set without usable keys
// is still a set, also when "keys" is missing or null. Anything but one JSON object, and
// a member of the wrong type, is errNotAKeySet.
func parseKeySet(text []byte) (keySet, error) {
	// Maps and not structs: encoding/json matches a struct's members in any letter case.
	var document map[string]json.RawMessage
	if json.Unmarshal(text, &document) != nil || document == nil {
		return nil, errNotAKeySet
	}
	var entries []map[string]json.RawMessage
	if raw, found := document["keys"]; found && json.Unmarshal(raw, &entries) != nil {
		return nil, errNotAKeySet
	}
	var set jwt.JWKS
	for _, entry := range entries {
		var k jwt.JWK
		for name, member := range map[string]*string{"kty": &k.Kty, "use": &k.Use, "alg": &k.Alg, "kid": &k.Kid, "n": &k.N, "e": &k.E} {
			if raw, found := entry[name]; found && json.Unmarshal(raw, member) != nil {
				return nil, errNotAKeySet
			}
		}
		if k.Kid != "" { // a token must name its key
			set.Keys = append(set.Keys, k)
		}
	}
	find := set.KeyFunc()
	return func(kid, alg string) *rsa.PublicKey {
		// KeyFunc leaves this to jwt.Verify: it gives a key that names no algorithm for any.
		if !jwt.Algorithm(alg).Supported() {
			return nil
		}
		key, _ := find(kid, jwt.Algorithm(alg))
		return key
	}, nil
}
