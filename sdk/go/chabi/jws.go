package chabi

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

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
// what, is decided by src/jwt; those that are not are left out.
//
// A key with an "alg" verifies that algorithm only. One without the member verifies all
// three, as RFC 7517 leaves it optional; Chabi always publishes it, and only who holds the
// private key can make use of that. One whose "alg" or "use" is null or empty is left out:
// it is a mistake in the set, and src/jwt would take it for a member that is not there.
//
// A set without usable keys is still a set, also when "keys" is missing or null. Anything
// but one JSON object, and a member of the wrong type other than null, is errNotAKeySet.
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
		_, namesAlg := entry["alg"]
		_, namesUse := entry["use"]
		if namesAlg && k.Alg == "" || namesUse && k.Use == "" {
			continue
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

const (
	// maxTokenBytes is the longest token that is looked at.
	maxTokenBytes = 16 * 1024
	// minSignatureBytes is the length of a signature by the shortest key, of 2048 bits,
	// that src/jwt takes from a key set.
	minSignatureBytes = 2048 / 8
)

// tokenRules is what an access token must satisfy.
type tokenRules struct {
	issuer               string
	audience, algorithms []string
	leeway               time.Duration
	now                  func() time.Time
}

// verifyJWS checks a token and gives its claims. key finds a signing key as keyCache.key
// does; it is not asked before the token's algorithm is known to be an accepted one, and
// its error is returned as it is, because it says nothing about the token. Neither is it
// asked for a token whose claims cannot be read or whose signature cannot be one, so an
// outage does not hide that.
//
// CodeTokenExpired is for a token that was good: everything else is checked before the
// time it ends. The claims' names are read by encoding/json, as src/jwt does, in any
// letter case; what Chabi signs has each name once.
func verifyJWS(ctx context.Context, token string, rules tokenRules, key func(ctx context.Context, kid, alg string) (*rsa.PublicKey, error)) (*Claims, error) {
	invalid := func(reason string) (*Claims, error) { return nil, tokenRefused(CodeInvalidToken, reason) }
	if token == "" || len(token) > maxTokenBytes {
		return invalid("size")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return invalid("malformed")
	}
	var decoded [3][]byte
	for i, part := range parts {
		var ok bool
		if decoded[i], ok = decodePart(part); !ok {
			return invalid("malformed")
		}
	}
	payload, signature := decoded[1], decoded[2]

	validation := jwt.Validation{Now: rules.now, Leeway: rules.leeway}
	for _, alg := range rules.algorithms {
		validation.Algorithms = append(validation.Algorithms, jwt.Algorithm(alg))
	}
	// src/jwt gives no claims with an error, and reads them only once it has a key, so they
	// are read here. Nothing is to be made of them before the signature is known to be good.
	var claims struct {
		jwt.Claims
		// ExpiresAt tells a token without an end, which was never good, from one that ended.
		ExpiresAt *int64 `json:"exp"`
		// Confirmation tells a cnf of null, which src/jwt takes for none, from none.
		Confirmation json.RawMessage `json:"cnf"`
	}
	var fields map[string]any
	var noKeyID, badClaims, tooShort bool
	var keyErr error
	_, err := jwt.Verify(token, func(kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) {
		if kid == "" {
			noKeyID = true
			return nil, false
		}
		// encoding/json takes null for an object.
		if !bytes.HasPrefix(bytes.TrimSpace(payload), []byte("{")) || json.Unmarshal(payload, &claims) != nil {
			badClaims = true
			return nil, false
		}
		var ok bool
		if fields, ok = fieldValues(claims.Fields); !ok {
			badClaims = true
			return nil, false
		}
		if len(signature) < minSignatureBytes {
			tooShort = true
			return nil, false
		}
		var found *rsa.PublicKey
		found, keyErr = key(ctx, kid, string(alg))
		return found, keyErr == nil && found != nil
	}, validation)
	switch {
	case keyErr != nil:
		return nil, keyErr
	case noKeyID:
		return invalid("kid")
	case badClaims:
		return invalid("malformed")
	case errors.Is(err, jwt.ErrAlgorithm):
		return invalid("algorithm")
	case tooShort, errors.Is(err, jwt.ErrSignature):
		return invalid("signature")
	case errors.Is(err, jwt.ErrUnknownKey):
		return invalid("unknown key")
	case err != nil && !errors.Is(err, jwt.ErrExpired) && !errors.Is(err, jwt.ErrNotYetValid):
		return invalid("malformed")
	}

	// The signature is good and the claims have the right types; what is left of err is
	// about the time.
	switch {
	case claims.Issuer != rules.issuer:
		return invalid("iss")
	case !slices.ContainsFunc(rules.audience, claims.Audience.Contains):
		return invalid("aud")
	case claims.Subject == "":
		return invalid("sub")
	case claims.TokenUse != jwt.UseAccess:
		// An ID token has the same issuer, audience and key. Only this tells them apart.
		return invalid("token_use")
	case claims.Confirmation != nil:
		// It is bound to a client's key, and the proof that must come with it is not
		// checked here. One that names no key is no bearer token either.
		return invalid("cnf")
	case claims.ExpiresAt == nil:
		return invalid("exp")
	case errors.Is(err, jwt.ErrNotYetValid), claims.NotBefore != 0 && rules.now().Add(rules.leeway).Before(time.Unix(claims.NotBefore, 0)):
		// src/jwt looks at the end first, and says nothing of the beginning then.
		return invalid("nbf")
	case err != nil:
		return nil, tokenRefused(CodeTokenExpired, "exp")
	}
	return &Claims{
		Issuer: claims.Issuer, Subject: claims.Subject, Audience: claims.Audience,
		ExpiresAt: timeOf(*claims.ExpiresAt), NotBefore: timeOf(claims.NotBefore), IssuedAt: timeOf(claims.IssuedAt),
		ID: claims.ID, SessionID: claims.SessionID, TenantID: claims.TenantID, ClientID: claims.ClientID, Email: claims.Email,
		Roles: claims.Roles, Permissions: claims.Permissions, Fields: fields, Raw: payload,
	}, nil
}

// decodePart decodes a part of a token. It must not be empty, and must be written as an
// encoder writes it.
func decodePart(part string) ([]byte, bool) {
	// encoding/base64 skips line breaks even when it is strict, and so does src/jwt.
	for i := 0; i < len(part); i++ {
		c := part[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, false
		}
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
	return decoded, err == nil && part != ""
}

// timeOf is a time claim, and the zero time for one that is not there.
func timeOf(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}
