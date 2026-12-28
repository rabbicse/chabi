package chabi

import (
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
// what, is decided by src/jwt; those that are not are left out. So is one with an "alg" or
// "use" that is null or empty: src/jwt would take it for a key that does not name any, and
// that is good for every algorithm. A set without usable keys is still a set, also when
// "keys" is missing or null. Anything but one JSON object, and a member of the wrong type
// other than null, is errNotAKeySet.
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

// maxTokenBytes is the longest token that is looked at.
const maxTokenBytes = 16 * 1024

// tokenRules is what an access token must satisfy.
type tokenRules struct {
	issuer               string
	audience, algorithms []string
	leeway               time.Duration
	now                  func() time.Time
}

// verifyJWS checks a token and gives its claims. key finds a signing key as keyCache.key
// does; it is not asked before the token's algorithm is known to be an accepted one, and
// its error is returned as it is, because it says nothing about the token.
func verifyJWS(ctx context.Context, token string, rules tokenRules, key func(ctx context.Context, kid, alg string) (*rsa.PublicKey, error)) (*Claims, error) {
	invalid := func(reason string) (*Claims, error) { return nil, tokenRefused(CodeInvalidToken, reason) }
	if token == "" || len(token) > maxTokenBytes {
		return invalid("size")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !isBase64URL(parts[0]) || !isBase64URL(parts[1]) || !isBase64URL(parts[2]) {
		return invalid("malformed")
	}

	validation := jwt.Validation{Issuer: rules.issuer, Now: rules.now, Leeway: rules.leeway}
	for _, alg := range rules.algorithms {
		validation.Algorithms = append(validation.Algorithms, jwt.Algorithm(alg))
	}
	var noKeyID bool
	var keyErr error
	claims, err := jwt.Verify(token, func(kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) {
		if kid == "" {
			noKeyID = true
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
	case errors.Is(err, jwt.ErrAlgorithm):
		return invalid("algorithm")
	case errors.Is(err, jwt.ErrUnknownKey):
		return invalid("unknown key")
	case errors.Is(err, jwt.ErrSignature):
		return invalid("signature")
	case errors.Is(err, jwt.ErrExpired):
		if !hasExpiry(parts[1]) {
			return invalid("exp")
		}
		return nil, tokenRefused(CodeTokenExpired, "exp")
	case errors.Is(err, jwt.ErrNotYetValid):
		return invalid("nbf")
	case errors.Is(err, jwt.ErrIssuer):
		return invalid("iss")
	case err != nil:
		return invalid("malformed")
	}

	if !slices.ContainsFunc(rules.audience, claims.Audience.Contains) {
		return invalid("aud")
	}
	if claims.Subject == "" {
		return invalid("sub")
	}
	// An ID token has the same issuer, audience and key. Only this tells them apart.
	if claims.TokenUse != jwt.UseAccess {
		return invalid("token_use")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return invalid("malformed")
	}
	return &Claims{
		Issuer: claims.Issuer, Subject: claims.Subject, Audience: claims.Audience,
		ExpiresAt: timeOf(claims.ExpiresAt), NotBefore: timeOf(claims.NotBefore), IssuedAt: timeOf(claims.IssuedAt),
		ID: claims.ID, SessionID: claims.SessionID, TenantID: claims.TenantID, ClientID: claims.ClientID, Email: claims.Email,
		Roles: claims.Roles, Permissions: claims.Permissions, Raw: payload,
	}, nil
}

// isBase64URL reports whether a part of a token is not empty and holds only characters of
// the base64url alphabet. encoding/base64 skips line breaks even when it is strict, so
// src/jwt accepts a token that has some in its signature.
func isBase64URL(part string) bool {
	for i := 0; i < len(part); i++ {
		c := part[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return part != ""
}

// hasExpiry reports whether a payload, which src/jwt has read already, has an "exp".
// jwt.ErrExpired stands for a token without one too, and that one was never good.
func hasExpiry(payload string) bool {
	var claims struct {
		ExpiresAt *int64 `json:"exp"`
	}
	text, err := base64.RawURLEncoding.DecodeString(payload)
	return err == nil && json.Unmarshal(text, &claims) == nil && claims.ExpiresAt != nil
}

// timeOf is a time claim, and the zero time for one that is not there.
func timeOf(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}
