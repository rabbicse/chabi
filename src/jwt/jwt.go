// Package jwt is a deliberately small JSON Web Token implementation built on
// the Go standard library.
//
// It supports exactly what Chabi issues: compact JWS with RSASSA-PKCS1-v1_5
// and SHA-256, SHA-384 or SHA-512 (RS256, RS384 and RS512, the default).
// DPoP proofs, and only those, are verified with ES256 by VerifyDPoP. For
// tokens, "none", HMAC and every other algorithm are rejected outright, which
// removes the algorithm-confusion class of attacks by construction. A key
// published for one algorithm never verifies another.
package jwt

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// MaxTokenBytes bounds the size of a token: Sign makes no longer one and
// Verify looks at none.
const MaxTokenBytes = 16 * 1024

var (
	ErrMalformed   = errors.New("jwt: malformed token")
	ErrAlgorithm   = errors.New("jwt: unsupported algorithm")
	ErrUnknownKey  = errors.New("jwt: unknown signing key")
	ErrSignature   = errors.New("jwt: invalid signature")
	ErrExpired     = errors.New("jwt: token expired")
	ErrNotYetValid = errors.New("jwt: token not yet valid")
	ErrIssuer      = errors.New("jwt: unexpected issuer")
	ErrAudience    = errors.New("jwt: unexpected audience")
	ErrTooLarge    = errors.New("jwt: token would be larger than MaxTokenBytes")
)

// Audience is the "aud" claim, which RFC 7519 allows to be a string or an array.
type Audience []string

func (a Audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func (a *Audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = Audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// Contains reports whether aud is one of the audiences.
func (a Audience) Contains(aud string) bool {
	for _, v := range a {
		if v == aud {
			return true
		}
	}
	return false
}

// Claims is the claim set of a Chabi access token.
type Claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  Audience `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	NotBefore int64    `json:"nbf,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	ID        string   `json:"jti,omitempty"`

	SessionID   string   `json:"sid,omitempty"`
	TenantID    string   `json:"tid,omitempty"`
	ClientID    string   `json:"client_id,omitempty"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// Fields are the values of the user fields that the application lists, by
	// name, in a user's access token. They are data and grant nothing.
	Fields map[string]json.RawMessage `json:"fields,omitempty"`
	// Scope is set on a client-credentials token that carries permissions:
	// the names in Permissions, joined with spaces.
	Scope string `json:"scope,omitempty"`
	// Confirmation binds a sender-constrained token to a client's key. Verify
	// does not check it: whoever accepts the token must ask for a DPoP proof
	// made with that key.
	Confirmation *Confirmation `json:"cnf,omitempty"`

	// TokenUse is "access" for access tokens and "id" for OpenID Connect ID
	// tokens. Both are signed by the same keys for the same audience, so an
	// API must check this to avoid accepting an ID token as an access token.
	TokenUse      string `json:"token_use,omitempty"`
	Name          string `json:"name,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	Nonce         string `json:"nonce,omitempty"`
	AuthTime      int64  `json:"auth_time,omitempty"`
	// AMR lists how the user signed in, as the values Chabi puts in amr:
	// "pwd", "otp", "user" and "mfa". It is left out when empty.
	AMR []string `json:"amr,omitempty"`
	// AccessTokenHash ties an ID token to the access token issued with it. It
	// is the access token's HalfHash, using the ID token's algorithm.
	AccessTokenHash string `json:"at_hash,omitempty"`
}

// Token uses carried in the token_use claim.
const (
	UseAccess = "access"
	UseID     = "id"
)

// IsIDToken reports whether the claims belong to an OpenID Connect ID token.
func (c *Claims) IsIDToken() bool { return c.TokenUse == UseID }

// IsMachine reports whether the claims belong to a client-credentials token:
// an access token with no session whose subject, client and only audience are
// the same application.
func (c *Claims) IsMachine() bool {
	return c.TokenUse == UseAccess && c.SessionID == "" && c.Subject != "" && c.Subject == c.ClientID &&
		len(c.Audience) == 1 && c.Audience[0] == c.ClientID
}

// HasPermission reports whether the token carries the permission.
func (c *Claims) HasPermission(p string) bool { return contains(c.Permissions, p) }

// HasRole reports whether the token carries the role.
func (c *Claims) HasRole(r string) bool { return contains(c.Roles, r) }

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid"`
}

// Signer signs tokens with one RSA key and one algorithm.
type Signer struct {
	Key   *rsa.PrivateKey
	KeyID string
	// Algorithm defaults to DefaultAlgorithm (RS512). The key must be
	// published for the same algorithm; see PublicJWK.
	Algorithm Algorithm
}

var b64 = base64.RawURLEncoding

// Sign returns the compact serialization of the claims. It returns
// ErrTooLarge for claims whose token Verify would refuse as too long.
func (s Signer) Sign(c Claims) (string, error) {
	input, hash, err := s.signingInput(c)
	if err != nil {
		return "", err
	}
	sig, err := rsa.SignPKCS1v15(nil, s.Key, hash, digest(hash, input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// Check returns the error Sign would give for the claims, without signing
// them. A caller can use it to refuse claims before it changes anything.
func (s Signer) Check(c Claims) error {
	_, _, err := s.signingInput(c)
	return err
}

// signingInput returns the header and payload of the token, joined, and the
// hash to sign them with, once the whole token is known to fit.
func (s Signer) signingInput(c Claims) (string, crypto.Hash, error) {
	if s.Key == nil || s.KeyID == "" {
		return "", 0, errors.New("jwt: signer needs a key and key id")
	}
	alg := s.Algorithm
	if alg == "" {
		alg = DefaultAlgorithm
	}
	hash, ok := alg.hash()
	if !ok {
		return "", 0, ErrAlgorithm
	}
	h, err := json.Marshal(header{Alg: string(alg), Typ: "JWT", Kid: s.KeyID})
	if err != nil {
		return "", 0, err
	}
	p, err := marshalClaims(c)
	if err != nil {
		return "", 0, err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	// An RSA signature is exactly as long as the key's modulus.
	if len(input)+1+b64.EncodedLen(s.Key.Size()) > MaxTokenBytes {
		return "", 0, ErrTooLarge
	}
	return input, hash, nil
}

// marshalClaims writes <, > and & as they are. json.Marshal makes six bytes of
// each, for HTML, which the base64url of a token never is: a field full of them
// would make a token too large that has room for it.
func marshalClaims(c Claims) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// KeyFunc resolves a key ID to the public key that may verify alg. It must
// return false when the key is bound to a different algorithm. Verify only
// calls it with a supported algorithm that its Validation allows.
type KeyFunc func(kid string, alg Algorithm) (*rsa.PublicKey, bool)

// Validation describes what a token must satisfy beyond a valid signature.
// Empty Issuer or Audience skips that check; expiry is always enforced.
type Validation struct {
	Issuer   string
	Audience string
	Now      func() time.Time
	Leeway   time.Duration
	// Algorithms limits which algorithms are accepted. Empty accepts every
	// supported one, so a verifier keeps working when the issuer moves from
	// one to another. Listing an unsupported algorithm does not enable it.
	Algorithms []Algorithm
}

func (v Validation) allows(alg Algorithm) bool {
	if len(v.Algorithms) == 0 {
		return true
	}
	for _, a := range v.Algorithms {
		if a == alg {
			return true
		}
	}
	return false
}

// VerifySignature checks only the signature and returns the payload. It checks
// no claim: not expiry, issuer or audience. No algs accepts every supported
// algorithm; listing an unsupported one does not enable it.
func VerifySignature(token string, keys KeyFunc, algs ...Algorithm) ([]byte, error) {
	// Go's base64 decoder skips CR and LF, even in strict mode: refuse them,
	// so that a signed token has only one accepted text.
	if len(token) > MaxTokenBytes || strings.ContainsAny(token, "\r\n") {
		return nil, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrMalformed
	}
	hb, err := b64.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	var h struct {
		header
		// No extension is understood, so a token that names critical ones is
		// refused (RFC 7515 section 4.1.11).
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Crit != nil {
		return nil, ErrMalformed
	}
	alg := Algorithm(h.Alg)
	hash, ok := alg.hash()
	if !ok || !(Validation{Algorithms: algs}).allows(alg) {
		return nil, ErrAlgorithm
	}
	pub, ok := keys(h.Kid, alg)
	if !ok || pub == nil {
		return nil, ErrUnknownKey
	}
	sig, err := b64.Strict().DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}
	if err := rsa.VerifyPKCS1v15(pub, hash, digest(hash, parts[0]+"."+parts[1]), sig); err != nil {
		return nil, ErrSignature
	}
	pb, err := b64.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	return pb, nil
}

// Verify checks the signature first and only then trusts and validates the claims.
func Verify(token string, keys KeyFunc, v Validation) (*Claims, error) {
	pb, err := VerifySignature(token, keys, v.Algorithms...)
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, ErrMalformed
	}

	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	if c.ExpiresAt == 0 || !now.Before(time.Unix(c.ExpiresAt, 0).Add(v.Leeway)) {
		return nil, ErrExpired
	}
	if c.NotBefore != 0 && now.Add(v.Leeway).Before(time.Unix(c.NotBefore, 0)) {
		return nil, ErrNotYetValid
	}
	if v.Issuer != "" && c.Issuer != v.Issuer {
		return nil, ErrIssuer
	}
	if v.Audience != "" && !c.Audience.Contains(v.Audience) {
		return nil, ErrAudience
	}
	return &c, nil
}
