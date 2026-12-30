// The ID token of a generic provider.
//
// jwt.Verify decodes the payload into the claims of Chabi's own tokens, and
// refuses a provider's token when a member of the same name has another type:
// email_verified as a string, or a single role. So the signature is checked
// here, by the rules of jwt.Verify and with the keys and algorithms of src/jwt,
// and the claims are read from the payload by their exact names.

package social

import (
	"cmp"
	"crypto"
	"crypto/rsa"
	_ "crypto/sha256" // RS256
	_ "crypto/sha512" // RS384 and RS512
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

const (
	maxSubjectLen = 255
	maxTokenAge   = 5 * time.Minute
)

// verifySignature returns the payload of a compact JWS signed by one of keys
// with a supported algorithm. It checks no claim. Its errors are jwt's.
func verifySignature(token string, keys jwt.KeyFunc) ([]byte, error) {
	// The base64 decoder skips CR and LF, even in strict mode.
	if len(token) > jwt.MaxTokenBytes || strings.ContainsAny(token, "\r\n") {
		return nil, jwt.ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, jwt.ErrMalformed
	}
	b64 := base64.RawURLEncoding.Strict()
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, jwt.ErrMalformed
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &header) != nil {
		return nil, jwt.ErrMalformed
	}
	var hash crypto.Hash
	switch jwt.Algorithm(header.Alg) {
	case jwt.RS256:
		hash = crypto.SHA256
	case jwt.RS384:
		hash = crypto.SHA384
	case jwt.RS512:
		hash = crypto.SHA512
	default:
		return nil, jwt.ErrAlgorithm
	}
	pub, ok := keys(header.Kid, jwt.Algorithm(header.Alg))
	if !ok || pub == nil {
		return nil, jwt.ErrUnknownKey
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, jwt.ErrMalformed
	}
	digest := hash.New()
	digest.Write([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, hash, digest.Sum(nil), sig) != nil {
		return nil, jwt.ErrSignature
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, jwt.ErrMalformed
	}
	return payload, nil
}

// oidcIdentity checks the claims of a payload whose signature holds. Members
// are looked up in a map, so a name that differs in case is another member.
func oidcIdentity(payload []byte, p OIDCProvider, nonce string, now time.Time) (*Identity, *Failure) {
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil {
		return nil, fail("id_token_malformed")
	}
	// text is the member as a string, or "" when it is missing or not one.
	text := func(name string) string {
		var s string
		if json.Unmarshal(claims[name], &s) != nil {
			return ""
		}
		return s
	}
	// date is a member as seconds since 1970; 0 means missing.
	date := func(name string) (int64, bool) {
		raw, ok := claims[name]
		if !ok {
			return 0, true
		}
		var n int64
		return n, json.Unmarshal(raw, &n) == nil
	}

	if p.Issuer == "" || text("iss") != p.Issuer {
		return nil, fail("id_token_issuer")
	}
	var audience jwt.Audience
	if json.Unmarshal(claims["aud"], &audience) != nil || len(audience) != 1 || audience[0] != p.ClientID {
		return nil, fail("id_token_audience")
	}
	if _, ok := claims["azp"]; ok && text("azp") != p.ClientID {
		return nil, fail("id_token_azp")
	}

	exp, expOK := date("exp")
	nbf, nbfOK := date("nbf")
	iat, iatOK := date("iat")
	switch {
	case !expOK || !nbfOK:
		return nil, fail("id_token_malformed")
	case exp == 0 || !now.Before(time.Unix(exp, 0).Add(clockSkew)):
		return nil, fail("id_token_expired")
	case nbf != 0 && now.Add(clockSkew).Before(time.Unix(nbf, 0)):
		return nil, fail("id_token_not_yet_valid")
	}
	// A fresh token. Without iat there is no way to tell.
	issued := time.Unix(iat, 0)
	if !iatOK || iat == 0 || issued.After(now.Add(clockSkew)) || issued.Before(now.Add(-maxTokenAge)) {
		return nil, fail("id_token_iat")
	}

	if nonce == "" || subtle.ConstantTimeCompare([]byte(text("nonce")), []byte(nonce)) != 1 {
		return nil, fail("nonce_mismatch")
	}
	subject := text("sub")
	email := text(cmp.Or(p.EmailClaim, "email"))
	if subject == "" || len(subject) > maxSubjectLen || email == "" {
		return nil, fail("id_token_claims")
	}
	return &Identity{
		Subject: subject,
		Email:   email,
		Name:    text(cmp.Or(p.NameClaim, "name")),
		// Only the JSON boolean true counts; the string "true" does not.
		EmailVerified: strings.TrimSpace(string(claims[cmp.Or(p.EmailVerifiedClaim, "email_verified")])) == "true",
	}, nil
}
