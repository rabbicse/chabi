package jwt

// DPoP proofs (RFC 9449). They are the only thing this package verifies with
// ES256: a client signs them with its own key, so nothing here shares a code
// path with Verify, which checks the tokens Chabi signs with RSA.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DPoPType is the "typ" header of a DPoP proof.
	DPoPType = "dpop+jwt"
	// DPoPAlgorithm is the only algorithm a proof may be signed with. It is
	// not an Algorithm: Chabi never signs its own tokens with it.
	DPoPAlgorithm = "ES256"
	// MaxDPoPBytes bounds the size of a proof VerifyDPoP will look at.
	MaxDPoPBytes = 4096
)

const (
	maxDPoPID         = 128
	defaultDPoPMaxAge = 60 * time.Second
	defaultDPoPLeeway = 10 * time.Second
	// maxNumericDate is far beyond any real date and converts exactly.
	maxNumericDate = 1 << 53
	// p256Size is the length of a coordinate, and of each half of a signature.
	p256Size = 32
)

// Each error of VerifyDPoP is one of these.
var (
	ErrDPoPMalformed = errors.New("jwt: malformed DPoP proof")
	ErrDPoPAlgorithm = errors.New("jwt: unsupported DPoP proof type or algorithm")
	ErrDPoPKey       = errors.New("jwt: unacceptable DPoP key")
	ErrDPoPSignature = errors.New("jwt: invalid DPoP signature")
	ErrDPoPMethod    = errors.New("jwt: DPoP proof is for another method")
	ErrDPoPURL       = errors.New("jwt: DPoP proof is for another URL")
	ErrDPoPTime      = errors.New("jwt: DPoP proof is too old or not yet valid")
)

// Confirmation is the cnf claim of a sender-constrained access token.
type Confirmation struct {
	// JKT is the thumbprint of the key the token is bound to.
	JKT string `json:"jkt"`
}

// DPoPValidation describes the request a proof must have been made for.
type DPoPValidation struct {
	Method string           // the request's method; required
	URL    string           // the request's URL, required; query and fragment are ignored
	Now    func() time.Time // defaults to time.Now
	MaxAge time.Duration    // how old iat may be; default 60 seconds
	Leeway time.Duration    // how far in the future iat may be; default 10 seconds
}

// DPoPProof is what a verified proof says.
type DPoPProof struct {
	Thumbprint      string // RFC 7638 SHA-256 thumbprint of the key: the cnf.jkt value
	ID              string // jti
	IssuedAt        time.Time
	AccessTokenHash string // ath, "" when the proof has none
	Nonce           string // nonce, "" when the proof has none
}

// Matches reports whether the proof names this access token. A proof without
// ath names none, and so does a nil proof.
func (p *DPoPProof) Matches(accessToken string) bool {
	if p == nil || p.AccessTokenHash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(p.AccessTokenHash), []byte(AccessTokenHash(accessToken))) == 1
}

// AccessTokenHash returns the ath value of an access token: its SHA-256 in
// base64url.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64.EncodeToString(sum[:])
}

// ecJWK is a public P-256 key. The fields are in the order of RFC 7638, so
// that its JSON is the thumbprint input.
type ecJWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func publicECJWK(pub *ecdsa.PublicKey) (ecJWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return ecJWK{}, ErrDPoPKey
	}
	point, err := pub.Bytes() // 0x04, x, y
	if err != nil {
		return ecJWK{}, ErrDPoPKey
	}
	return ecJWK{
		Crv: "P-256",
		Kty: "EC",
		X:   b64.EncodeToString(point[1 : 1+p256Size]),
		Y:   b64.EncodeToString(point[1+p256Size:]),
	}, nil
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of a P-256 public key.
func Thumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk, err := publicECJWK(pub)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return b64.EncodeToString(sum[:]), nil
}

// VerifyDPoP checks that the proof is signed by the key it carries and was
// made for this method and URL within the time window. It does not remember
// jti and does not look at ath: a caller that accepts an access token must
// call Matches, compare Thumbprint with the token's cnf.jkt, and refuse a
// second use of ID if a proof is to work only once.
func VerifyDPoP(proof string, v DPoPValidation) (*DPoPProof, error) {
	if v.Method == "" || v.URL == "" {
		return nil, ErrDPoPMalformed
	}
	// Go's base64 decoder skips CR and LF, even in strict mode.
	if len(proof) > MaxDPoPBytes || strings.ContainsAny(proof, "\r\n") {
		return nil, ErrDPoPMalformed
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, ErrDPoPMalformed
	}
	var decoded [3][]byte
	for i, part := range parts {
		b, err := b64.Strict().DecodeString(part)
		if err != nil || len(b) == 0 {
			return nil, ErrDPoPMalformed
		}
		decoded[i] = b
	}

	// The members are read from maps, not structs: encoding/json matches
	// struct fields without case, and JOSE names are exact.
	header, ok := jsonObject(decoded[0])
	if !ok {
		return nil, ErrDPoPMalformed
	}
	if typ, _ := jsonString(header, "typ"); typ != DPoPType {
		return nil, ErrDPoPAlgorithm
	}
	if alg, _ := jsonString(header, "alg"); alg != DPoPAlgorithm {
		return nil, ErrDPoPAlgorithm
	}
	// No header extension is understood (RFC 7515 section 4.1.11).
	if _, ok := header["crit"]; ok {
		return nil, ErrDPoPMalformed
	}

	key, err := proofKey(header["jwk"])
	if err != nil {
		return nil, err
	}

	sig := decoded[2]
	if len(sig) != 2*p256Size {
		return nil, ErrDPoPSignature
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:p256Size]), new(big.Int).SetBytes(sig[p256Size:])
	if !ecdsa.Verify(key, sum[:], r, s) {
		return nil, ErrDPoPSignature
	}

	// Only now are the claims trusted.
	claims, ok := jsonObject(decoded[1])
	if !ok {
		return nil, ErrDPoPMalformed
	}
	var p DPoPProof
	var htm, htu string
	for name, into := range map[string]*string{
		"jti": &p.ID, "htm": &htm, "htu": &htu, "ath": &p.AccessTokenHash, "nonce": &p.Nonce,
	} {
		if *into, ok = jsonString(claims, name); !ok {
			return nil, ErrDPoPMalformed
		}
	}
	if p.ID == "" || utf8.RuneCountInString(p.ID) > maxDPoPID {
		return nil, ErrDPoPMalformed
	}
	if htm != v.Method {
		return nil, ErrDPoPMethod
	}
	if !sameTarget(htu, v.URL) {
		return nil, ErrDPoPURL
	}

	// A NumericDate is any JSON number (RFC 7519 section 2).
	var iat float64
	if raw, ok := claims["iat"]; ok {
		if err := json.Unmarshal(raw, &iat); err != nil {
			return nil, ErrDPoPMalformed
		}
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	maxAge, leeway := v.MaxAge, v.Leeway
	if maxAge == 0 {
		maxAge = defaultDPoPMaxAge
	}
	if leeway == 0 {
		leeway = defaultDPoPLeeway
	}
	// Bounded before the conversion, which is undefined for a huge number.
	if iat <= 0 || iat > maxNumericDate {
		return nil, ErrDPoPTime
	}
	sec, frac := math.Modf(iat)
	p.IssuedAt = time.Unix(int64(sec), int64(frac*1e9))
	if p.IssuedAt.Before(now.Add(-maxAge)) || p.IssuedAt.After(now.Add(leeway)) {
		return nil, ErrDPoPTime
	}

	if p.Thumbprint, err = Thumbprint(key); err != nil {
		return nil, err
	}
	return &p, nil
}

// proofKey reads the jwk header: a public P-256 key and nothing private.
func proofKey(raw json.RawMessage) (*ecdsa.PublicKey, error) {
	jwk, ok := jsonObject(raw)
	if !ok {
		return nil, ErrDPoPKey
	}
	if _, private := jwk["d"]; private {
		return nil, ErrDPoPKey
	}
	if kty, _ := jsonString(jwk, "kty"); kty != "EC" {
		return nil, ErrDPoPKey
	}
	if crv, _ := jsonString(jwk, "crv"); crv != "P-256" {
		return nil, ErrDPoPKey
	}
	point := []byte{4} // uncompressed
	for _, name := range []string{"x", "y"} {
		s, _ := jsonString(jwk, name)
		b, err := b64.Strict().DecodeString(s)
		if err != nil || len(b) != p256Size || strings.ContainsAny(s, "\r\n") {
			return nil, ErrDPoPKey
		}
		point = append(point, b...)
	}
	// This refuses a point that is not on the curve.
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, ErrDPoPKey
	}
	return key, nil
}

// jsonObject decodes a JSON object. null is not one.
func jsonObject(b []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// jsonString returns the member as a string: "" when it is absent, and false
// when it holds something else.
func jsonString(m map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := m[name]
	if !ok {
		return "", true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// sameTarget compares the htu of a proof with the URL of the request: scheme
// and host without case, a default port dropped, the path exactly, an empty
// one being "/". Query and fragment are ignored.
func sameTarget(htu, request string) bool {
	a, ok := target(htu)
	if !ok {
		return false
	}
	b, ok := target(request)
	return ok && a.scheme == b.scheme && a.host == b.host &&
		a.port == b.port && a.path == b.path
}

type urlTarget struct{ scheme, host, port, path string }

func target(s string) (urlTarget, bool) {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return urlTarget{}, false
	}
	t := urlTarget{scheme: u.Scheme, host: u.Hostname(), port: u.Port(), path: u.EscapedPath()}
	if (t.scheme == "http" && t.port == "80") || (t.scheme == "https" && t.port == "443") {
		t.port = ""
	}
	if t.path == "" {
		t.path = "/"
	}
	t.host = lowerASCII(t.host)
	return t, true
}

// lowerASCII folds the case of ASCII letters only. strings.EqualFold and
// strings.ToLower would take U+212A, the Kelvin sign, for a k.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// DPoPClaims is the content of a proof that SignDPoP makes.
type DPoPClaims struct {
	ID, Method, URL        string
	IssuedAt               int64
	AccessTokenHash, Nonce string
}

// SignDPoP returns a proof for c, signed with a P-256 key. It is what a client
// sends in the DPoP header; ID must be new for every request.
func SignDPoP(key *ecdsa.PrivateKey, c DPoPClaims) (string, error) {
	if key == nil {
		return "", ErrDPoPKey
	}
	jwk, err := publicECJWK(&key.PublicKey)
	if err != nil {
		return "", err
	}
	h, err := json.Marshal(struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		JWK ecJWK  `json:"jwk"`
	}{DPoPType, DPoPAlgorithm, jwk})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(struct {
		ID              string `json:"jti"`
		Method          string `json:"htm"`
		URL             string `json:"htu"`
		IssuedAt        int64  `json:"iat"`
		AccessTokenHash string `json:"ath,omitempty"`
		Nonce           string `json:"nonce,omitempty"`
	}{c.ID, c.Method, c.URL, c.IssuedAt, c.AccessTokenHash, c.Nonce})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 2*p256Size)
	r.FillBytes(sig[:p256Size])
	s.FillBytes(sig[p256Size:])
	return input + "." + b64.EncodeToString(sig), nil
}
