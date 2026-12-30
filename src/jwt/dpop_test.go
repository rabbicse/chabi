package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

const (
	testURL    = "https://id.example.com/x"
	testMethod = "POST"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func at(sec int64) func() time.Time {
	return func() time.Time { return time.Unix(sec, 0) }
}

func coordinates(t *testing.T, pub *ecdsa.PublicKey) (x, y []byte) {
	t.Helper()
	b, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b[1:33], b[33:]
}

func jwkOf(t *testing.T, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	x, y := coordinates(t, &key.PublicKey)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(x), "y": b64.EncodeToString(y)}
}

func goodHeader(t *testing.T, key *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwkOf(t, key)}
}

func goodPayload() map[string]any {
	return map[string]any{"jti": "id-1", "htm": testMethod, "htu": testURL, "iat": 1000}
}

func part(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(b)
}

func es256(t *testing.T, key *ecdsa.PrivateKey, input string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// forgeDPoP signs arbitrary JSON, so that a malformed proof carries a valid signature.
func forgeDPoP(t *testing.T, header, payload map[string]any, key *ecdsa.PrivateKey) string {
	t.Helper()
	input := part(t, header) + "." + part(t, payload)
	return input + "." + b64.EncodeToString(es256(t, key, input))
}

func validation() DPoPValidation {
	return DPoPValidation{Method: testMethod, URL: testURL, Now: at(1000)}
}

func wantErr(t *testing.T, name, proof string, v DPoPValidation, want ...error) {
	t.Helper()
	p, err := VerifyDPoP(proof, v)
	if err == nil || p != nil {
		t.Errorf("%s: accepted, want %v", name, want)
		return
	}
	for _, w := range want {
		if errors.Is(err, w) {
			return
		}
	}
	t.Errorf("%s: got %v, want %v", name, err, want)
}

func wantOK(t *testing.T, name, proof string, v DPoPValidation) *DPoPProof {
	t.Helper()
	p, err := VerifyDPoP(proof, v)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return &DPoPProof{}
	}
	return p
}

func TestVerifyDPoPAcceptsAValidProof(t *testing.T) {
	key := newKey(t)
	proof, err := SignDPoP(key, DPoPClaims{
		ID: "id-1", Method: testMethod, URL: testURL, IssuedAt: 1000,
		AccessTokenHash: AccessTokenHash("tok"), Nonce: "n-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p := wantOK(t, "signed proof", proof, validation())
	want, err := Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if p.Thumbprint != want || len(want) != 43 {
		t.Errorf("thumbprint = %q, want %q (43 characters)", p.Thumbprint, want)
	}
	if p.ID != "id-1" || !p.IssuedAt.Equal(time.Unix(1000, 0)) || p.AccessTokenHash != AccessTokenHash("tok") || p.Nonce != "n-1" {
		t.Errorf("proof = %+v", p)
	}

	// Without ath and nonce they are left out of the payload, not sent empty.
	plain, err := SignDPoP(key, DPoPClaims{ID: "id-2", Method: testMethod, URL: testURL, IssuedAt: 1000})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b64.DecodeString(strings.Split(plain, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if _, ok := claims["ath"]; ok {
		t.Error("ath present in a proof without one")
	}
	if _, ok := claims["nonce"]; ok {
		t.Error("nonce present in a proof without one")
	}
}

func TestSignDPoPRefusesOtherKeys(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]*ecdsa.PrivateKey{"nil": nil, "P-384": p384} {
		if _, err := SignDPoP(key, DPoPClaims{ID: "i", Method: "GET", URL: testURL, IssuedAt: 1}); !errors.Is(err, ErrDPoPKey) {
			t.Errorf("SignDPoP %s key: %v", name, err)
		}
	}
	for name, pub := range map[string]*ecdsa.PublicKey{"nil": nil, "P-384": &p384.PublicKey} {
		if _, err := Thumbprint(pub); !errors.Is(err, ErrDPoPKey) {
			t.Errorf("Thumbprint %s key: %v", name, err)
		}
	}
}

// The proofs of RFC 9449 figures 2 and 13, made by another implementation.
const (
	rfcTokenProof    = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"
	rfcResourceProof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA"
)

func TestVerifyDPoPAcceptsThePublishedProofs(t *testing.T) {
	const jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

	p := wantOK(t, "figure 2", rfcTokenProof, DPoPValidation{
		Method: "POST", URL: "https://server.example.com/token", Now: at(1562262616),
	})
	if p.Thumbprint != jkt || p.ID != "-BwC3ESc6acc2lTc" || p.AccessTokenHash != "" {
		t.Errorf("figure 2: %+v", p)
	}

	p = wantOK(t, "figure 13", rfcResourceProof, DPoPValidation{
		Method: "GET", URL: "https://resource.example.org/protectedresource", Now: at(1562262618),
	})
	if p.Thumbprint != jkt || !p.Matches("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU") {
		t.Errorf("figure 13: %+v", p)
	}
}

func TestVerifyDPoPRejectsOtherTypesAndAlgorithms(t *testing.T) {
	key := newKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	with := func(name string, value any) map[string]any {
		h := goodHeader(t, key)
		if value == nil {
			delete(h, name)
		} else {
			h[name] = value
		}
		return h
	}
	v := validation()
	wantOK(t, "control", forgeDPoP(t, goodHeader(t, key), goodPayload(), key), v)

	wantErr(t, "typ JWT", forgeDPoP(t, with("typ", "JWT"), goodPayload(), key), v, ErrDPoPAlgorithm)
	wantErr(t, "typ missing", forgeDPoP(t, with("typ", nil), goodPayload(), key), v, ErrDPoPAlgorithm)
	wantErr(t, "typ in another case", forgeDPoP(t, with("typ", "DPoP+JWT"), goodPayload(), key), v, ErrDPoPAlgorithm)
	wantErr(t, "alg in another case", forgeDPoP(t, with("alg", "es256"), goodPayload(), key), v, ErrDPoPAlgorithm)
	wantErr(t, "alg ES384", forgeDPoP(t, with("alg", "ES384"), goodPayload(), key), v, ErrDPoPAlgorithm)

	// encoding/json matches struct fields without case; header names are exact.
	upper := with("typ", nil)
	upper["TYP"] = "dpop+jwt"
	wantErr(t, "TYP", forgeDPoP(t, upper, goodPayload(), key), v, ErrDPoPAlgorithm)
	upper = with("alg", nil)
	upper["ALG"] = "ES256"
	wantErr(t, "ALG", forgeDPoP(t, upper, goodPayload(), key), v, ErrDPoPAlgorithm)

	none := part(t, with("alg", "none")) + "." + part(t, goodPayload())
	wantErr(t, "none, empty signature", none+".", v, ErrDPoPAlgorithm, ErrDPoPMalformed)
	wantErr(t, "none with a signature", forgeDPoP(t, with("alg", "none"), goodPayload(), key), v, ErrDPoPAlgorithm)

	x, y := coordinates(t, &key.PublicKey)
	input := part(t, with("alg", "HS256")) + "." + part(t, goodPayload())
	mac := hmac.New(sha256.New, append(x, y...))
	mac.Write([]byte(input))
	wantErr(t, "HS256 with the public key", input+"."+b64.EncodeToString(mac.Sum(nil)), v, ErrDPoPAlgorithm)

	rs := with("alg", "RS256")
	rs["jwk"] = map[string]any{"kty": "RSA", "n": b64.EncodeToString(rsaKey.N.Bytes()), "e": "AQAB"}
	input = part(t, rs) + "." + part(t, goodPayload())
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "RS256", input+"."+b64.EncodeToString(sig), v, ErrDPoPAlgorithm)

	access, err := Signer{Key: rsaKey, KeyID: "k"}.Sign(Claims{Subject: "u", ExpiresAt: 2000, TokenUse: UseAccess})
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "a Chabi access token", access, v, ErrDPoPAlgorithm, ErrDPoPMalformed)

	// And the reverse: a proof is no access token.
	proof := forgeDPoP(t, goodHeader(t, key), goodPayload(), key)
	claims, err := Verify(proof, func(string, Algorithm) (*rsa.PublicKey, bool) { return &rsaKey.PublicKey, true }, Validation{Now: at(1000)})
	if err == nil || claims != nil {
		t.Error("Verify accepted a DPoP proof")
	}
}

func TestVerifyDPoPRejectsBadKeys(t *testing.T) {
	key := newKey(t)
	x, y := coordinates(t, &key.PublicKey)
	one := make([]byte, 32)
	one[31] = 1

	for name, change := range map[string]func(h, jwk map[string]any){
		"no jwk":          func(h, _ map[string]any) { delete(h, "jwk") },
		"jwk not object":  func(h, _ map[string]any) { h["jwk"] = "key" },
		"jwk null":        func(h, _ map[string]any) { h["jwk"] = nil },
		"kty RSA":         func(_, j map[string]any) { j["kty"] = "RSA" },
		"kty missing":     func(_, j map[string]any) { delete(j, "kty") },
		"crv P-384":       func(_, j map[string]any) { j["crv"] = "P-384" },
		"crv missing":     func(_, j map[string]any) { delete(j, "crv") },
		"x missing":       func(_, j map[string]any) { delete(j, "x") },
		"x of 31 bytes":   func(_, j map[string]any) { j["x"] = b64.EncodeToString(x[:31]) },
		"x of 33 bytes":   func(_, j map[string]any) { j["x"] = b64.EncodeToString(append([]byte{0}, x...)) },
		"y of 33 bytes":   func(_, j map[string]any) { j["y"] = b64.EncodeToString(append([]byte{0}, y...)) },
		"x padded":        func(_, j map[string]any) { j["x"] = b64.EncodeToString(x) + "=" },
		"x with newline":  func(_, j map[string]any) { j["x"] = b64.EncodeToString(x) + "\n" },
		"x not a string":  func(_, j map[string]any) { j["x"] = 1 },
		"private d":       func(_, j map[string]any) { j["d"] = b64.EncodeToString(one) },
		"empty d":         func(_, j map[string]any) { j["d"] = "" },
		"off the curve":   func(_, j map[string]any) { j["x"], j["y"] = b64.EncodeToString(one), b64.EncodeToString(one) },
		"point at origin": func(_, j map[string]any) { z := b64.EncodeToString(make([]byte, 32)); j["x"], j["y"] = z, z },
	} {
		h := goodHeader(t, key)
		change(h, h["jwk"].(map[string]any))
		wantErr(t, name, forgeDPoP(t, h, goodPayload(), key), validation(), ErrDPoPKey)
	}
}

func TestVerifyDPoPRejectsBadSignatures(t *testing.T) {
	key, other := newKey(t), newKey(t)
	v := validation()
	input := part(t, goodHeader(t, key)) + "." + part(t, goodPayload())
	sig := es256(t, key, input)
	wantOK(t, "control", input+"."+b64.EncodeToString(sig), v)

	wantErr(t, "63 bytes", input+"."+b64.EncodeToString(sig[:63]), v, ErrDPoPSignature)
	wantErr(t, "65 bytes", input+"."+b64.EncodeToString(append(append([]byte{}, sig...), 0)), v, ErrDPoPSignature)
	wantErr(t, "zero signature", input+"."+b64.EncodeToString(make([]byte, 64)), v, ErrDPoPSignature)

	changed := goodPayload()
	changed["htu"] = "https://id.example.com/y"
	moved := part(t, goodHeader(t, key)) + "." + part(t, changed) + "." + b64.EncodeToString(sig)
	v2 := v
	v2.URL = "https://id.example.com/y"
	wantErr(t, "re-encoded payload", moved, v2, ErrDPoPSignature)

	wantErr(t, "signed by another key", forgeDPoP(t, goodHeader(t, other), goodPayload(), key), v, ErrDPoPSignature)

	// The claims are not read before the signature is good.
	wrong := goodPayload()
	wrong["htm"] = "GET"
	wantErr(t, "bad signature and wrong htm", forgeDPoP(t, goodHeader(t, other), wrong, key), v, ErrDPoPSignature)
}

func TestVerifyDPoPBindsMethodAndURL(t *testing.T) {
	key := newKey(t)
	proofFor := func(htm, htu string) string {
		p := goodPayload()
		p["htm"], p["htu"] = htm, htu
		return forgeDPoP(t, goodHeader(t, key), p, key)
	}
	v := validation()

	for _, htu := range []string{
		testURL + "?a=1#f",
		testURL + "#%zz",
		"HTTPS://ID.Example.COM/x",
		"https://id.example.com:443/x",
	} {
		wantOK(t, htu, proofFor(testMethod, htu), v)
	}
	// The expected URL is normalised in the same way.
	v2 := v
	v2.URL = "HTTP://ID.example.com:80/x?q=1"
	wantOK(t, "http default port", proofFor(testMethod, "http://id.example.com/x"), v2)
	v2.URL = "http://[::1]:8080/x"
	wantOK(t, "IPv6 with a port", proofFor(testMethod, "http://[::1]:8080/x"), v2)

	for _, htm := range []string{"GET", "post", ""} {
		wantErr(t, "htm "+htm, proofFor(htm, testURL), v, ErrDPoPMethod)
	}
	for _, htu := range []string{
		"https://other.example.com/x",
		"http://id.example.com/x",
		"http://id.example.com:443/x",
		"https://id.example.com:8443/x",
		"https://id.example.com:80/x",
		"https://id.example.com/x/",
		"https://id.example.com/X",
		"https://id.example.com/%78",
		"https://id.example.com",
		"https://id.example.com/",
		"https://user@id.example.com/x",
		"//id.example.com/x",
		"/x",
		"https:id.example.com/x",
		"https://id.example.com/%zz",
		"",
	} {
		wantErr(t, "htu "+htu, proofFor(testMethod, htu), v, ErrDPoPURL)
	}

	// An empty path is "/", on either side.
	v2.URL = "https://id.example.com/"
	wantOK(t, "htu without a path", proofFor(testMethod, "https://id.example.com"), v2)
	v2.URL = "https://id.example.com"
	wantOK(t, "request without a path", proofFor(testMethod, "https://id.example.com/"), v2)

	// Hosts fold case in ASCII only: U+212A, the Kelvin sign, is not k.
	v2.URL = "https://k.example.com/x"
	wantOK(t, "upper-case K", proofFor(testMethod, "https://K.example.com/x"), v2)
	wantErr(t, "Kelvin sign", proofFor(testMethod, "https://\u212a.example.com/x"), v2, ErrDPoPURL)

	// Nothing to compare with is an error, never a skipped check.
	for name, v := range map[string]DPoPValidation{
		"no method": {URL: testURL, Now: at(1000)},
		"no URL":    {Method: testMethod, Now: at(1000)},
	} {
		wantErr(t, name, proofFor(testMethod, testURL), v, ErrDPoPMalformed)
		wantErr(t, name+", empty claims", proofFor("", ""), v, ErrDPoPMalformed)
	}
	v3 := v
	v3.URL = "/x"
	wantErr(t, "relative expected URL", proofFor(testMethod, "/x"), v3, ErrDPoPURL)
}

func TestVerifyDPoPEnforcesTheTimeWindow(t *testing.T) {
	key := newKey(t)
	proofAt := func(iat any) string {
		p := goodPayload()
		if iat == nil {
			delete(p, "iat")
		} else {
			p["iat"] = iat
		}
		return forgeDPoP(t, goodHeader(t, key), p, key)
	}
	explicit := validation()
	explicit.MaxAge, explicit.Leeway = 60*time.Second, 10*time.Second
	for name, v := range map[string]DPoPValidation{"explicit": explicit, "defaults": validation()} {
		for _, iat := range []int64{940, 1000, 1010} {
			wantOK(t, name, proofAt(iat), v)
		}
		for _, iat := range []int64{-1, 0, 939, 1011, math.MaxInt64, math.MinInt64} {
			wantErr(t, name, proofAt(iat), v, ErrDPoPTime)
		}
		// NumericDate (RFC 7519) is any JSON number; the fraction counts.
		for _, iat := range []string{"1000.0", "1000.5", "1e3", "940.0", "1010.0"} {
			wantOK(t, name+" "+iat, proofAt(json.RawMessage(iat)), v)
		}
		for _, iat := range []string{"939.9", "1010.5", "-1000.5", "1e300", "-1e300", "null"} {
			wantErr(t, name+" "+iat, proofAt(json.RawMessage(iat)), v, ErrDPoPTime)
		}
		wantErr(t, name+", beyond float64", proofAt(json.RawMessage("1e400")), v, ErrDPoPTime, ErrDPoPMalformed)
		wantErr(t, name+", missing", proofAt(nil), v, ErrDPoPTime)
		wantErr(t, name+", string", proofAt("1000"), v, ErrDPoPMalformed)
	}
	// A missing iat stays refused also when the clock is near zero.
	early := validation()
	early.Now = at(5)
	wantErr(t, "missing, early clock", proofAt(nil), early, ErrDPoPTime)

	half := wantOK(t, "fraction kept", proofAt(json.RawMessage("1000.5")), validation())
	if !half.IssuedAt.Equal(time.Unix(1000, 500_000_000)) {
		t.Errorf("IssuedAt = %v", half.IssuedAt)
	}
	// A huge iat stays refused with a window that would hold any clock skew.
	huge := validation()
	huge.MaxAge, huge.Leeway = math.MaxInt64, math.MaxInt64
	wantErr(t, "1e300, widest window", proofAt(json.RawMessage("1e300")), huge, ErrDPoPTime)

	wide := validation()
	wide.MaxAge, wide.Leeway = 120*time.Second, 30*time.Second
	wantOK(t, "wider MaxAge", proofAt(880), wide)
	wantOK(t, "wider Leeway", proofAt(1030), wide)

	// Without Now the real clock is used.
	live := validation()
	live.Now = nil
	wantOK(t, "real clock", proofAt(time.Now().Unix()), live)
	wantErr(t, "real clock, old", proofAt(1000), live, ErrDPoPTime)
}

func TestVerifyDPoPBoundsTheProof(t *testing.T) {
	key := newKey(t)
	v := validation()
	proofWith := func(name string, value any) string {
		p := goodPayload()
		if value == nil {
			delete(p, name)
		} else {
			p[name] = value
		}
		return forgeDPoP(t, goodHeader(t, key), p, key)
	}
	wantOK(t, "jti of 128", proofWith("jti", strings.Repeat("a", 128)), v)
	wantErr(t, "no jti", proofWith("jti", nil), v, ErrDPoPMalformed)
	wantErr(t, "empty jti", proofWith("jti", ""), v, ErrDPoPMalformed)
	wantErr(t, "jti of 129", proofWith("jti", strings.Repeat("a", 129)), v, ErrDPoPMalformed)
	wantErr(t, "jti number", proofWith("jti", 1), v, ErrDPoPMalformed)
	wantErr(t, "htm number", proofWith("htm", 1), v, ErrDPoPMalformed)
	wantErr(t, "htu number", proofWith("htu", 1), v, ErrDPoPMalformed)
	wantErr(t, "ath number", proofWith("ath", 1), v, ErrDPoPMalformed)
	wantErr(t, "nonce number", proofWith("nonce", 1), v, ErrDPoPMalformed)

	// A proof of exactly the largest size passes; one byte more does not.
	// Base64 cannot produce every length from one part, so both are padded.
	sized := func(n int) string {
		for extra := range 3 {
			h, p := goodHeader(t, key), goodPayload()
			h["pad"] = strings.Repeat("a", extra)
			for pad := 2500; pad < MaxDPoPBytes; pad++ {
				p["pad"] = strings.Repeat("a", pad)
				if s := forgeDPoP(t, h, p, key); len(s) == n {
					return s
				}
			}
		}
		t.Fatalf("no proof of %d bytes", n)
		return ""
	}
	wantOK(t, "largest", sized(MaxDPoPBytes), v)
	wantErr(t, "too long", sized(MaxDPoPBytes+1), v, ErrDPoPMalformed)

	good := forgeDPoP(t, goodHeader(t, key), goodPayload(), key)
	parts := strings.Split(good, ".")
	for name, proof := range map[string]string{
		"empty":                "",
		"two parts":            parts[0] + "." + parts[1],
		"four parts":           good + ".x",
		"empty header":         "." + parts[1] + "." + parts[2],
		"empty payload":        parts[0] + ".." + parts[2],
		"trailing newline":     good + "\n",
		"newline in signature": good[:len(good)-4] + "\r\n" + good[len(good)-4:],
		"header not base64":    "!" + good,
		"signature padded":     good + "=",
		"header not JSON":      b64.EncodeToString([]byte("no")) + "." + parts[1] + "." + parts[2],
		"header an array":      b64.EncodeToString([]byte("[]")) + "." + parts[1] + "." + parts[2],
		"header null":          b64.EncodeToString([]byte("null")) + "." + parts[1] + "." + parts[2],
		"payload not base64":   parts[0] + ".!." + parts[2],
	} {
		wantErr(t, name, proof, v, ErrDPoPMalformed)
	}

	// A payload that is validly signed and is no JSON object.
	for _, body := range []string{"no", "[]", "null"} {
		input := parts[0] + "." + b64.EncodeToString([]byte(body))
		wantErr(t, "payload "+body, input+"."+b64.EncodeToString(es256(t, key, input)), v, ErrDPoPMalformed)
	}

	// RFC 7515: a critical header extension that is not understood is refused.
	h := goodHeader(t, key)
	h["crit"] = []string{"exp"}
	wantErr(t, "crit", forgeDPoP(t, h, goodPayload(), key), v, ErrDPoPMalformed)
}

func TestThumbprintMatchesThePublishedExample(t *testing.T) {
	// The key of the DPoP proof in RFC 9449 figure 4, and the jkt the RFC
	// shows for it in figure 9.
	const (
		x = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs"
		y = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"
	)
	decode := func(s string) []byte {
		b, err := b64.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, decode(x)...), decode(y)...))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Thumbprint(pub)
	if err != nil || got != "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" {
		t.Errorf("Thumbprint = %q, %v", got, err)
	}

	for range 600 { // about one key in 128 has a coordinate with a leading zero
		key := newKey(t)
		kx, ky := coordinates(t, &key.PublicKey)
		sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + b64.EncodeToString(kx) + `","y":"` + b64.EncodeToString(ky) + `"}`))
		got, err := Thumbprint(&key.PublicKey)
		if err != nil || got != b64.EncodeToString(sum[:]) {
			t.Fatalf("Thumbprint = %q, %v", got, err)
		}
	}
}

func TestProofMatchesOnlyItsAccessToken(t *testing.T) {
	key := newKey(t)
	proof := func(ath string) *DPoPProof {
		s, err := SignDPoP(key, DPoPClaims{ID: "i", Method: testMethod, URL: testURL, IssuedAt: 1000, AccessTokenHash: ath})
		if err != nil {
			t.Fatal(err)
		}
		return wantOK(t, "proof", s, validation())
	}
	p := proof(AccessTokenHash("tok"))
	if !p.Matches("tok") {
		t.Error("its own token does not match")
	}
	if p.Matches("tok2") || p.Matches("") {
		t.Error("another token matches")
	}
	var missing *DPoPProof
	if missing.Matches("tok") || missing.Matches("") {
		t.Error("a nil proof matches")
	}
	none := proof("")
	if none.Matches("tok") || none.Matches("") {
		t.Error("a proof without ath matches")
	}
}

func TestClaimsCarryTheConfirmation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(string, Algorithm) (*rsa.PublicKey, bool) { return &key.PublicKey, true }
	for name, cnf := range map[string]*Confirmation{"bound": {JKT: "x"}, "bearer": nil} {
		token, err := Signer{Key: key, KeyID: "k"}.Sign(Claims{Subject: "u", ExpiresAt: 2000, Confirmation: cnf})
		if err != nil {
			t.Fatal(err)
		}
		c, err := Verify(token, keys, Validation{Now: at(1000)})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := b64.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		_, present := m["cnf"]
		switch {
		case cnf == nil && (present || c.Confirmation != nil):
			t.Errorf("%s: cnf present: %s", name, raw)
		case cnf != nil && (c.Confirmation == nil || c.Confirmation.JKT != "x"):
			t.Errorf("%s: cnf did not round-trip: %s", name, raw)
		case cnf != nil && !strings.Contains(string(raw), `"cnf":{"jkt":"x"}`):
			t.Errorf("%s: cnf in another shape: %s", name, raw)
		}
	}
}

// Of duplicate members the last one wins (RFC 7515 section 4 allows that or a
// refusal). A private key is refused however often it is named.
func TestVerifyDPoPDuplicateMembers(t *testing.T) {
	key := newKey(t)
	jwk, err := json.Marshal(jwkOf(t, key))
	if err != nil {
		t.Fatal(err)
	}
	// signed takes the members of both objects as text, to repeat them.
	signed := func(header, payload string) string {
		input := b64.EncodeToString([]byte("{"+header+"}")) + "." + b64.EncodeToString([]byte("{"+payload+"}"))
		return input + "." + b64.EncodeToString(es256(t, key, input))
	}
	header := `"typ":"dpop+jwt","alg":"ES256","jwk":` + string(jwk)
	payload := `"jti":"id-1","htm":"POST","htu":"` + testURL + `","iat":1000`
	v := validation()
	wantOK(t, "control", signed(header, payload), v)

	wantOK(t, "typ, good last", signed(`"typ":"JWT",`+header, payload), v)
	wantErr(t, "typ, bad last", signed(header+`,"typ":"JWT"`, payload), v, ErrDPoPAlgorithm)
	wantOK(t, "htm, good last", signed(header, `"htm":"GET",`+payload), v)
	wantErr(t, "htm, bad last", signed(header, payload+`,"htm":"GET"`), v, ErrDPoPMethod)

	open := strings.TrimSuffix(string(jwk), "}")
	for name, d := range map[string]string{
		"d twice":           `,"d":"AQ","d":"AQ"}`,
		"d then a null d":   `,"d":"AQ","d":null}`,
		"d then an empty d": `,"d":"AQ","d":""}`,
	} {
		wantErr(t, name, signed(`"typ":"dpop+jwt","alg":"ES256","jwk":`+open+d, payload), v, ErrDPoPKey)
	}
}
