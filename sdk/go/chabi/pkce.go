package chabi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
)

// PKCE is the proof that whoever exchanges an authorization code is who asked for it, by
// the S256 method of RFC 7636. Make one with [NewPKCE] for every sign-in.
//
// What [Tokens] says about printing and about JSON holds for it too: json.Marshal writes
// the verifier, for a server that keeps it until the user is back.
type PKCE struct {
	// Verifier stays with the application until the code is exchanged.
	Verifier Secret
	// Challenge is the SHA-256 of the verifier. It goes with the authorization request.
	Challenge string
	// Method is always "S256".
	Method string
}

// NewPKCE makes a verifier of 32 random bytes, which is 43 characters, and its challenge.
func NewPKCE() PKCE {
	verifier := randomToken(32)
	return PKCE{Verifier: verifier, Challenge: challengeOf(verifier), Method: "S256"}
}

func (p PKCE) shown() []shown { return []shown{{"Challenge", p.Challenge}, {"Method", p.Method}} }

// Format implements fmt.Formatter without the verifier.
func (p PKCE) Format(s fmt.State, verb rune) { formatShown(s, verb, "PKCE", p.shown()) }

// LogValue implements slog.LogValuer without the verifier.
func (p PKCE) LogValue() slog.Value { return logShown(p.shown()) }

// challengeOf is the S256 challenge of a verifier. It hashes the verifier's text, and not
// the bytes that the text stands for.
func challengeOf(verifier Secret) string {
	sum := sha256.Sum256([]byte(verifier.Reveal()))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// randomToken is n random bytes in base64url.
func randomToken(n int) Secret {
	b := make([]byte, n)
	rand.Read(b) // it does not fail: without random bytes it ends the program
	return NewSecret(base64.RawURLEncoding.EncodeToString(b))
}

// sameString compares two texts in a time that does not tell where they differ. It does
// tell whether they are of the same length.
func sameString(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
