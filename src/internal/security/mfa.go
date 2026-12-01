package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP settings. Authenticator apps reliably support only these values, and
// some ignore any others in the URI, so they cannot be changed.
const (
	TOTPDigits     = 6
	totpPeriod     = 30 // seconds
	totpSecretSize = 20 // bytes: the size of a SHA-1 hash, as RFC 4226 recommends
	totpSkew       = 1  // steps accepted either side, for clock differences and slow typing
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random secret to share with an authenticator app.
func NewTOTPSecret() []byte { return RandomBytes(totpSecretSize) }

// EncodeTOTPSecret returns the form that people type into an authenticator app.
func EncodeTOTPSecret(secret []byte) string { return base32NoPad.EncodeToString(secret) }

// TOTPStep returns the number of the 30-second step that contains t.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// TOTPCode returns the code for one step (RFC 6238, with HMAC-SHA-1). The
// known collision attacks on SHA-1 do not affect HMAC.
func TOTPCode(secret []byte, step int64) string {
	h := hmac.New(sha1.New, secret)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	sum := h.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", TOTPDigits, n%1_000_000)
}

// MatchTOTP checks a code against the current step and one either side. It
// returns the latest step that matches. The caller must record that step and
// refuse it, and every earlier one, from then on: a code must work only once.
func MatchTOTP(secret []byte, code string, now time.Time) (step int64, ok bool) {
	if len(secret) < totpSecretSize || len(code) != TOTPDigits {
		return 0, false
	}
	current := TOTPStep(now)
	for s := current - totpSkew; s <= current+totpSkew; s++ {
		// Always check every step, so the time taken does not show which matched.
		if ConstantTimeEqual(TOTPCode(secret, s), code) {
			step, ok = s, true
		}
	}
	return step, ok
}

// TOTPURI returns the otpauth:// address that applications show as a QR code.
// It contains the secret.
func TOTPURI(secret []byte, issuer, account string) string {
	// A colon separates the issuer from the account.
	issuer = strings.ReplaceAll(issuer, ":", "")
	q := url.Values{"secret": {EncodeTOTPSecret(secret)}, "issuer": {issuer},
		"algorithm": {"SHA1"}, "digits": {itoa(TOTPDigits)}, "period": {itoa(totpPeriod)}}
	// Authenticator apps show "+" as it is, so spaces must be %20. Encode has
	// already escaped any real plus sign.
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(account) +
		"?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

const (
	recoveryCodeBytes = 10 // 80 random bits, shown as 16 characters
	recoveryCodeLen   = 16
)

// NewRecoveryCode returns a random code in the form XXXX-XXXX-XXXX-XXXX.
func NewRecoveryCode() string {
	c := base32NoPad.EncodeToString(RandomBytes(recoveryCodeBytes))
	return c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
}

// NormalizeRecoveryCode removes dashes and spaces and ignores case. It returns
// false if the result cannot be a recovery code.
func NormalizeRecoveryCode(code string) (string, bool) {
	if len(code) > 64 {
		return "", false
	}
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(code) != recoveryCodeLen {
		return "", false
	}
	if _, err := base32NoPad.DecodeString(code); err != nil {
		return "", false
	}
	return code, true
}

// MinVaultKeyLength is the shortest key NewVault accepts.
const MinVaultKeyLength = 32

// ErrVault means a value is damaged or forged, or was sealed with another key
// or for something else.
var ErrVault = errors.New("security: the value cannot be opened with this key")

// Vault protects the multi-factor authentication data that Chabi stores or
// gives to clients. Every instance must use the same key.
type Vault struct {
	aead   cipher.AEAD
	macKey []byte
}

// NewVault derives separate encryption and MAC keys from one secret. The
// secret must be random: there is no slow password hashing here.
func NewVault(secret string) (*Vault, error) {
	if len(secret) < MinVaultKeyLength {
		return nil, fmt.Errorf("security: the key must be at least %d characters", MinVaultKeyLength)
	}
	block, err := aes.NewCipher(hmacSHA256([]byte(secret), "chabi mfa encryption v1"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead, macKey: hmacSHA256([]byte(secret), "chabi mfa mac v1")}, nil
}

// Seal encrypts a value. Open needs the same purpose and owner, so a value
// copied to another user's record, or used for something else, is refused.
func (v *Vault) Seal(purpose, owner string, plain []byte) string {
	nonce := RandomBytes(v.aead.NonceSize())
	return base64.RawURLEncoding.EncodeToString(v.aead.Seal(nonce, nonce, plain, joinParts(purpose, owner)))
}

// Open returns a value that Seal encrypted, or ErrVault.
func (v *Vault) Open(purpose, owner, sealed string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	n := v.aead.NonceSize()
	if err != nil || len(raw) < n {
		return nil, ErrVault
	}
	plain, err := v.aead.Open(nil, raw[:n], raw[n:], joinParts(purpose, owner))
	if err != nil {
		return nil, ErrVault
	}
	return plain, nil
}

// MAC returns a keyed hash of its arguments, in hex. Without the key, a stolen
// database cannot be used to check guesses.
func (v *Vault) MAC(purpose string, parts ...string) string {
	return hex.EncodeToString(hmacSHA256(v.macKey, string(joinParts(append([]string{purpose}, parts...)...))))
}

func hmacSHA256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// joinParts puts each part's length before it, so different lists of parts
// never give the same bytes.
func joinParts(parts ...string) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}
