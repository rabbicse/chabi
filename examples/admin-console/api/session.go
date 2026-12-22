package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// The HKDF info strings of CONTRACT.md section 3.2: one key per cookie kind,
// so an MFA cookie can never be opened as a session cookie.
const (
	sessionInfo = "chabi-example session v1"
	mfaInfo     = "chabi-example mfa v1"
)

const (
	nonceSize = 12
	tagSize   = 16
	// minSealed is the shortest value that can open: nonce, one byte, tag.
	minSealed = nonceSize + 1 + tagSize

	mfaCookieSeconds     = 300
	defaultSessionMaxAge = 2_592_000 // when Chabi sent no refresh_expires_in
)

var errCookie = errors.New("cookie does not open")

// Sealer encrypts cookie payloads with AES-256-GCM. The cookie's full name is
// the additional data, so a value sealed for one name does not open under
// another.
type Sealer struct {
	key  []byte
	aead cipher.AEAD
	rand io.Reader // crypto/rand.Reader; tests fix it to check the vectors
}

// NewSealer derives the key: HKDF-SHA256 of the secret with a salt of 32 zero
// bytes and the given info, 32 bytes long.
func NewSealer(secret, info string) (*Sealer, error) {
	if len(secret) < 32 {
		return nil, errors.New("SESSION_SECRET must be at least 32 bytes")
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), make([]byte, 32), info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block) // 12-byte nonce, 16-byte tag
	if err != nil {
		return nil, err
	}
	return &Sealer{key: key, aead: aead, rand: rand.Reader}, nil
}

// Seal returns base64url(nonce ‖ ciphertext ‖ tag) of v as JSON, without padding.
func (s *Sealer) Seal(name string, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return s.sealBytes(name, plain)
}

func (s *Sealer) sealBytes(name string, plain []byte) (string, error) {
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return "", err // a fresh random nonce for every seal, or no seal
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte(name))), nil
}

// Open reverses Seal into v, which must be a payload type below. It fails on
// any character outside the base64url alphabet (padding included), on a value
// too short to hold nonce and tag, on a tag that does not verify, and on a
// plaintext that is not a JSON object with the payload's required members.
func (s *Sealer) Open(name, value string, v interface{ valid() bool }) error {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return errCookie
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) < minSealed {
		return errCookie
	}
	plain, err := s.aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(name))
	if err != nil {
		return errCookie
	}
	// json.Unmarshal accepts null into a struct, so check for an object first.
	if !bytes.HasPrefix(bytes.TrimLeft(plain, " \t\r\n"), []byte("{")) {
		return errCookie
	}
	if err := json.Unmarshal(plain, v); err != nil || !v.valid() {
		return errCookie
	}
	return nil
}

// sessionData is the session cookie's payload: CONTRACT.md section 3.3 plus
// the tenant. ExpiresAt is the access token's expiry in Unix seconds.
// TenantID is the tid Chabi's introspection answered at sign-in; every
// management call goes to it, whatever the browser sends. It is sealed with
// the tokens, so the browser can neither read nor change it.
type sessionData struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	SessionID    string `json:"session_id"`
	TenantID     string `json:"tenant_id"`
}

// valid also needs the tenant, so a cookie sealed without one (a full-stack
// example's, under the same secret and name) never opens as a console session.
func (s *sessionData) valid() bool {
	return s.AccessToken != "" && s.RefreshToken != "" && s.ExpiresAt > 0 && s.SessionID != "" && s.TenantID != ""
}

// mfaData is the MFA cookie's payload, kept between the password and the code.
type mfaData struct {
	MFAToken  string `json:"mfa_token"`
	ExpiresAt int64  `json:"expires_at"`
}

func (m *mfaData) valid() bool { return m.MFAToken != "" && m.ExpiresAt > 0 }

// cookieJar reads and writes the two cookies with their exact attributes
// (CONTRACT.md section 3.1).
type cookieJar struct {
	session, mfa  *Sealer
	name, mfaName string // full names, __Host- prefix included on https
	secure        bool
	now           func() time.Time
}

func newCookieJar(cfg Config, now func() time.Time) (*cookieJar, error) {
	session, err := NewSealer(cfg.SessionSecret, sessionInfo)
	if err != nil {
		return nil, err
	}
	mfa, err := NewSealer(cfg.SessionSecret, mfaInfo)
	if err != nil {
		return nil, err
	}
	name := cfg.CookieName
	if cfg.Secure() {
		// __Host-: the browser accepts it only with Secure, Path=/ and no
		// Domain, so no subdomain can set or shadow it.
		name = "__Host-" + name
	}
	return &cookieJar{session: session, mfa: mfa, name: name, mfaName: name + "-mfa", secure: cfg.Secure(), now: now}, nil
}

func (j *cookieJar) write(w http.ResponseWriter, name, value string, maxAge int) {
	if maxAge <= 0 {
		maxAge = -1 // net/http writes Max-Age=0 for a negative value
	}
	// One Set-Cookie per name and response: the last decision replaces any
	// earlier one (a refreshed cookie, then a clear when its token fails).
	h := w.Header()
	lines := h.Values("Set-Cookie")
	kept := lines[:0:0]
	for _, l := range lines {
		if !strings.HasPrefix(l, name+"=") {
			kept = append(kept, l)
		}
	}
	h.Del("Set-Cookie")
	for _, l := range kept {
		h.Add("Set-Cookie", l)
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: j.secure})
}

func (j *cookieJar) clear(w http.ResponseWriter, name string) { j.write(w, name, "", 0) }

// readSession opens the session cookie. A cookie that is present but does not
// open is cleared and counts as absent.
func (j *cookieJar) readSession(w http.ResponseWriter, r *http.Request) (sessionData, bool) {
	var s sessionData
	c, err := r.Cookie(j.name)
	if err != nil {
		return s, false
	}
	if j.session.Open(j.name, c.Value, &s) != nil {
		j.clear(w, j.name)
		return sessionData{}, false
	}
	return s, true
}

// writeSession seals tokens into the session cookie. maxAge is Chabi's
// refresh_expires_in.
func (j *cookieJar) writeSession(w http.ResponseWriter, s sessionData, maxAge int64) error {
	v, err := j.session.Seal(j.name, &s)
	if err != nil {
		return err
	}
	if maxAge <= 0 {
		maxAge = defaultSessionMaxAge
	}
	j.write(w, j.name, v, int(maxAge))
	return nil
}

// readMFA opens the MFA cookie; an expired one does not open. The caller
// clears the cookie when it does not open.
func (j *cookieJar) readMFA(r *http.Request) (mfaData, bool) {
	var m mfaData
	c, err := r.Cookie(j.mfaName)
	if err != nil {
		return m, false
	}
	if j.mfa.Open(j.mfaName, c.Value, &m) != nil || j.now().Unix() >= m.ExpiresAt {
		return mfaData{}, false
	}
	return m, true
}

func (j *cookieJar) writeMFA(w http.ResponseWriter, m mfaData) error {
	v, err := j.mfa.Seal(j.mfaName, &m)
	if err != nil {
		return err
	}
	j.write(w, j.mfaName, v, mfaCookieSeconds)
	return nil
}

// hasCookie reports whether the request carried a cookie of that name.
func hasCookie(r *http.Request, name string) bool {
	_, err := r.Cookie(name)
	return err == nil
}
