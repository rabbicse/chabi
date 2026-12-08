// Package signin holds the sign-in app's browser sessions and token sealing.
package signin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"example.com/chabi-sso-example/internal/web"
)

// CookieName is the browser session cookie.
const CookieName = "__Host-signin"

// PendingLife is how long a pending authorization request stays valid.
const PendingLife = 10 * time.Minute

// Account is the signed-in user of a browser session.
type Account struct {
	Email       string
	SealedToken []byte
	ExpiresAt   time.Time
}

// Pending is an authorization request waiting for the user to sign in.
type Pending struct {
	Params   url.Values
	MFAToken string
	Created  time.Time
}

// Browser is one browser session.
type Browser struct {
	ID       string
	CSRF     string
	Account  *Account
	Requests map[string]*Pending
}

// Sessions is an in-memory session store.
type Sessions struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]*Browser
}

// NewSessions makes a store that reads time from now.
func NewSessions(now func() time.Time) *Sessions {
	return &Sessions{now: now, m: map[string]*Browser{}}
}

// Get returns the session named by the request cookie, or nil.
func (s *Sessions) Get(r *http.Request) *Browser {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[c.Value]
}

// Start creates a session and sets its cookie.
func (s *Sessions) Start(w http.ResponseWriter) *Browser {
	b := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), Requests: map[string]*Pending{}}
	s.mu.Lock()
	s.m[b.ID] = b
	s.mu.Unlock()
	web.SetCookie(w, CookieName, b.ID)
	return b
}

// Rotate gives the session a new ID (and CSRF token), keeping its account and
// pending requests. The old ID stops working.
func (s *Sessions) Rotate(w http.ResponseWriter, b *Browser) *Browser {
	s.mu.Lock()
	delete(s.m, b.ID)
	nb := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), Account: b.Account, Requests: b.Requests}
	s.m[nb.ID] = nb
	s.mu.Unlock()
	web.SetCookie(w, CookieName, nb.ID)
	return nb
}

// End removes the session and clears its cookie.
func (s *Sessions) End(w http.ResponseWriter, b *Browser) {
	s.mu.Lock()
	delete(s.m, b.ID)
	s.mu.Unlock()
	web.ClearCookie(w, CookieName)
}

// AddRequest stores a pending request under a new random ID and returns the ID.
func (s *Sessions) AddRequest(b *Browser, p *Pending) string {
	id := web.RandomID()
	p.Created = s.now()
	s.mu.Lock()
	b.Requests[id] = p
	s.mu.Unlock()
	return id
}

// TakeRequest removes and returns a pending request. It fails when the ID is
// unknown, already used, or older than PendingLife.
func (s *Sessions) TakeRequest(b *Browser, id string) (*Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := b.Requests[id]
	if !ok {
		return nil, false
	}
	delete(b.Requests, id)
	if s.now().Sub(p.Created) > PendingLife {
		return nil, false
	}
	return p, true
}

// Sealer encrypts tokens with AES-256-GCM.
type Sealer struct{ aead cipher.AEAD }

// NewSealer needs a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("signin: sealing key must be 32 bytes")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: g}, nil
}

// Seal returns nonce || ciphertext.
func (s *Sealer) Seal(token string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return s.aead.Seal(nonce, nonce, []byte(token), nil)
}

// Open reverses Seal and fails on any change to the bytes.
func (s *Sealer) Open(b []byte) (string, error) {
	n := s.aead.NonceSize()
	if len(b) < n {
		return "", errors.New("signin: sealed value too short")
	}
	p, err := s.aead.Open(nil, b[:n], b[n:], nil)
	if err != nil {
		return "", err
	}
	return string(p), nil
}
