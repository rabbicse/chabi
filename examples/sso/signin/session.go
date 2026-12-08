package main

// Browser sessions and token sealing for the sign-in app.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"example.com/chabi-sso-example/internal/web"
)

// DefaultCookieName is the browser session cookie unless SIGNIN_COOKIE says otherwise.
const DefaultCookieName = "__Host-signin"

// PendingLife is how long a pending authorization request stays valid.
const PendingLife = 10 * time.Minute

// IdleLife is how long a browser session survives without being used. When a
// signed-in browser is dropped, its sealed sso_token goes to Sessions.OnIdleDrop
// so the shared sign-in can still be ended.
const IdleLife = 8 * time.Hour

// MaxPending is the most pending requests one browser keeps; the oldest is dropped.
const MaxPending = 32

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
	Email    string // the email typed at the first step, kept for the MFA step
	Created  time.Time
}

// Browser is one browser session. ID and CSRF never change after creation (a
// rotation makes a new Browser); everything else is reached through Sessions
// methods, which hold the store lock.
type Browser struct {
	ID   string
	CSRF string

	account  *Account
	requests map[string]*Pending
	lastSeen time.Time
}

// Sessions is an in-memory session store.
type Sessions struct {
	mu     sync.Mutex
	now    func() time.Time
	cookie string
	m      map[string]*Browser

	// OnIdleDrop, when set, gets the sealed sso_tokens of signed-in browsers
	// dropped for being idle. It is called without the store lock.
	OnIdleDrop func(sealed [][]byte)
}

// NewSessions makes a store that reads time from now and names its cookie
// cookie (DefaultCookieName when empty). The name must start with __Host-.
func NewSessions(now func() time.Time, cookie string) *Sessions {
	if cookie == "" {
		cookie = DefaultCookieName
	}
	if !strings.HasPrefix(cookie, "__Host-") {
		panic("signin: cookie name must start with __Host-: " + cookie)
	}
	return &Sessions{now: now, cookie: cookie, m: map[string]*Browser{}}
}

// live reports whether b is still the stored session. Caller holds mu.
func (s *Sessions) live(b *Browser) bool {
	return b != nil && s.m[b.ID] == b
}

func (s *Sessions) idleExpired(b *Browser) bool {
	return s.now().Sub(b.lastSeen) > IdleLife
}

// dropIdle removes b and adds its sealed token, if it has an account, to
// sealed. Caller holds mu.
func (s *Sessions) dropIdle(b *Browser, sealed [][]byte) [][]byte {
	delete(s.m, b.ID)
	if b.account != nil {
		sealed = append(sealed, b.account.SealedToken)
	}
	return sealed
}

// idleDropped hands the tokens of dropped browsers on. Caller does not hold mu.
func (s *Sessions) idleDropped(sealed [][]byte) {
	if len(sealed) > 0 && s.OnIdleDrop != nil {
		s.OnIdleDrop(sealed)
	}
}

// Get returns the session named by the request cookie, or nil. A session idle
// for more than IdleLife is removed.
func (s *Sessions) Get(r *http.Request) *Browser {
	c, err := r.Cookie(s.cookie)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	b := s.m[c.Value]
	if b == nil {
		s.mu.Unlock()
		return nil
	}
	if s.idleExpired(b) {
		sealed := s.dropIdle(b, nil)
		s.mu.Unlock()
		s.idleDropped(sealed)
		return nil
	}
	b.lastSeen = s.now()
	s.mu.Unlock()
	return b
}

// Start creates a session and sets its cookie. It also drops idle sessions.
func (s *Sessions) Start(w http.ResponseWriter) *Browser {
	b := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), requests: map[string]*Pending{}, lastSeen: s.now()}
	var sealed [][]byte
	s.mu.Lock()
	for _, o := range s.m {
		if s.idleExpired(o) {
			sealed = s.dropIdle(o, sealed)
		}
	}
	s.m[b.ID] = b
	s.mu.Unlock()
	s.idleDropped(sealed)
	web.SetCookie(w, s.cookie, b.ID)
	return b
}

// Rotate gives the session a new ID and CSRF token, keeping its account and
// pending requests. The old ID and the old *Browser stop working; it returns
// nil if b was no longer live.
func (s *Sessions) Rotate(w http.ResponseWriter, b *Browser) *Browser {
	s.mu.Lock()
	if !s.live(b) {
		s.mu.Unlock()
		return nil
	}
	delete(s.m, b.ID)
	nb := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), account: b.account, requests: b.requests, lastSeen: s.now()}
	b.requests = nil
	b.account = nil
	s.m[nb.ID] = nb
	s.mu.Unlock()
	web.SetCookie(w, s.cookie, nb.ID)
	return nb
}

// End removes the session and clears its cookie.
func (s *Sessions) End(w http.ResponseWriter, b *Browser) {
	s.mu.Lock()
	if s.live(b) {
		delete(s.m, b.ID)
	}
	s.mu.Unlock()
	web.ClearCookie(w, s.cookie)
}

// Account returns the signed-in account, or nil.
func (s *Sessions) Account(b *Browser) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return nil
	}
	return b.account
}

// SetAccount sets the account (nil signs out). It reports false if b is no longer live.
func (s *Sessions) SetAccount(b *Browser, a *Account) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return false
	}
	b.account = a
	return true
}

// ErrStaleBrowser is returned for a Browser that is no longer in the store.
var ErrStaleBrowser = errors.New("signin: browser session is no longer valid")

// AddRequest stores a pending request under a new random ID and returns the
// ID. Expired requests are dropped first, and when MaxPending would be exceeded
// the oldest goes.
func (s *Sessions) AddRequest(b *Browser, p *Pending) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return "", ErrStaleBrowser
	}
	now := s.now()
	for id, o := range b.requests {
		if now.Sub(o.Created) > PendingLife {
			delete(b.requests, id)
		}
	}
	for len(b.requests) >= MaxPending {
		oldest, first := "", true
		var at time.Time
		for id, o := range b.requests {
			if first || o.Created.Before(at) {
				oldest, at, first = id, o.Created, false
			}
		}
		delete(b.requests, oldest)
	}
	id := web.RandomID()
	p.Created = now
	b.requests[id] = p
	return id, nil
}

// HasRequest reports whether a pending request is stored, without taking it.
func (s *Sessions) HasRequest(b *Browser, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return false
	}
	_, ok := b.requests[id]
	return ok
}

// TakeRequest removes and returns a pending request. It fails when b is stale,
// the ID is unknown or already used, or the request is older than PendingLife.
func (s *Sessions) TakeRequest(b *Browser, id string) (*Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return nil, false
	}
	p, ok := b.requests[id]
	if !ok {
		return nil, false
	}
	delete(b.requests, id)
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
