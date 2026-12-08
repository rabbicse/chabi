package main

// Browser sessions for the web app. Everything about a browser (its sign-in
// attempts and, once signed in, its tokens) stays here on the server; the
// browser only holds a random session ID in a cookie.

import (
	"net/http"
	"sync"
	"time"

	"example.com/chabi-sso-example/internal/web"
)

// AttemptLife is how long a sign-in attempt (state, nonce, PKCE verifier) stays valid.
const AttemptLife = 10 * time.Minute

// IdleLife is how long a browser session survives without being used.
const IdleLife = 8 * time.Hour

// MaxAttempts is the most sign-in attempts one browser keeps; the oldest is dropped.
const MaxAttempts = 16

// Attempt is one sign-in started at /login, found again by its state.
type Attempt struct {
	Nonce    string
	Verifier string
	Created  time.Time
}

// Account is the signed-in user and the tokens Chabi gave for them. It is
// never changed in place: a refresh stores a new Account.
type Account struct {
	Email        string
	Subject      string
	AccessToken  string
	RefreshToken string
}

// Browser is one browser session. ID and CSRF never change (a rotation makes a
// new Browser); the other fields are reached through Sessions methods, which
// hold the store lock.
type Browser struct {
	ID   string
	CSRF string

	// ops is held while this session's tokens are used with Chabi (refresh
	// and sign-out), so two tabs never send the same refresh token twice.
	ops sync.Mutex

	account  *Account
	attempts map[string]*Attempt
	lastSeen time.Time
}

// Sessions is an in-memory session store.
type Sessions struct {
	mu     sync.Mutex
	now    func() time.Time
	cookie string
	m      map[string]*Browser
}

// NewSessions makes a store that names its cookie cookie, which must start
// with __Host- (checked when the cookie is set).
func NewSessions(now func() time.Time, cookie string) *Sessions {
	return &Sessions{now: now, cookie: cookie, m: map[string]*Browser{}}
}

func (s *Sessions) live(b *Browser) bool { return b != nil && s.m[b.ID] == b }

func (s *Sessions) idleExpired(b *Browser) bool { return s.now().Sub(b.lastSeen) > IdleLife }

// Get returns the session named by the request cookie, or nil.
func (s *Sessions) Get(r *http.Request) *Browser {
	c, err := r.Cookie(s.cookie)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[c.Value]
	if b == nil {
		return nil
	}
	if s.idleExpired(b) {
		delete(s.m, b.ID)
		return nil
	}
	b.lastSeen = s.now()
	return b
}

// Start creates a signed-out session and sets its cookie. It also drops idle sessions.
func (s *Sessions) Start(w http.ResponseWriter) *Browser {
	b := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), attempts: map[string]*Attempt{}, lastSeen: s.now()}
	s.mu.Lock()
	for id, o := range s.m {
		if s.idleExpired(o) {
			delete(s.m, id)
		}
	}
	s.m[b.ID] = b
	s.mu.Unlock()
	web.SetCookie(w, s.cookie, b.ID)
	return b
}

// SignIn replaces b with a new session (new ID and CSRF token) holding a,
// keeping b's other pending attempts. The old ID stops working. It returns
// nil if b is no longer live.
func (s *Sessions) SignIn(w http.ResponseWriter, b *Browser, a *Account) *Browser {
	s.mu.Lock()
	if !s.live(b) {
		s.mu.Unlock()
		return nil
	}
	delete(s.m, b.ID)
	nb := &Browser{ID: web.RandomID(), CSRF: web.RandomID(), account: a, attempts: b.attempts, lastSeen: s.now()}
	b.attempts, b.account = nil, nil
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

// SetAccount replaces the account. It reports false if b is no longer live.
func (s *Sessions) SetAccount(b *Browser, a *Account) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return false
	}
	b.account = a
	return true
}

// AddAttempt stores a sign-in attempt under its state. Expired attempts are
// dropped first, and the oldest goes when MaxAttempts would be exceeded.
func (s *Sessions) AddAttempt(b *Browser, state string, a *Attempt) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) {
		return false
	}
	now := s.now()
	for k, o := range b.attempts {
		if now.Sub(o.Created) > AttemptLife {
			delete(b.attempts, k)
		}
	}
	for len(b.attempts) >= MaxAttempts {
		oldest, first := "", true
		var at time.Time
		for k, o := range b.attempts {
			if first || o.Created.Before(at) {
				oldest, at, first = k, o.Created, false
			}
		}
		delete(b.attempts, oldest)
	}
	a.Created = now
	b.attempts[state] = a
	return true
}

// TakeAttempt removes and returns the attempt for state. It fails when b is
// nil or stale, the state is unknown or already used, or the attempt expired.
func (s *Sessions) TakeAttempt(b *Browser, state string) (*Attempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(b) || state == "" {
		return nil, false
	}
	a, ok := b.attempts[state]
	if !ok {
		return nil, false
	}
	delete(b.attempts, state)
	if s.now().Sub(a.Created) > AttemptLife {
		return nil, false
	}
	return a, true
}
