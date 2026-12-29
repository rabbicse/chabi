package chabi

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

// time.Sleep in these tests is always in a synctest bubble, where it moves the bubble's
// clock when every other goroutine waits. Nothing waits for real time.

const accessTTL = 15 * time.Minute

// testAPI is a SessionAPI in memory. As in Chabi, a refresh token works once: one that is
// sent again after it was used up, or while it is being exchanged, fails the test.
type testAPI struct {
	t *testing.T
	// takes is how long a call takes. onRefresh, when set, runs when a refresh has arrived.
	takes     time.Duration
	onRefresh func(ctx context.Context)

	mu        sync.Mutex
	refreshed []string // the tokens of the refreshes, in the order they came
	loggedOut []string
	issued    int
	running   map[string]bool
	spent     map[string]bool
	failures  []error       // for the next refreshes; the token is used up only by a refusal
	alter     func(*Tokens) // changes the answer of every refresh
	down      bool          // Logout fails
}

var errDown = unavailable(CodeUnavailable, "POST /api/v1/auth/logout: no answer", nil)

func newTestAPI(t *testing.T) *testAPI {
	return &testAPI{t: t, takes: time.Second, running: map[string]bool{}, spent: map[string]bool{}}
}

// signIn gives the tokens of a sign-in: access-<session>-<number> and so on.
func (a *testAPI) signIn(session string) *Tokens {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.issue(session)
}

func (a *testAPI) issue(session string) *Tokens {
	a.issued++
	token := func(kind string) Secret { return NewSecret(fmt.Sprintf("%s-%s-%d", kind, session, a.issued)) }
	return &Tokens{
		AccessToken: token("access"), RefreshToken: token("refresh"), IDToken: token("id"),
		ExpiresIn: accessTTL, ExpiresAt: time.Now().Add(accessTTL), SessionID: session,
	}
}

func (a *testAPI) Refresh(ctx context.Context, refreshToken Secret) (*Tokens, error) {
	token := refreshToken.Reveal()
	a.mu.Lock()
	a.refreshed = append(a.refreshed, token)
	if a.running[token] {
		a.t.Errorf("%s was sent while it was being exchanged", token)
	}
	a.running[token] = true
	a.mu.Unlock()
	if a.onRefresh != nil {
		a.onRefresh(ctx)
	}
	select {
	case <-time.After(a.takes):
	case <-ctx.Done(): // too late: the request has arrived, and uses the token up
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.running, token)
	if a.spent[token] {
		a.t.Errorf("%s was sent again after it was used up", token)
		return nil, apiError(401, CodeRefreshTokenReused, "refresh token was already used", nil)
	}
	if len(a.failures) > 0 {
		err := a.failures[0]
		a.failures = a.failures[1:]
		a.spent[token] = endsSession(err) != nil
		return nil, err
	}
	a.spent[token] = true
	if ctx.Err() != nil {
		return nil, unavailable(CodeUnavailable, "POST /api/v1/auth/refresh: no answer", ctx.Err())
	}
	tokens := a.issue(strings.Split(token, "-")[1])
	if a.alter != nil {
		a.alter(tokens)
	}
	return tokens, nil
}

func (a *testAPI) Logout(ctx context.Context, refreshToken Secret) error {
	select {
	case <-time.After(a.takes):
	case <-ctx.Done():
		return unavailable(CodeUnavailable, "POST /api/v1/auth/logout: no answer", ctx.Err())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loggedOut = append(a.loggedOut, refreshToken.Reveal())
	if a.down {
		return errDown
	}
	return nil
}

// failNext makes the next refresh fail.
func (a *testAPI) failNext(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failures = []error{err}
}

// allowsAgain accepts tokens that were sent before. What becomes of one is for Chabi to judge.
func (a *testAPI) allowsAgain() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.running)
	clear(a.spent)
}

// sent checks which tokens were sent to be exchanged, since the start.
func (a *testAPI) sent(what string, want ...string) {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.Equal(a.refreshed, want) {
		a.t.Errorf("%s: refreshed with %q, want %q", what, a.refreshed, want)
	}
}

// revoked checks which tokens were sent to be revoked, since the start.
func (a *testAPI) revoked(what string, want ...string) {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.Equal(a.loggedOut, want) {
		a.t.Errorf("%s: signed out at Chabi with %q, want %q", what, a.loggedOut, want)
	}
}

// testStore is a store that notes what it is given, and whose methods can fail.
type testStore struct {
	takes time.Duration // how long a save takes

	mu     sync.Mutex
	kept   string
	saved  []string
	broken []string // the methods that fail
}

var (
	errLoad  = errors.New("cannot load")
	errSave  = errors.New("cannot save")
	errClear = errors.New("cannot clear")
	errLock  = errors.New("cannot lock")
)

// breaks makes these methods fail from now on, and no others.
func (s *testStore) breaks(methods ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = methods
}

func (s *testStore) Load(context.Context) (Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.broken, "load") {
		return Secret{}, errLoad
	}
	return NewSecret(s.kept), nil
}

func (s *testStore) Save(ctx context.Context, refreshToken Secret) error {
	select {
	case <-time.After(s.takes):
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = append(s.saved, refreshToken.Reveal())
	if slices.Contains(s.broken, "save") {
		return errSave
	}
	s.kept = refreshToken.Reveal()
	return nil
}

func (s *testStore) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if slices.Contains(s.broken, "clear") {
		return errClear
	}
	s.kept = ""
	return nil
}

func (s *testStore) has(t *testing.T, what, want string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept != want {
		t.Errorf("%s: the store has %q, want %q", what, s.kept, want)
	}
}

type lockFunc = func(context.Context, func(context.Context) error) error

// plainLock is enough for one session, which does one thing at a time.
func plainLock(ctx context.Context, run func(context.Context) error) error { return run(ctx) }

// newLock is a lock for sessions that share a store. The context it passes on ends when the
// caller's does, and when the lock is given back.
func newLock() lockFunc {
	held := make(chan struct{}, 1)
	return func(ctx context.Context, run func(context.Context) error) error {
		held <- struct{}{}
		defer func() { <-held }()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return run(ctx)
	}
}

func newSession(t *testing.T, api SessionAPI, config SessionConfig) *Session {
	t.Helper()
	s, err := NewSession(api, config)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// inBubble runs a test with a session that is signed in as "a", with access-a-1 and
// refresh-a-1.
func inBubble(t *testing.T, config SessionConfig, run func(t *testing.T, s *Session, api *testAPI, store *testStore)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		api, store := newTestAPI(t), &testStore{}
		config.Store = store
		s := newSession(t, api, config)
		returned(t, "Adopt", s.Adopt(t.Context(), api.signIn("a")), nil)
		run(t, s, api, store)
	})
}

// withAndWithoutALock is inBubble for both.
func withAndWithoutALock(t *testing.T, run func(t *testing.T, s *Session, api *testAPI, store *testStore)) {
	t.Helper()
	for name, lock := range map[string]lockFunc{"no lock": nil, "a lock": plainLock} {
		t.Run(name, func(t *testing.T) { inBubble(t, SessionConfig{Lock: lock}, run) })
	}
}

func returned(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: the error is %v, want %v", what, got, want)
	}
}

func givesToken(t *testing.T, what string, s *Session, want string) {
	t.Helper()
	token, err := s.AccessToken(t.Context())
	if err != nil || token.Reveal() != want {
		t.Errorf("%s: got %q (%v), want %q", what, token.Reveal(), err, want)
	}
}

// replaces has the access token replaced, and checks the new one and the error.
func replaces(t *testing.T, what string, s *Session, rejected, want string, wantErr error) {
	t.Helper()
	token, err := s.ReplaceAccessToken(t.Context(), NewSecret(rejected))
	if !errors.Is(err, wantErr) || token.Reveal() != want {
		t.Errorf("%s: %s was replaced by %q (%v), want %q (%v)", what, rejected, token.Reveal(), err, want, wantErr)
	}
}

func isSignedOut(t *testing.T, what string, s *Session) {
	t.Helper()
	token, err := s.AccessToken(t.Context())
	if !errors.Is(err, ErrSignedOut) || token.Reveal() != "" {
		t.Errorf("%s: got %q (%v), want ErrSignedOut", what, token.Reveal(), err)
	}
	hasSession(t, what, s, false)
}

func hasSession(t *testing.T, what string, s *Session, want bool) {
	t.Helper()
	if got, err := s.HasSession(t.Context()); err != nil || got != want {
		t.Errorf("%s: HasSession is %t (%v), want %t", what, got, err, want)
	}
}

// sessionOf signs the fake's user in, and gives the session and the tokens of the sign-in.
func sessionOf(t *testing.T, c *fakechabi.Chabi, client *PublicClient, config SessionConfig) (*Session, *Tokens) {
	t.Helper()
	s := must(client.Session(config))(t)
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), tokens), nil)
	return s, tokens
}

func refreshesAre(t *testing.T, c *fakechabi.Chabi, want int) {
	t.Helper()
	if n := len(c.RequestsTo(fakechabi.Refresh)); n != want {
		t.Errorf("Chabi got %d refreshes, want %d", n, want)
	}
}

func TestTheAccessTokenIsReusedUntilItIsAboutToExpire(t *testing.T) {
	for name, c := range map[string]struct{ skew, left time.Duration }{
		"the default": {0, 30 * time.Second}, "a longer skew": {5 * time.Minute, 5 * time.Minute}, "none": {-1, 0},
	} {
		inBubble(t, SessionConfig{RefreshSkew: c.skew}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			givesToken(t, name, s, "access-a-1")
			time.Sleep(accessTTL - c.left - time.Nanosecond)
			givesToken(t, name+", just before", s, "access-a-1")
			api.sent(name + ", just before")
			time.Sleep(time.Nanosecond)
			givesToken(t, name+", at the time", s, "access-a-2")
			givesToken(t, name+", again", s, "access-a-2")
			api.sent(name, "refresh-a-1")
			store.has(t, name, "refresh-a-2")

			// One that an API refused is replaced although it is fresh, but not a second time.
			replaces(t, name, s, "access-a-1", "access-a-2", nil)
			replaces(t, name, s, "access-a-2", "access-a-3", nil)
			api.sent(name, "refresh-a-1", "refresh-a-2")
		})
	}

	// With Chabi, and on the client's clock: the one that ExpiresAt is worked out with.
	c := fakechabi.New(t)
	now := time.Now()
	client := newPublic(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID, Now: func() time.Time { return now }})
	s, tokens := sessionOf(t, c, client, SessionConfig{})
	now = now.Add(accessTTL - 31*time.Second)
	givesToken(t, "31 seconds left", s, tokens.AccessToken.Reveal())
	now = now.Add(time.Second)
	next := must(s.AccessToken(t.Context()))(t)
	if next.Reveal() == tokens.AccessToken.Reveal() {
		t.Error("30 seconds left: the token was not refreshed")
	}
	must(client.Profile(t.Context(), next))(t)
	sentTo(t, c, fakechabi.Refresh, map[string]any{"client_id": c.ClientID, "refresh_token": tokens.RefreshToken.Reveal()})
}

func TestExpiryUsesTheWallClock(t *testing.T) {
	// Not in a bubble, and with the default clock: the real time.Now has a monotonic reading,
	// which may stand still while a computer sleeps.
	now := time.Now()
	if now == now.Round(0) {
		t.Fatal("time.Now has no monotonic reading, so this test shows nothing")
	}
	c := fakechabi.New(t)
	s, tokens := sessionOf(t, c, publicOf(t, c), SessionConfig{})
	if tokens.ExpiresAt != tokens.ExpiresAt.Round(0) {
		t.Error("Tokens.ExpiresAt has a monotonic reading")
	}
	tokens.ExpiresAt = now.Add(time.Hour) // as an application may set it
	returned(t, "Adopt", s.Adopt(t.Context(), tokens), nil)
	if held := s.held.expiresAt; held != held.Round(0) || !held.Equal(tokens.ExpiresAt) {
		t.Errorf("the expiry %v is kept as %v", tokens.ExpiresAt, held)
	}
}

func TestConcurrentCallersShareOneRefresh(t *testing.T) {
	// together makes 50 calls at once. All must get one token, and not the old one.
	together := func(t *testing.T, what, old string, call func() (Secret, error)) {
		t.Helper()
		var all sync.WaitGroup
		got := make([]string, 50)
		for i := range got {
			all.Go(func() {
				token, err := call()
				if err != nil {
					t.Errorf("%s: %v", what, err)
				}
				got[i] = token.Reveal()
			})
		}
		all.Wait()
		if got = slices.Compact(got); len(got) != 1 || got[0] == "" || got[0] == old {
			t.Errorf("%s: the callers got %q", what, got)
		}
	}
	withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		store.takes = time.Second
		time.Sleep(accessTTL)
		together(t, "AccessToken", "access-a-1", func() (Secret, error) { return s.AccessToken(t.Context()) })
		api.sent("AccessToken", "refresh-a-1")
		refused := NewSecret("access-a-2")
		together(t, "ReplaceAccessToken", refused.Reveal(), func() (Secret, error) { return s.ReplaceAccessToken(t.Context(), refused) })
		api.sent("ReplaceAccessToken", "refresh-a-1", "refresh-a-2")
		store.has(t, "ReplaceAccessToken", "refresh-a-3")
	})

	c := fakechabi.New(t)
	c.Delay(fakechabi.Refresh, 20*time.Millisecond) // makes a second refresh likelier, no more
	s, tokens := sessionOf(t, c, publicOf(t, c), SessionConfig{})
	together(t, "Chabi", tokens.AccessToken.Reveal(), func() (Secret, error) {
		_ = fmt.Sprintf("%+v", s) // an application may log it: the race detector looks on
		return s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
	})
	refreshesAre(t, c, 1)
}

type callerKey struct{}

func TestACancelledCallerDoesNotLoseTheRotatedToken(t *testing.T) {
	withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		caller := context.WithValue(t.Context(), callerKey{}, "caller-1")
		api.takes, store.takes = 2*time.Second, 2*time.Second
		api.onRefresh = func(ctx context.Context) {
			if ctx.Value(callerKey{}) != "caller-1" {
				t.Error("the refresh does not have the values of the caller's context")
			}
		}
		time.Sleep(accessTTL)
		ctx, cancel := context.WithCancel(caller)
		time.AfterFunc(time.Second, cancel)
		takes(t, time.Second, func() {
			token, err := s.AccessToken(ctx)
			if !errors.Is(err, context.Canceled) || token.Reveal() != "" {
				t.Errorf("the caller that went got %q (%v)", token.Reveal(), err)
			}
		})
		// One second more for the answer, and two for the store.
		takes(t, 3*time.Second, func() { givesToken(t, "the next call", s, "access-a-2") })
		store.has(t, "the next call", "refresh-a-2")
		api.sent("the next call", "refresh-a-1")

		// The caller goes while the token is being saved. HasSession waits for the rest, for a
		// program that is about to exit.
		ctx, cancel = context.WithTimeout(caller, 3*time.Second)
		defer cancel()
		_, err := s.ReplaceAccessToken(ctx, NewSecret("access-a-2"))
		returned(t, "during the save", err, context.DeadlineExceeded)
		store.has(t, "during the save", "refresh-a-2")
		hasSession(t, "during the save", s, true)
		store.has(t, "after HasSession", "refresh-a-3")
		api.sent("after HasSession", "refresh-a-1", "refresh-a-2")
	})

	// A context that ends before the turn comes starts nothing.
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		time.Sleep(accessTTL)
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		for range 100 { // select takes either of two that are ready
			_, err := s.AccessToken(ended)
			returned(t, "AccessToken with a context that has ended", err, context.Canceled)
			_, err = s.HasSession(ended)
			returned(t, "HasSession with a context that has ended", err, context.Canceled)
			returned(t, "Adopt with a context that has ended", s.Adopt(ended, api.signIn("b")), context.Canceled)
		}
		synctest.Wait()
		api.sent("a context that has ended")
		store.has(t, "a context that has ended", "refresh-a-1")

		api.takes = 10 * time.Second
		go s.AccessToken(t.Context())
		synctest.Wait()
		brief, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var all sync.WaitGroup
		all.Go(func() {
			_, err := s.ReplaceAccessToken(brief, NewSecret("access-a-1"))
			returned(t, "ReplaceAccessToken behind a refresh", err, context.DeadlineExceeded)
		})
		all.Go(func() {
			_, err := s.HasSession(brief)
			returned(t, "HasSession behind a refresh", err, context.DeadlineExceeded)
		})
		all.Go(func() {
			returned(t, "Adopt behind a refresh", s.Adopt(brief, api.signIn("b")), context.DeadlineExceeded)
		})
		takes(t, time.Second, all.Wait)
		if token := must(s.AccessToken(t.Context()))(t); !strings.HasPrefix(token.Reveal(), "access-a-") {
			t.Errorf("a sign-in whose caller had gone was taken: %s", token.Reveal())
		}
		api.sent("those behind a refresh", "refresh-a-1")
	})

	// An Adopt that has begun tells its caller how it ended.
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		store.takes = 2 * time.Second
		brief, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		takes(t, 2*time.Second, func() { returned(t, "Adopt", s.Adopt(brief, api.signIn("b")), nil) })
		store.has(t, "Adopt", "refresh-b-2")
	})

	// With net/http in between, which cuts a request off when its context ends.
	c := fakechabi.New(t)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	client := newPublic(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID, HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == fakechabi.Refresh {
			close(arrived)
			<-goOn
		}
		return http.DefaultTransport.RoundTrip(r)
	})}})
	store := NewMemoryStore()
	s, tokens := sessionOf(t, c, client, SessionConfig{Store: store})
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-arrived; cancel() }()
	_, err := s.ReplaceAccessToken(ctx, tokens.AccessToken)
	returned(t, "Chabi", err, context.Canceled)
	close(goOn)
	next := must(s.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)
	must(client.Profile(t.Context(), next))(t)
	refreshesAre(t, c, 1)
	if kept := must(store.Load(t.Context()))(t).Reveal(); kept == "" || kept == tokens.RefreshToken.Reveal() {
		t.Error("the store does not have the new token")
	}
}

// refreshErrors are the errors of a refresh, and which *Error in each of them ends the session,
// or nil. A Session and a RefreshGate have the same rule.
func refreshErrors() map[string]struct {
	err  error
	ends *Error
} {
	answer := func(status int, code string) *Error { return apiError(status, code, "m", nil) }
	refused, reused := answer(401, CodeInvalidRefreshToken), answer(401, CodeRefreshTokenReused)
	grant, disabled := answer(400, CodeInvalidGrant), answer(403, CodeAccountDisabled)
	return map[string]struct {
		err  error
		ends *Error
	}{
		"invalid":           {refused, refused},
		"reused":            {reused, reused},
		"invalid grant":     {grant, grant},
		"disabled":          {disabled, disabled},
		"wrapped":           {fmt.Errorf("refresh: %w", refused), refused},
		"rate limited":      {answer(429, CodeRateLimited), nil},
		"invalid client":    {answer(401, CodeInvalidClient), nil},
		"internal error":    {answer(500, CodeInternalError), nil},
		"no error code":     {answer(503, CodeUnexpected), nil},
		"forbidden":         {answer(403, CodeForbidden), nil},
		"unauthenticated":   {answer(401, CodeUnauthenticated), nil},
		"the SDK's code":    {answer(400, CodeSignedOut), nil},
		"no answer":         {unavailable(CodeUnavailable, "m", nil), nil},
		"not Chabi's":       {unavailable(CodeInvalidResponse, "m", nil), nil},
		"another kind":      {unavailable(CodeInvalidGrant, "m", nil), nil},
		"the application's": {errors.New(CodeInvalidGrant), nil},
	}
}

func TestOnlyARefusedRefreshSignsOut(t *testing.T) {
	for name, c := range refreshErrors() {
		onlyARefusal(t, name, c.err, c.ends)
	}

	c := fakechabi.New(t)
	store := &testStore{}
	s, tokens := sessionOf(t, c, publicOf(t, c), SessionConfig{Store: store})
	c.FailNext(fakechabi.Refresh, 503, fakechabi.Failure{})
	_, err := s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
	failed(t, err, ErrAPI, CodeInternalError)
	store.has(t, "a 503", tokens.RefreshToken.Reveal())
	next := must(s.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)
	c.Disable(c.User.Email)
	_, err = s.ReplaceAccessToken(t.Context(), next)
	if cause, _ := errors.Unwrap(failed(t, err, ErrSignedOut, CodeSignedOut)).(*Error); cause == nil || cause.Code != CodeAccountDisabled {
		t.Errorf("a disabled user: the cause is %v", cause)
	}
	store.has(t, "a disabled user", "")
	isSignedOut(t, "a disabled user", s)
	refreshesAre(t, c, 3)
}

// onlyARefusal has a refresh fail with err. The session must end because of ends, or stay
// when that is nil.
func onlyARefusal(t *testing.T, name string, err error, ends *Error) {
	t.Helper()
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		time.Sleep(accessTTL)
		api.failNext(err)
		_, got := s.AccessToken(t.Context())
		if ends == nil {
			if !errors.Is(got, err) || errors.Is(got, ErrSignedOut) {
				t.Errorf("%s: the error is %v", name, got)
			}
			store.has(t, name, "refresh-a-1")
			hasSession(t, name, s, true)
			givesToken(t, name, s, "access-a-2") // the next call tries again
			api.sent(name, "refresh-a-1", "refresh-a-1")
			return
		}
		if e := failed(t, got, ErrSignedOut, CodeSignedOut); errors.Unwrap(e) != error(ends) || !errors.Is(got, ErrAPI) {
			t.Errorf("%s: the cause is %v", name, errors.Unwrap(e))
		}
		store.has(t, name, "")
		isSignedOut(t, name, s)
		api.sent(name, "refresh-a-1")

		// In a store that cannot be cleared the dead token stays, and is not taken from it.
		returned(t, name, s.Adopt(t.Context(), api.signIn("b")), nil)
		store.breaks("clear")
		api.failNext(err)
		replaces(t, name, s, "access-b-2", "", ErrSignedOut)
		store.has(t, name, "refresh-b-2")
		isSignedOut(t, name+", in a store that cannot be cleared", s)
		api.sent(name, "refresh-a-1", "refresh-b-2")
	})
}

func TestARefreshTokenIsNeverSentTwice(t *testing.T) {
	random := func(below int64) int64 {
		n, err := rand.Int(rand.Reader, big.NewInt(below))
		if err != nil {
			t.Error(err)
			return 0
		}
		return n.Int64()
	}
	// 200 random steps on 8 goroutines, twenty times. testAPI is what checks.
	refreshes := 0
	for range 20 {
		inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			var all sync.WaitGroup
			for worker := range 8 {
				all.Go(func() {
					var token Secret
					for range 25 {
						time.Sleep(time.Duration(random(int64(10 * time.Second))))
						ctx, cancel := context.WithTimeout(t.Context(), time.Duration(random(int64(5*time.Second))))
						switch random(13) {
						case 0:
							s.SignOut(ctx)
						case 1, 2:
							s.Adopt(ctx, api.signIn(fmt.Sprint("user", worker)))
						case 3:
							s.HasSession(ctx)
						case 4:
							api.failNext(apiError(503, CodeInternalError, "m", nil))
						case 5:
							var broken []string
							for _, method := range []string{"load", "save", "clear"} {
								if random(3) == 0 {
									broken = append(broken, method)
								}
							}
							store.breaks(broken...)
						case 6, 7:
							if next, err := s.AccessToken(ctx); err == nil {
								token = next
							}
						default:
							if next, err := s.ReplaceAccessToken(ctx, token); err == nil {
								token = next
							}
						}
						cancel()
					}
				})
			}
			all.Wait()
			s.HasSession(t.Context()) // waits for a refresh whose caller has gone
			refreshes += len(api.refreshed)
		})
	}
	if refreshes < 50 {
		t.Errorf("only %d refreshes, which shows little", refreshes)
	}

	// net/http sends some requests again by itself when a connection that was used before
	// turns out to be closed. A refresh must not be one of them.
	c := fakechabi.New(t)
	store := &testStore{}
	client := newPublic(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID, HTTPClient: &http.Client{Transport: &http.Transport{}}})
	s, tokens := sessionOf(t, c, client, SessionConfig{Store: store})
	c.DropNext(fakechabi.Refresh)
	usedBefore := false
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { usedBefore = i.Reused }})
	_, err := s.ReplaceAccessToken(ctx, tokens.AccessToken)
	failed(t, err, ErrUnavailable, CodeUnavailable)
	refreshesAre(t, c, 1)
	if !usedBefore {
		t.Error("the connection was a new one, so this shows nothing")
	}
	// The known limit: the token is used up although no answer came, so the next call is a
	// second use, and ends the session.
	store.has(t, "a lost answer", tokens.RefreshToken.Reveal())
	_, err = s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
	failed(t, err, ErrSignedOut, CodeSignedOut)
	store.has(t, "a second use", "")
}

func TestWaitersShareAFailedRefresh(t *testing.T) {
	for name, failure := range map[string]error{
		"a 503": apiError(503, CodeInternalError, "m", nil), "a refusal": apiError(401, CodeInvalidRefreshToken, "m", nil), "the application's": errors.New("x"),
	} {
		inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, _ *testStore) {
			time.Sleep(accessTTL)
			for round := 1; round <= 2; round++ { // the second one is a failure of its own
				api.failNext(failure)
				var all sync.WaitGroup
				for range 10 {
					all.Go(func() {
						_, err := s.AccessToken(t.Context())
						returned(t, name, err, failure)
					})
				}
				takes(t, time.Second, all.Wait)
				if n := len(api.refreshed); n != round {
					t.Errorf("%s: %d refreshes after round %d", name, n, round)
				}
				if name == "a refusal" {
					returned(t, name, s.Adopt(t.Context(), api.signIn("a")), nil)
					time.Sleep(accessTTL)
				}
			}
			if name != "a refusal" { // a call that comes later is not told of the old failure
				givesToken(t, name, s, "access-a-2")
			}
		})
	}
}

func TestTheRotatedTokenIsSavedBeforeItIsUsed(t *testing.T) {
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, _ *testAPI, store *testStore) {
		time.Sleep(accessTTL)
		store.takes = 5 * time.Second
		var all sync.WaitGroup
		for range 3 {
			all.Go(func() {
				givesToken(t, "a slow store", s, "access-a-2")
				store.has(t, "when the access token is handed out", "refresh-a-2")
			})
		}
		takes(t, 6*time.Second, all.Wait)
	})
	withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		store.breaks("save")
		replaces(t, "save fails", s, "access-a-1", "", errSave)
		store.has(t, "save fails", "") // the used token is not left for the next start
		givesToken(t, "from memory", s, "access-a-2")
		replaces(t, "save fails again", s, "access-a-2", "", errSave)
		store.breaks("save", "clear")
		replaces(t, "clear fails too", s, "access-a-3", "", errSave)
		store.breaks()
		replaces(t, "a store that works again", s, "access-a-4", "access-a-5", nil)
		store.has(t, "a store that works again", "refresh-a-5")
		api.sent("in all", "refresh-a-1", "refresh-a-2", "refresh-a-3", "refresh-a-4")
	})
}

func TestTheStoreGetsOnlyRefreshTokens(t *testing.T) {
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		replaces(t, "a refresh", s, "access-a-1", "access-a-2", nil)
		api.failNext(errDown)
		replaces(t, "no answer", s, "access-a-2", "", errDown)
		returned(t, "SignOut", s.SignOut(t.Context()), nil)
		if want := []string{"refresh-a-1", "refresh-a-2"}; !slices.Equal(store.saved, want) {
			t.Errorf("the store was given %q, want %q", store.saved, want)
		}
	})
}

func TestARefreshAnswerWithoutARefreshTokenEndsTheSession(t *testing.T) {
	for name, lose := range map[string]func(*Tokens){
		"no refresh token": func(t *Tokens) { t.RefreshToken = Secret{} },
		"no access token":  func(t *Tokens) { t.AccessToken = Secret{} },
		"no expiry":        func(t *Tokens) { t.ExpiresAt = time.Time{} },
	} {
		inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			// In a sign-in it is refused, and what was there stays.
			bad := api.signIn("b")
			lose(bad)
			if err := s.Adopt(t.Context(), bad); err == nil {
				t.Errorf("%s: such a sign-in was taken", name)
			} else {
				noMarkerIn(t, err, "access-b", "refresh-b", "id-b")
			}
			store.has(t, name, "refresh-a-1")
			givesToken(t, name, s, "access-a-1")

			// In a refresh the token is used up, so it is not sent again.
			api.alter = lose
			_, err := s.ReplaceAccessToken(t.Context(), NewSecret("access-a-1"))
			if e := failed(t, err, ErrSignedOut, CodeSignedOut); errors.Unwrap(e) != nil {
				t.Errorf("%s: the cause is %v", name, errors.Unwrap(e))
			}
			store.has(t, name, "")
			isSignedOut(t, name, s)
			api.sent(name, "refresh-a-1")
			if !slices.Equal(store.saved, []string{"refresh-a-1"}) {
				t.Errorf("%s: the store was given %q", name, store.saved)
			}
		})
	}
	inBubble(t, SessionConfig{}, func(t *testing.T, s *Session, _ *testAPI, store *testStore) {
		if s.Adopt(t.Context(), nil) == nil {
			t.Error("nil was taken for the tokens of a sign-in")
		}
		store.has(t, "nil", "refresh-a-1")
	})
	isSignedOut(t, "an API that gives nil and no error", newSession(t, emptyAPI{}, SessionConfig{Store: &testStore{kept: "refresh-a-1"}}))

	c := fakechabi.New(t)
	store := &testStore{}
	s, tokens := sessionOf(t, c, publicOf(t, c), SessionConfig{Store: store})
	c.AlterNext(fakechabi.Refresh, func(data map[string]any) { delete(data, "refresh_token") })
	_, err := s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
	failed(t, err, ErrSignedOut, CodeSignedOut)
	store.has(t, "Chabi", "")
	isSignedOut(t, "Chabi", s)
	refreshesAre(t, c, 1)
}

type emptyAPI struct{}

func (emptyAPI) Refresh(context.Context, Secret) (*Tokens, error) { return nil, nil }
func (emptyAPI) Logout(context.Context, Secret) error             { return nil }

func TestASessionResumesFromTheStore(t *testing.T) {
	inBubble(t, SessionConfig{}, func(t *testing.T, _ *Session, api *testAPI, store *testStore) {
		s := newSession(t, api, SessionConfig{Store: store})
		hasSession(t, "after a restart", s, true)
		api.sent("HasSession")

		// A store that cannot be read is not the end of the session.
		store.breaks("load")
		_, err := s.HasSession(t.Context())
		returned(t, "HasSession, load fails", err, errLoad)
		_, err = s.AccessToken(t.Context())
		returned(t, "AccessToken, load fails", err, errLoad)
		store.breaks()
		givesToken(t, "after a restart", s, "access-a-2")
		store.has(t, "after a restart", "refresh-a-2")
		api.sent("after a restart", "refresh-a-1")

		// A sign-out needs no refresh first.
		s = newSession(t, api, SessionConfig{Store: store})
		returned(t, "SignOut", s.SignOut(t.Context()), nil)
		store.has(t, "SignOut", "")
		s = newSession(t, api, SessionConfig{Store: store})
		isSignedOut(t, "an empty store", s)
		returned(t, "SignOut with nobody signed in", s.SignOut(t.Context()), nil)
		api.revoked("in all", "refresh-a-2")
		api.sent("in all", "refresh-a-1")
	})

	c := fakechabi.New(t)
	client, store := publicOf(t, c), NewMemoryStore()
	_, tokens := sessionOf(t, c, client, SessionConfig{Store: store})
	again := must(client.Session(SessionConfig{Store: store}))(t)
	must(client.Profile(t.Context(), must(again.AccessToken(t.Context()))(t)))(t)
	sentTo(t, c, fakechabi.Refresh, map[string]any{"client_id": c.ClientID, "refresh_token": tokens.RefreshToken.Reveal()})
}

func TestSignOutRevokesTheNewestRefreshToken(t *testing.T) {
	// during starts a refresh, and is over when Chabi has it.
	during := func(t *testing.T, s *Session) {
		time.Sleep(accessTTL)
		go s.AccessToken(t.Context())
		synctest.Wait()
	}
	t.Run("during a refresh", func(t *testing.T) {
		withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			during(t, s)
			takes(t, 2*time.Second, func() { returned(t, "SignOut", s.SignOut(t.Context()), nil) })
			api.revoked("SignOut", "refresh-a-2")
			store.has(t, "SignOut", "")
			isSignedOut(t, "SignOut", s)
			api.sent("SignOut", "refresh-a-1")
		})
	})
	t.Run("with a context that ended", func(t *testing.T) {
		withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			ended, cancel := context.WithCancel(t.Context())
			cancel()
			during(t, s)
			returned(t, "SignOut", s.SignOut(ended), nil)
			// All is done by the time it returns, because the program may exit now.
			api.revoked("SignOut", "refresh-a-2")
			store.has(t, "SignOut", "")
			isSignedOut(t, "SignOut", s)
		})
	})
	t.Run("with Chabi unreachable", func(t *testing.T) {
		withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			api.down = true
			returned(t, "SignOut", s.SignOut(t.Context()), errDown)
			api.revoked("SignOut", "refresh-a-1")
			store.has(t, "SignOut", "")
			isSignedOut(t, "SignOut", s)
		})
	})
	t.Run("with a store that fails", func(t *testing.T) {
		for _, broken := range [][]string{{"clear"}, {"load"}, {"clear", "load"}} {
			withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
				what := strings.Join(broken, " and ") + " fails"
				store.breaks(broken...)
				api.down = true
				err := s.SignOut(t.Context())
				if slices.Contains(broken, "clear") {
					returned(t, what, err, errClear)
				}
				returned(t, what+": the last failure", err, errDown)
				api.revoked(what, "refresh-a-1")
				store.breaks() // what was left in it is not taken from it
				isSignedOut(t, what, s)
				api.sent(what)
			})
		}
	})
	t.Run("with a lock that fails", func(t *testing.T) {
		broken := false
		lock := func(ctx context.Context, run func(context.Context) error) error {
			if broken {
				return errLock
			}
			return run(ctx)
		}
		inBubble(t, SessionConfig{Lock: lock}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			broken = true
			_, err := s.AccessToken(t.Context())
			returned(t, "AccessToken", err, errLock)
			returned(t, "Adopt", s.Adopt(t.Context(), api.signIn("b")), errLock)
			store.has(t, "Adopt", "refresh-a-1")
			api.down = true
			err = s.SignOut(t.Context())
			returned(t, "SignOut", err, errLock)
			returned(t, "SignOut: the last failure", err, errDown)
			api.revoked("SignOut", "refresh-a-1")
			store.has(t, "SignOut", "")
			broken = false
			isSignedOut(t, "SignOut", s)
		})
	})

	c := fakechabi.New(t)
	client := publicOf(t, c)
	s, tokens := sessionOf(t, c, client, SessionConfig{})
	next := must(s.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)
	returned(t, "Chabi", s.SignOut(t.Context()), nil)
	if got := lastTo(t, c, fakechabi.Logout).Body["refresh_token"]; got == tokens.RefreshToken.Reveal() {
		t.Error("Chabi was sent the used refresh token to revoke")
	}
	_, err := client.Profile(t.Context(), next)
	failed(t, err, ErrAPI, CodeInvalidToken)
	isSignedOut(t, "Chabi", s)
}

func TestThePreviousUsersTokenIsNeverUsed(t *testing.T) {
	for _, broken := range [][]string{{"save"}, {"save", "clear"}, {"save", "clear", "load"}} {
		for _, repaired := range []bool{false, true} { // before the store is asked again
			withAndWithoutALock(t, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
				what := fmt.Sprintf("%s fail, repaired: %t", strings.Join(broken, " and "), repaired)
				store.breaks(broken...)
				returned(t, what, s.Adopt(t.Context(), api.signIn("b")), errSave)
				if repaired {
					store.breaks()
				}
				givesToken(t, what, s, "access-b-2")
				if repaired {
					replaces(t, what, s, "access-b-2", "access-b-3", nil)
					store.has(t, what, "refresh-b-3")
				} else {
					replaces(t, what, s, "access-b-2", "", errSave)
				}
				givesToken(t, what, s, "access-b-3")
				s.SignOut(t.Context())
				api.revoked(what, "refresh-b-3")
				store.breaks()
				isSignedOut(t, what, s)
				api.sent(what, "refresh-b-2")
			})
		}
	}
}

func TestWithALockTheStoreSaysWhichTokenIsCurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api, store, lock := newTestAPI(t), &testStore{takes: time.Second}, newLock()
		one := newSession(t, api, SessionConfig{Store: store, Lock: lock})
		two := newSession(t, api, SessionConfig{Store: store, Lock: lock})
		returned(t, "Adopt", one.Adopt(t.Context(), api.signIn("a")), nil)
		givesToken(t, "the second session", two, "access-a-2")
		time.Sleep(accessTTL)

		// Two refreshes, one after the other, each with the token that the other has left.
		var all sync.WaitGroup
		for _, s := range []*Session{one, two} {
			all.Go(func() {
				_, err := s.AccessToken(t.Context())
				returned(t, "two at once", err, nil)
			})
		}
		all.Wait()
		api.sent("two at once", "refresh-a-1", "refresh-a-2", "refresh-a-3")
		store.has(t, "two at once", "refresh-a-4")

		// Another process signs another user in, and this session goes on as that user.
		returned(t, "Adopt", two.Adopt(t.Context(), api.signIn("b")), nil)
		time.Sleep(accessTTL)
		givesToken(t, "after another sign-in", one, "access-b-6")
		// It signs out. The access token is good until it ends; there is no next one.
		returned(t, "SignOut", two.SignOut(t.Context()), nil)
		api.revoked("SignOut", "refresh-b-6")
		givesToken(t, "after a sign-out", one, "access-b-6")
		replaces(t, "after a sign-out", one, "access-b-6", "", ErrSignedOut)
		isSignedOut(t, "after a sign-out", one)

		// A store that failed for a while says who is signed in again once it was written.
		store.breaks("save", "clear", "load")
		returned(t, "a store that fails", one.Adopt(t.Context(), api.signIn("c")), errSave)
		store.breaks()
		replaces(t, "a store that works again", one, "access-c-7", "access-c-8", nil)
		replaces(t, "the second session", two, "", "access-c-9", nil)
		replaces(t, "the first session", one, "access-c-8", "access-c-10", nil)
	})
}

// Whom a request is sent as is decided by the number of the sign-in (Session.Do).
func TestEverySignInHasANumber(t *testing.T) {
	rename := func(name string) func(*Tokens) { return func(t *Tokens) { t.SessionID = name } }
	for name, c := range map[string]struct {
		alter func(*Tokens)
		same  bool
	}{
		"the same session": {nil, true}, "no name": {rename(""), true}, "another session": {rename("z"), false},
	} {
		inBubble(t, SessionConfig{Lock: plainLock}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
			before := s.held.era
			api.alter = c.alter
			replaces(t, name, s, "access-a-1", "access-a-2", nil)
			if after := s.held.era; after == 0 || (after == before) != c.same {
				t.Errorf("%s: the number was %d and is %d", name, before, after)
			}
			// Without a name, a token that is not this session's own is another sign-in.
			before = s.held.era
			api.alter = rename("")
			store.kept = "refresh-b-0"
			replaces(t, name, s, "access-a-2", "access-b-3", nil)
			if s.held.era == before {
				t.Errorf("%s: a sign-in by another process has the number of the one before", name)
			}
			before = s.held.era
			returned(t, name, s.Adopt(t.Context(), api.signIn("b")), nil)
			if s.held.era == before {
				t.Errorf("%s: a new sign-in has the number of the one before", name)
			}
		})
	}
}

func TestALockThatGivesUpIsWaitedOut(t *testing.T) {
	// The lock returns after one second, and the refresh inside it takes two.
	hasty := func(ctx context.Context, run func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ended := make(chan error, 1)
		go func() { ended <- run(ctx) }()
		select {
		case err := <-ended:
			return err
		case <-ctx.Done():
			return errLock
		}
	}
	inBubble(t, SessionConfig{Lock: hasty}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		time.Sleep(accessTTL)
		api.takes = 2 * time.Second
		var all sync.WaitGroup
		all.Go(func() {
			_, err := s.AccessToken(t.Context())
			returned(t, "a lock that gives up", err, errLock)
		})
		synctest.Wait()
		all.Go(func() { givesToken(t, "the next call", s, "access-a-2") })
		takes(t, 2*time.Second, all.Wait)
		api.sent("a lock that gives up", "refresh-a-1")
		store.has(t, "a lock that gives up", "refresh-a-2")

		// What Chabi said is not lost behind the error of the lock.
		api.failNext(apiError(401, CodeInvalidRefreshToken, "m", nil))
		_, err := s.ReplaceAccessToken(t.Context(), NewSecret("access-a-2"))
		returned(t, "both fail", err, errLock)
		returned(t, "both fail", err, ErrSignedOut)
	})

	// A lock that runs nothing, or only when it has already returned.
	var late func(context.Context) error
	for name, failure := range map[string]error{"no error": nil, "an error": errLock} {
		lock := func(_ context.Context, run func(context.Context) error) error { late = run; return failure }
		synctest.Test(t, func(t *testing.T) {
			api, store := newTestAPI(t), &testStore{kept: "refresh-a-1"}
			s := newSession(t, api, SessionConfig{Store: store, Lock: lock})
			_, err := s.AccessToken(t.Context())
			if err == nil || failure != nil && !errors.Is(err, failure) {
				t.Errorf("%s: AccessToken gave the error %v", name, err)
			}
			if late(t.Context()) == nil {
				t.Errorf("%s: a lock that came too late was told that all is well", name)
			}
			api.sent(name)
			if s.SignOut(t.Context()) == nil {
				t.Errorf("%s: SignOut gave no error", name)
			}
			late(t.Context())
			api.revoked(name, "refresh-a-1")
			store.has(t, name, "")
		})
	}

	twice := func(ctx context.Context, run func(context.Context) error) error {
		return errors.Join(run(ctx), run(ctx))
	}
	inBubble(t, SessionConfig{Lock: twice}, func(t *testing.T, s *Session, api *testAPI, _ *testStore) {
		replaces(t, "a lock that runs it twice", s, "access-a-1", "access-a-2", nil)
		api.sent("a lock that runs it twice", "refresh-a-1")
	})
	silent := func(ctx context.Context, run func(context.Context) error) error { run(ctx); return nil }
	inBubble(t, SessionConfig{Lock: silent}, func(t *testing.T, s *Session, api *testAPI, _ *testStore) {
		api.failNext(errDown)
		replaces(t, "a lock that keeps the error to itself", s, "access-a-1", "", errDown)
	})
}

type goneStore struct{ TokenStore }

func (goneStore) Load(context.Context) (Secret, error) { runtime.Goexit(); return Secret{}, nil }

// A store that ends its goroutine, as t.FailNow does, must not leave the session stuck or
// look like success.
func TestAnActionThatDoesNotReturnIsAnError(t *testing.T) {
	for name, lock := range map[string]lockFunc{"no lock": nil, "a lock": plainLock} {
		s := newSession(t, emptyAPI{}, SessionConfig{Store: goneStore{}, Lock: lock})
		for range 2 {
			if token, err := s.AccessToken(t.Context()); err == nil || token.Reveal() != "" {
				t.Errorf("%s: got %q and the error %v", name, token.Reveal(), err)
			}
		}
	}
}

func TestASessionNeedsAnAPI(t *testing.T) {
	if _, err := NewSession(nil, SessionConfig{}); err == nil {
		t.Error("a session was made without an API")
	}
	isSignedOut(t, "a new session", newSession(t, emptyAPI{}, SessionConfig{})) // the rest has defaults
}
