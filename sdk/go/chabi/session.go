package chabi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// defaultRefreshSkew is how long before its end an access token is refreshed.
const defaultRefreshSkew = 30 * time.Second

// SessionAPI is the two calls a session makes. Both clients are one.
//
// Every other call of the session waits for a running one, so both have to end at some
// time. The context they get has the values of the caller's, but no end of its own.
type SessionAPI interface {
	// Refresh exchanges a refresh token. The session needs AccessToken, ExpiresAt and
	// RefreshToken of the answer, and ends when one of them is missing.
	Refresh(ctx context.Context, refreshToken Secret) (*Tokens, error)
	Logout(ctx context.Context, refreshToken Secret) error
}

// SessionConfig is what a session is made from. The zero value of every field is its
// default.
type SessionConfig struct {
	// Store is where the refresh token is kept: NewMemoryStore by default. The access token
	// never goes to it.
	Store TokenStore
	// RefreshSkew is how long before its end an access token is refreshed: 30 seconds by
	// default, and only at the end when it is negative. Keep it well below the lifetime of
	// the token: otherwise every call refreshes.
	RefreshSkew time.Duration
	// Lock is for several sessions over one store, in several processes for example. It
	// calls run while it holds a lock they share, gives the lock back when run has returned,
	// and returns the error of run. It has to pass a context on to run, such as its own. That
	// context has no end, so a lock that must not wait for ever needs a time limit; but once
	// run has begun, the lock has to be held until it returns.
	//
	// With it, the store says who is signed in: AccessToken and SignOut act on the session
	// whose refresh token is in the store, also when another process has signed another user
	// in since. That is so as well after this session could not write its own token there,
	// unless it could not read the store after that either: then it goes on with its own token
	// until it can write, which may take the place of what another process has put there. An
	// access token in memory is used until it is about to expire or is refused, also when
	// another process has signed out.
	Lock func(ctx context.Context, run func(context.Context) error) error
	// AllowedOrigins are where Do may send the access token, such as "https://api.example.com":
	// a scheme, a host and a port, without a path. There is none by default. http: is accepted
	// only for a loopback host or with AllowInsecureHTTP. A host with letters outside ASCII has
	// to be in its ASCII form ("xn--...").
	AllowedOrigins []string
	// AllowInsecureHTTP allows http: for AllowedOrigins of other hosts than this computer,
	// where the access token can be read on its way.
	AllowInsecureHTTP bool
	// HTTPClient is what Do sends with. It is copied, and the copy follows no redirect. By
	// default the session makes one, with no time limit and with connections of its own: give
	// many sessions the same one to share them.
	HTTPClient *http.Client
	// Now is the clock that Tokens.ExpiresAt was worked out with: time.Now by default.
	Now func() time.Time
}

// Session keeps one user signed in. It hands out an access token that is good for a while
// yet, and refreshes it when it has to. Make one with [NewSession] or PublicClient.Session.
//
// Chabi's refresh tokens work once, and a second use of one ends the whole session, because
// it looks like theft. So a session does one thing with the tokens at a time, and any number
// of goroutines that need a new token cause one refresh. That is why there must be one
// Session for a store: two would each use the same refresh token, unless they share a Lock.
//
// A refresh is never tried again by itself. After a failure that does not end the session
// (no answer, 429, 5xx) the session is kept as it was, and the next call sends the same
// refresh token again. The limit of that: when Chabi did exchange the token and only its
// answer was lost, the next call is a second use, and the user has to sign in again. When the
// HTTP client is still busy with the call that failed, the next one waits for that answer in
// place of sending the token beside it: see ClientConfig.HTTPClient.
//
// A refresh does not stop when the context of the call that began it ends: the caller goes,
// and the next token is still saved. A program that is about to exit should therefore call
// HasSession(context.Background()) first, which waits for that. Otherwise the store may be
// left with a token that is used up.
//
// The session calls its store, lock and API on goroutines of its own. A panic in one of them
// ends the program, because the caller cannot recover it. (One in the HTTPClient of a client
// of this package is an ErrUnavailable.) Do not call a session from inside them: it would
// wait for itself. An error of theirs is returned as it is.
type Session struct {
	api   SessionAPI
	store TokenStore
	lock  func(context.Context, func(context.Context) error) error
	skew  time.Duration
	now   func() time.Time
	// http and origins are for Do.
	http    *http.Client
	origins map[string]bool

	// turn has room for one: whoever has filled it is the only one who may use the tokens
	// or the store, for as long as that takes. What is below is changed with the turn only.
	turn chan struct{}

	// mu guards held and failure for those who read them without the turn. It is never
	// locked across a call.
	mu sync.Mutex
	// held is nil when nobody is signed in, as far as is known here. What it points to does
	// not change, except saved.
	held *heldTokens
	// failure is the last refresh that failed, for the callers that were already waiting.
	failure *refreshFailure

	// eras counts the sign-ins this session has seen.
	eras uint64
	// leftover is a refresh token that the store still has because it could not be written,
	// and that must not be taken from it: one that is used up, or of a sign-in before.
	leftover Secret
	// storeUnknown: the store could be neither written nor read, so what it holds is not
	// known. It is not read until it was written.
	storeUnknown bool
}

// heldTokens is what is kept of the tokens, in memory.
type heldTokens struct {
	accessToken, refreshToken Secret
	expiresAt                 time.Time
	sessionID                 string
	// era is the number of the sign-in the tokens are of, whoever made it.
	era uint64
	// saved: the store has the refresh token too. Only with the turn.
	saved bool
}

// refreshFailure is compared by its address: each is another failure.
type refreshFailure struct{ err error }

// usable reports whether tokens have what a signed-in user goes on with. When the answer to a
// refresh does not, the refresh token was used up and there is no next one: for a Session and
// for a RefreshGate that is the end of the session.
func usable(t *Tokens) bool {
	return t != nil && t.AccessToken.Reveal() != "" && t.RefreshToken.Reveal() != "" && !t.ExpiresAt.IsZero()
}

// heldOf is what a session can go on with, or nil when a part of it is missing.
func heldOf(t *Tokens) *heldTokens {
	if !usable(t) {
		return nil
	}
	// An API of the application's own may give a time with a monotonic reading: see tokensOf.
	return &heldTokens{accessToken: t.AccessToken, refreshToken: t.RefreshToken, expiresAt: t.ExpiresAt.Round(0), sessionID: t.SessionID}
}

// NewSession makes a session. It reads nothing yet: when the store has a refresh token, the
// first call goes on with it.
func NewSession(api SessionAPI, config SessionConfig) (*Session, error) {
	if api == nil {
		return nil, errors.New("chabi: a session needs an API to refresh with")
	}
	origins, err := originsOf(config.AllowedOrigins, config.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	s := &Session{
		api: api, store: config.Store, lock: config.Lock, skew: config.RefreshSkew, now: config.Now, turn: make(chan struct{}, 1),
		http: newHTTPClient(config.HTTPClient), origins: origins,
	}
	if s.store == nil {
		s.store = NewMemoryStore()
	}
	if s.skew == 0 {
		s.skew = defaultRefreshSkew
	}
	s.skew = max(s.skew, 0)
	if s.now == nil {
		s.now = time.Now
	}
	return s, nil
}

// Format implements fmt.Formatter without the tokens. It reads none of the fields, which
// others may be changing.
func (s *Session) Format(f fmt.State, verb rune) { formatShown(f, verb, "Session", nil) }

// LogValue implements slog.LogValuer without the tokens.
func (s *Session) LogValue() slog.Value { return slog.StringValue("chabi.Session") }

// Adopt starts the session with the tokens of a sign-in, in place of the one before, which
// is not signed out at Chabi. Tokens without an access token, its expiry or a refresh token
// are refused, and the session and its store stay as they were.
//
// When the store cannot save, the error is the store's, and the new session goes on from
// memory. When the Lock fails without having run what it was given, or ctx ends while
// something else is still running, the new tokens are not taken. Once that has begun, the end
// of ctx stops nothing, and Adopt returns when the store and the Lock have.
func (s *Session) Adopt(ctx context.Context, t *Tokens) error {
	fresh := heldOf(t)
	if fresh == nil {
		return errors.New("chabi: Adopt takes the tokens of a sign-in: an access token, its expiry and a refresh token")
	}
	if err := s.wait(ctx); err != nil {
		return err
	}
	return <-s.start(ctx, false, func(ctx context.Context) error {
		s.eras++
		fresh.era = s.eras
		return s.keep(ctx, fresh)
	})
}

// AccessToken gives an access token that is good for a while yet.
//
// The error is ErrSignedOut when there is no session, or when Chabi ended it: the user has
// to sign in again. It is the error of ctx when that ended first; a refresh that has begun
// goes on. When the store cannot save the next refresh token, the error is the store's, and
// the next call gives the new access token from memory. Any other error leaves the session as
// it was. The calls that were waiting for a refresh that failed all get its error.
func (s *Session) AccessToken(ctx context.Context) (Secret, error) {
	return s.ReplaceAccessToken(ctx, Secret{})
}

// ReplaceAccessToken is AccessToken after an API has refused a token: it gives another one
// than that. When the token was already replaced there is no second refresh.
func (s *Session) ReplaceAccessToken(ctx context.Context, rejected Secret) (Secret, error) {
	held, err := s.current(ctx, rejected)
	if err != nil {
		return Secret{}, err
	}
	return held.accessToken, nil
}

// HasSession reports whether there is a session to go on with, after a restart for example.
// It does not ask Chabi, which may have ended it.
func (s *Session) HasSession(ctx context.Context) (bool, error) {
	var token Secret
	err := s.do(ctx, func(ctx context.Context) (err error) {
		token, err = s.refreshToken(ctx)
		return err
	})
	if err != nil {
		return false, err
	}
	return token.Reveal() != "", nil
}

// SignOut ends the session here first, and then at Chabi. It waits for a refresh that is
// running, because its new token is the one to revoke.
//
// When a step fails the others are still taken: when Chabi cannot be reached, the tokens are
// gone from here all the same. That holds for the Lock too: when it fails without having run
// the steps, they are taken without it. The error is the first failure, joined with the
// others when there are more (errors.Join).
//
// For the same reason the end of ctx stops nothing here, and SignOut returns only when all
// is done. Only the calls to Chabi have a time limit: with a PublicClient there are two at
// most, besides what was waiting already. The store and the Lock have none from here, so
// SignOut waits for as long as they take.
func (s *Session) SignOut(ctx context.Context) error {
	s.turn <- struct{}{}
	return <-s.start(ctx, true, func(ctx context.Context) error {
		token, failure := s.refreshToken(ctx)
		if token.Reveal() == "" && s.held != nil {
			token = s.held.refreshToken // also a used one revokes its session
		}
		s.hold(nil)
		failure = join(failure, s.clearStore(ctx))
		if token.Reveal() != "" {
			failure = join(failure, s.api.Logout(ctx, token))
		}
		return failure
	})
}

// ---- one at a time ----

// errUnfinished is what is reported of an action whose goroutine was ended (runtime.Goexit)
// by a store, a lock or an API.
var errUnfinished = errors.New("chabi: the session's store, lock or API did not return")

// wait waits for the turn. When ctx ends, before or meanwhile, it returns its error without
// the turn.
func (s *Session) wait(ctx context.Context) error {
	select {
	case s.turn <- struct{}{}:
		if err := ctx.Err(); err != nil { // both were ready
			<-s.turn
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// start runs an action for the caller, who has the turn, and gives the turn back when the
// action has ended. The action has a goroutine of its own and the values of ctx but not its
// end: a refresh that is cut off has used the token up, and the next one is lost.
func (s *Session) start(ctx context.Context, regardless bool, action func(context.Context) error) <-chan error {
	ctx = context.WithoutCancel(ctx)
	ended := make(chan error, 1)
	go func() {
		err := errUnfinished
		defer func() {
			<-s.turn
			ended <- err
		}()
		err = s.locked(ctx, regardless, action)
	}()
	return ended
}

// do runs an action when it is its turn. When ctx ends first it returns the error of ctx,
// and what the action writes must not be read: it may still be running.
func (s *Session) do(ctx context.Context, action func(context.Context) error) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	select {
	case err := <-s.start(ctx, false, action):
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// locked runs an action inside the application's lock, when there is one, at most once. It
// returns when both have ended: a lock that gives up while the action is still running must
// not let the next action start beside it, and send the same refresh token. With regardless,
// an action that the lock did not run is run without it.
func (s *Session) locked(ctx context.Context, regardless bool, action func(context.Context) error) error {
	if s.lock == nil {
		return action(ctx)
	}
	var taken atomic.Bool
	outcome, ended := errUnfinished, make(chan struct{})
	once := func(ctx context.Context) {
		defer close(ended)
		outcome = action(ctx)
	}
	// A lock that ends its own goroutine (runtime.Goexit) does not come back here, and is
	// waited out as well.
	defer func() {
		switch {
		case !taken.CompareAndSwap(false, true):
			<-ended
		case regardless:
			once(ctx)
		default:
			close(ended)
		}
	}()
	failure := s.lock(ctx, func(ctx context.Context) error {
		if taken.CompareAndSwap(false, true) {
			once(context.WithoutCancel(ctx)) // the lock's context may end too
		}
		<-ended
		return outcome
	})
	if taken.CompareAndSwap(false, true) { // a lock that runs it after all is too late now
		if failure == nil {
			failure = errors.New("chabi: the session's lock returned without running what it was given")
		}
		if regardless {
			once(ctx)
		} else {
			outcome = failure
			close(ended)
		}
	}
	<-ended
	return join(failure, outcome)
}

// join is the first error, with the second behind it when that is another one.
func join(first, second error) error {
	switch {
	case first == nil:
		return second
	case second == nil || errors.Is(first, second):
		return first
	}
	return errors.Join(first, second)
}

// ---- only with the turn, but for current ----

// current gives the tokens to use now: the held ones, or those of one refresh.
func (s *Session) current(ctx context.Context, rejected Secret) (*heldTokens, error) {
	s.mu.Lock()
	known := s.failure
	s.mu.Unlock()
	var current *heldTokens
	err := s.do(ctx, func(ctx context.Context) (err error) {
		if held := s.held; held != nil && held.accessToken.Reveal() != rejected.Reveal() && held.expiresAt.Sub(s.now()) > s.skew {
			current = held
			return nil
		}
		// A refresh failed while this call was waiting for it. Trying again here would be the
		// retry that is not made: its answer may be what was lost, and the token spent.
		if s.failure != nil && s.failure != known {
			return s.failure.err
		}
		current, err = s.refresh(ctx)
		// The answer to a refresh that was given up can have come long ago (see lateRefreshes).
		// Its access token has ended then, but not its refresh token.
		if err == nil && !current.expiresAt.After(s.now()) {
			current, err = s.refresh(ctx)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return current, nil
}

func (s *Session) refresh(ctx context.Context) (*heldTokens, error) {
	before := s.held
	token, err := s.refreshToken(ctx)
	if err != nil {
		return nil, err
	}
	if token.Reveal() == "" {
		s.hold(nil) // with a lock: another process has signed out
		return nil, signedOut(nil)
	}
	refresh := s.api.Refresh
	// Only the SDK's own clients, and no type that embeds one: its own Refresh would be passed over.
	switch client := s.api.(type) {
	case *PublicClient:
		refresh = client.refreshAsAnswered
	case *ConfidentialClient:
		refresh = client.refreshAsAnswered
	}
	tokens, err := refresh(ctx, token)
	if err != nil {
		if answer := endsSession(err); answer != nil {
			return nil, s.end(ctx, answer)
		}
		s.fail(err)
		return nil, err
	}
	fresh := heldOf(tokens)
	if fresh == nil { // the token was used and there is no next one
		return nil, s.end(ctx, nil)
	}
	// It is the same sign-in when Chabi names the same session; without a name on both sides,
	// only when the token was this session's own. Anything else is what another process has
	// put into the store.
	same := before != nil && token.Reveal() == before.refreshToken.Reveal()
	if before != nil && before.sessionID != "" && fresh.sessionID != "" {
		same = fresh.sessionID == before.sessionID
	}
	if same {
		fresh.era = before.era
	} else {
		s.eras++
		fresh.era = s.eras
	}
	if err := s.keep(ctx, fresh); err != nil {
		return nil, err
	}
	return fresh, nil
}

// keep takes new tokens: into memory first, so that the session goes on when the store
// fails, and then into the store. Only after that is the access token handed out.
func (s *Session) keep(ctx context.Context, fresh *heldTokens) error {
	s.hold(fresh)
	if err := s.store.Save(ctx, fresh.refreshToken); err != nil {
		// What the store still has is a used token, or one of another sign-in. Left there, the
		// next start of the program would send it. The first failure is the one to report.
		_ = s.clearStore(ctx)
		return err
	}
	fresh.saved = true
	s.storeWasWritten()
	return nil
}

// end forgets a session that Chabi has ended. A store that cannot be cleared changes nothing
// about that: the token in it is dead, and is not taken from it again.
func (s *Session) end(ctx context.Context, answer *Error) error {
	s.hold(nil)
	_ = s.clearStore(ctx)
	err := signedOut(answer)
	s.fail(err)
	return err
}

func (s *Session) hold(tokens *heldTokens) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held, s.failure = tokens, nil
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failure = &refreshFailure{err}
}

// clearStore empties the store. When it cannot be, what stays in it is not this session's,
// and is not taken from it later.
func (s *Session) clearStore(ctx context.Context) error {
	err := s.store.Clear(ctx)
	if err == nil {
		s.storeWasWritten()
		return nil
	}
	left, unread := s.store.Load(ctx)
	s.leftover, s.storeUnknown = left, unread != nil
	return err
}

// storeWasWritten: the store has what this session put there, or nothing.
func (s *Session) storeWasWritten() { s.leftover, s.storeUnknown = Secret{}, false }

// refreshToken gives the current one, or an empty Secret when there is none. With a lock
// another process may have exchanged the one in memory, so the store says, and memory only
// when the store could not save.
func (s *Session) refreshToken(ctx context.Context) (Secret, error) {
	var own Secret
	if s.held != nil {
		own = s.held.refreshToken
	}
	if s.held != nil && s.lock == nil || s.storeUnknown {
		return own, nil
	}
	kept, err := s.store.Load(ctx)
	if err != nil {
		return Secret{}, err
	}
	if kept.Reveal() != "" && kept.Reveal() != s.leftover.Reveal() {
		return kept, nil
	}
	if s.held != nil && !s.held.saved {
		return own, nil
	}
	return Secret{}, nil
}
