package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

// rememberFor is how long a finished refresh stays in memory (CONTRACT.md
// section 4.2): requests that still carry the old cookie, such as the other
// tabs and parallel fetches of one page, get the new tokens instead of
// presenting a spent refresh token, which Chabi would treat as reuse and
// answer by ending the session.
const rememberFor = 10 * time.Second

// refresher makes at most one Refresh call per refresh token, however many
// requests need it at once. The map is per process: with several backend
// instances, use sticky sessions or a shared store.
type refresher struct {
	call func(ctx context.Context, refreshToken string) (chabi.Tokens, error)
	now  func() time.Time

	mu      sync.Mutex
	flights map[[32]byte]*flight // by SHA-256 of the refresh token
	inside  atomic.Int32         // callers inside Do; tests wait on it
}

// flight is one Refresh call, in progress or finished.
type flight struct {
	sessionID string
	done      chan struct{} // closed when the call has ended
	// Set before done is closed.
	tokens   chabi.Tokens
	err      error
	finished time.Time
}

func newRefresher(call func(context.Context, string) (chabi.Tokens, error), now func() time.Time) *refresher {
	return &refresher{call: call, now: now, flights: map[[32]byte]*flight{}}
}

// Do returns new tokens for refreshToken. Callers with the same token share
// one call to Chabi; within rememberFor of its end they share its result, with
// the lifetimes reduced by the time that has passed since. sessionID is the
// cookie's session, so that signing out can forget every entry of it.
func (r *refresher) Do(ctx context.Context, refreshToken, sessionID string) (chabi.Tokens, error) {
	r.inside.Add(1)
	defer r.inside.Add(-1)
	key := sha256.Sum256([]byte(refreshToken))

	r.mu.Lock()
	r.sweep()
	f, ok := r.flights[key]
	if !ok {
		f = &flight{sessionID: sessionID, done: make(chan struct{})}
		r.flights[key] = f
		// The call belongs to every caller, so it does not end when the first
		// caller goes away; the client's own timeout bounds it.
		go r.run(context.WithoutCancel(ctx), key, refreshToken, f)
	}
	r.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		return chabi.Tokens{}, ctx.Err()
	}
	if f.err != nil {
		return chabi.Tokens{}, f.err
	}
	t := f.tokens
	// Report the lifetime left, not the lifetime Chabi sent.
	elapsed := int64(r.now().Sub(f.finished) / time.Second)
	t.ExpiresIn -= elapsed
	if t.RefreshExpiresIn > 0 {
		t.RefreshExpiresIn = max(t.RefreshExpiresIn-elapsed, 1)
	}
	return t, nil
}

func (r *refresher) run(ctx context.Context, key [32]byte, refreshToken string, f *flight) {
	tokens, err := r.call(ctx, refreshToken)
	r.mu.Lock()
	defer r.mu.Unlock()
	f.tokens, f.err, f.finished = tokens, err, r.now()
	// A refusal is remembered like a success; a failure that may pass (rate
	// limit, Chabi unreachable) is dropped at once so the next request retries.
	if err != nil && !refused(err) && r.flights[key] == f {
		delete(r.flights, key)
	}
	close(f.done)
}

// expired reports whether a finished flight is past its memory. The caller
// holds r.mu, under which finished is written.
func (f *flight) expired(now time.Time) bool {
	select {
	case <-f.done:
		return !now.Before(f.finished.Add(rememberFor))
	default:
		return false
	}
}

// refused reports whether Chabi turned the refresh token down for good
// (status 400, 401 or 403): the session is over.
func refused(err error) bool {
	var e *chabi.Error
	return errors.As(err, &e) && (e.Status == 400 || e.Status == 401 || e.Status == 403)
}

// sweep drops every finished entry whose rememberFor has passed. The caller
// holds r.mu. Do calls it on every refresh and sweepEvery calls it on a
// timer, so a refresh token leaves memory at most rememberFor (plus one sweep
// interval when the backend is idle) after its refresh ended, whether or not
// it is presented again, and the map never holds more entries than the
// refreshes of the last rememberFor plus those in flight.
func (r *refresher) sweep() {
	now := r.now()
	for k, f := range r.flights {
		if f.expired(now) {
			delete(r.flights, k)
		}
	}
}

// sweepEvery sweeps every interval until ctx ends (main stops it on shutdown).
func (r *refresher) sweepEvery(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.mu.Lock()
			r.sweep()
			r.mu.Unlock()
		}
	}
}

// size is the number of entries, for tests.
func (r *refresher) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flights)
}

// newest returns the newest refresh token known for refreshToken, for
// sign-out. A refresh of that token still in flight is waited for (until ctx
// ends), since it is about to spend refreshToken; then the result of a
// remembered successful refresh is returned, or else refreshToken itself.
func (r *refresher) newest(ctx context.Context, refreshToken string) string {
	r.mu.Lock()
	f, ok := r.flights[sha256.Sum256([]byte(refreshToken))]
	if ok && f.expired(r.now()) {
		ok = false
	}
	r.mu.Unlock()
	if !ok {
		return refreshToken
	}
	select {
	case <-f.done:
	case <-ctx.Done():
		return refreshToken
	}
	if f.err == nil {
		return f.tokens.RefreshToken
	}
	return refreshToken
}

// forget drops every entry of a session, so that after sign-out a copy of the
// old cookie cannot collect rotated tokens from memory.
func (r *refresher) forget(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, f := range r.flights {
		if f.sessionID == sessionID {
			delete(r.flights, k)
		}
	}
}

// waiting is the number of callers inside Do.
func (r *refresher) waiting() int { return int(r.inside.Load()) }
