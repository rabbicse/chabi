package chabi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// tokenKey stands for a refresh token where it only has to be recognized. The token cannot be
// read back from it, and no printed form of a map with such keys shows one.
type tokenKey [sha256.Size]byte

func keyOf(token Secret) tokenKey { return sha256.Sum256([]byte(token.Reveal())) }

// keepsRefusal is how long an answer that ends the session is kept when nobody asks for it: as
// long as a refresh token of Chabi is good by default.
const keepsRefusal = 30 * 24 * time.Hour

// lateRefreshes are the refreshes that a client gave up, because their time or their context
// ended, while the application's HTTP client went on. Such a call may have used its refresh
// token up already, or may still do so. So the next call with the same token waits for it, in
// place of sending the token beside it, and gets its answer, also when that has come since.
type lateRefreshes struct {
	mu    sync.Mutex
	calls map[tokenKey]*lateRefresh // by the refresh token that was sent
}

// lateRefresh is one of them. tokens and err are there when done is closed.
type lateRefresh struct {
	done   chan struct{}
	tokens *Tokens
	err    error
	// timer drops the call. It is nil until the answer is kept. While it runs it holds the
	// tokens, so whoever takes the call out of the map stops it.
	timer *time.Timer
}

// follow waits, in the background, for the answer of a call that was given up. An answer that
// used the token up, with new tokens or without, is kept until a call asks for it, forget is
// called, or it is worth nothing any more. read is called when the answer arrives.
func (l *lateRefreshes) follow(key tokenKey, ended <-chan outcome[json.RawMessage], read func(json.RawMessage, error) (*Tokens, error)) {
	call := &lateRefresh{done: make(chan struct{})}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls == nil {
		l.calls = map[tokenKey]*lateRefresh{}
	}
	l.calls[key] = call
	go func() {
		o := <-ended
		call.tokens, call.err = read(o.value, o.err)
		close(call.done)
		keep := keepsRefusal
		if usable(call.tokens) {
			// Without a time from Chabi, for as long as the access token is good. Tokens that are
			// not usable end the session, as a refusal does.
			keep = lifeOf(call.tokens)
		} else if call.err != nil && endsSession(call.err) == nil {
			l.drop(key, call)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.calls[key] == call { // nobody has taken it yet
			call.timer = time.AfterFunc(keep, func() { l.drop(key, call) })
		}
	}()
}

func lifeOf(tokens *Tokens) time.Duration { return max(tokens.RefreshExpiresIn, tokens.ExpiresIn) }

// keep puts tokens back that were taken and could not be used. Their time starts again: when
// the refresh token ends before that, Chabi refuses it, and that ends the session.
func (l *lateRefreshes) keep(key tokenKey, tokens *Tokens) {
	call := &lateRefresh{done: make(chan struct{}), tokens: tokens}
	close(call.done)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls[key] != nil { // another call with the token was given up since
		return
	}
	if l.calls == nil {
		l.calls = map[tokenKey]*lateRefresh{}
	}
	call.timer = time.AfterFunc(lifeOf(tokens), func() { l.drop(key, call) })
	l.calls[key] = call
}

// take gives the answer of a call with this token that was given up, and waits for it when it
// is still to come. found is false when there is no such call, or when it brought no answer:
// then the token can be sent. ctx is the caller's, and limited the same with a time limit.
func (l *lateRefreshes) take(ctx, limited context.Context, key tokenKey) (tokens *Tokens, err error, found bool) {
	l.mu.Lock()
	call := l.calls[key]
	l.mu.Unlock()
	if call == nil {
		return nil, nil, false
	}
	select {
	case <-call.done:
	case <-limited.Done():
		select {
		case <-call.done: // both were ready
		default:
			return nil, unavailable(CodeUnavailable, routeRefresh.method+" "+routeRefresh.path+": no answer", causeOf(ctx, limited.Err())), true
		}
	}
	l.drop(key, call)
	if errors.Is(call.err, ErrUnavailable) && endsSession(call.err) == nil {
		return nil, nil, false
	}
	return call.tokens, call.err, true
}

// drop lets go of a call. Another one with the same token stays.
func (l *lateRefreshes) drop(key tokenKey, call *lateRefresh) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls[key] == call {
		l.remove(key)
	}
}

// forget drops what there is for a token that is not going to be used again.
func (l *lateRefreshes) forget(key tokenKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.remove(key)
}

// remove is called with mu held.
func (l *lateRefreshes) remove(key tokenKey) {
	if call := l.calls[key]; call != nil && call.timer != nil {
		call.timer.Stop()
	}
	delete(l.calls, key)
}
