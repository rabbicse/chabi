package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// lateRefreshes are the refreshes that a client gave up, because their time or their context
// ended, while the application's HTTP client went on. Such a call may have used its refresh
// token up already, or may still do so. So the next call with the same token waits for it, in
// place of sending the token beside it, and gets its answer, also when that has come since.
type lateRefreshes struct {
	mu    sync.Mutex
	calls map[string]*lateRefresh // by the refresh token that was sent
}

// lateRefresh is one of them. tokens and err are there when done is closed.
type lateRefresh struct {
	done   chan struct{}
	tokens *Tokens
	err    error
}

// follow waits, in the background, for the answer of a call that was given up. New tokens are
// kept until a call asks for them, forget is called, or they are worth nothing any more. read
// is called when the answer arrives.
func (l *lateRefreshes) follow(token string, ended <-chan outcome[json.RawMessage], read func(json.RawMessage, error) (*Tokens, error)) {
	call := &lateRefresh{done: make(chan struct{})}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls == nil {
		l.calls = map[string]*lateRefresh{}
	}
	l.calls[token] = call
	go func() {
		o := <-ended
		call.tokens, call.err = read(o.value, o.err)
		close(call.done)
		if call.err != nil {
			l.drop(token, call)
			return
		}
		// Without a time from Chabi, for as long as the access token is good.
		time.AfterFunc(max(call.tokens.RefreshExpiresIn, call.tokens.ExpiresIn), func() { l.drop(token, call) })
	}()
}

// take gives the answer of a call with this token that was given up, and waits for it when it
// is still to come. found is false when there is no such call, or when it brought no answer:
// then the token can be sent. ctx is the caller's, and limited the same with a time limit.
func (l *lateRefreshes) take(ctx, limited context.Context, token string) (tokens *Tokens, err error, found bool) {
	l.mu.Lock()
	call := l.calls[token]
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
	l.drop(token, call)
	if errors.Is(call.err, ErrUnavailable) && endsSession(call.err) == nil {
		return nil, nil, false
	}
	return call.tokens, call.err, true
}

// drop forgets a call. Another one with the same token stays.
func (l *lateRefreshes) drop(token string, call *lateRefresh) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls[token] == call {
		delete(l.calls, token)
	}
}

// forget drops what there is for a token that is not going to be used again.
func (l *lateRefreshes) forget(token string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.calls, token)
}
