package chabi

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

// RefreshFunc exchanges a refresh token at Chabi: ConfidentialClient.Refresh, for example.
// The gate needs AccessToken, ExpiresAt and RefreshToken of the answer, and ends the session
// when one of them is missing. ExpiresIn is not enough.
// The [RefreshGate] calls it on a goroutine of its own, with the values of the context of the
// call that started the refresh, so that [WithForwarded] reaches it, but not with its end. It
// needs a time limit, as the SDK's clients have: every call with the same token waits for it.
type RefreshFunc func(ctx context.Context, refreshToken Secret) (*Tokens, error)

// RefreshGateConfig is what a gate is made from. The zero value of every field is its default.
type RefreshGateConfig struct {
	// Remember is for how long the outcome of a refresh is given to calls that still come with
	// the old token: 30 seconds by default. It counts from the start of the refresh, so keep it
	// well above the time limit of the RefreshFunc. When it is negative, only a refresh that is
	// running is shared.
	Remember time.Duration
	// Now is the clock: time.Now by default. When one of your own is set back, what was
	// remembered before that stays in memory longer, by as much.
	Now func() time.Time
}

const defaultRemember = 30 * time.Second

// RefreshGate makes one refresh of all those that a server is asked for with the same refresh
// token. It is for a server that holds the sessions of many users, a backend for a web
// frontend for example. A refresh token works once, and Chabi ends the session when one comes
// a second time. A browser sends several requests at once, all with the same session, and
// without a gate each of them would refresh it.
//
// Use one gate per process, for all users. Gates do not know of each other: with several
// processes, send all requests of a session to the same one.
//
// It keeps the new tokens in memory for as long as it remembers a refresh, and after that
// until the next call of any kind. Whoever has the old token gets them in that time. Of the
// old token it keeps a SHA-256 only.
//
// It is safe for use by several goroutines, and must not be copied.
type RefreshGate struct {
	refresh  RefreshFunc
	remember time.Duration
	now      func() time.Time

	mu    sync.Mutex
	byKey map[tokenKey]*sharedRefresh
	// inOrder has the same ones, by their start.
	inOrder list.List
}

// sharedRefresh is one refresh and its outcome. The gate's mu guards it; tokens and err do not
// change any more when done is closed.
type sharedRefresh struct {
	key     tokenKey
	place   *list.Element
	started time.Time
	// sessions are the IDs that the callers gave.
	sessions []string
	// forgotten are the sessions that Forget was called for while it ran: the answer can still
	// name one of them.
	forgotten []string

	done   chan struct{}
	ended  bool
	tokens *Tokens
	err    error
}

// NewRefreshGate makes a gate.
func NewRefreshGate(refresh RefreshFunc, config RefreshGateConfig) (*RefreshGate, error) {
	if refresh == nil {
		return nil, errors.New("chabi: a refresh gate needs a function that refreshes")
	}
	g := &RefreshGate{refresh: refresh, remember: config.Remember, now: config.Now, byKey: map[tokenKey]*sharedRefresh{}}
	if g.remember == 0 {
		g.remember = defaultRemember
	}
	if g.now == nil {
		g.now = time.Now
	}
	return g, nil
}

// Format implements fmt.Formatter without what is remembered. It reads none of the fields,
// which others may be changing.
func (g *RefreshGate) Format(s fmt.State, verb rune) { formatShown(s, verb, "RefreshGate", nil) }

// LogValue implements slog.LogValuer without what is remembered.
func (g *RefreshGate) LogValue() slog.Value { return slog.StringValue("chabi.RefreshGate") }

// Refresh gives the new tokens for a refresh token: from a refresh with the same token that is
// running or remembered, or from a new one. Every caller gets a copy of its own.
//
// The error is ErrSignedOut when Chabi has ended the session, by the same rule as for a
// [Session], and that is remembered too. Any other error goes to all who waited, and the next
// call asks Chabi again: keep the session as it is. That has a limit: after a time limit or a
// lost answer Chabi may have used the token up, and then the next call ends the session.
//
// Take the life of the tokens from ExpiresAt. ExpiresIn and RefreshExpiresIn count from the
// refresh, which can be as long ago as Remember.
//
// Callers that share a refresh share its error too: do not change the fields of an *Error.
//
// sessionID is the session of the token, for Forget, or empty when it is not known.
//
// When ctx ends, only this caller stops waiting, with the error of ctx. Callers that share a
// refresh share the context values of the first one: Chabi sees the [Forwarded] of that one.
func (g *RefreshGate) Refresh(ctx context.Context, refreshToken Secret, sessionID string) (*Tokens, error) {
	if err := needed(argument{"the refresh token", refreshToken.Reveal()}); err != nil {
		return nil, err
	}
	shared, err := g.join(ctx, refreshToken, sessionID)
	if err != nil {
		return nil, err
	}
	select {
	case <-shared.done:
	case <-ctx.Done():
		select {
		case <-shared.done: // both were ready
		default:
			return nil, ctx.Err()
		}
	}
	if shared.err != nil {
		return nil, shared.err
	}
	return copyOf(shared.tokens), nil
}

// Forget drops what is remembered of a session: when the user signs out, and when the session
// was revoked. Otherwise a request with a copy of the old refresh token still gets the new
// tokens. An empty ID is no session, and nothing is dropped.
//
// Call Logout first, and Forget when it has returned, also when it failed. The other way round
// a request between the two can start a refresh, whose tokens are then remembered. Forget alone
// signs nobody out, and calls that wait for a running refresh still get its tokens.
func (g *RefreshGate) Forget(sessionID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweep()
	if sessionID == "" {
		return
	}
	for _, shared := range g.byKey {
		switch {
		case slices.Contains(shared.sessions, sessionID), shared.tokens != nil && shared.tokens.SessionID == sessionID:
			g.drop(shared)
		case !shared.ended:
			shared.forgotten = append(shared.forgotten, sessionID)
		}
	}
}

// join gives the refresh with this token, and starts it when there is none.
func (g *RefreshGate) join(ctx context.Context, refreshToken Secret, sessionID string) (*sharedRefresh, error) {
	key := keyOf(refreshToken)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweep()
	shared := g.byKey[key]
	// The sweep does not get to it when an earlier one looks new, by a clock that was set back.
	if shared != nil && shared.ended && !g.isCurrent(shared) {
		g.drop(shared)
		shared = nil
	}
	if shared == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		shared = &sharedRefresh{key: key, started: g.now(), done: make(chan struct{})}
		shared.place = g.inOrder.PushBack(shared)
		g.byKey[key] = shared
		ctx := context.WithoutCancel(ctx)
		answer := apart(errRefreshFunc, func() (*Tokens, error) { return g.refresh(ctx, refreshToken) })
		go func() { g.finish(shared, <-answer) }()
	}
	if !slices.Contains(shared.sessions, sessionID) {
		shared.sessions = append(shared.sessions, sessionID)
	}
	return shared, nil
}

var errRefreshFunc = errors.New("chabi: the function that refreshes panicked or did not return")

// finish keeps the outcome of a refresh, or only hands it to those who wait.
func (g *RefreshGate) finish(shared *sharedRefresh, o outcome[*Tokens]) {
	g.mu.Lock()
	defer g.mu.Unlock()
	keep := true
	switch refusal := endsSession(o.err); {
	case refusal != nil:
		shared.err = signedOut(refusal)
	case o.err != nil:
		shared.err, keep = o.err, false
	case !usable(o.value):
		shared.err = signedOut(nil)
	default:
		shared.tokens = o.value
		keep = !slices.Contains(shared.forgotten, o.value.SessionID)
	}
	shared.ended, shared.forgotten = true, nil
	close(shared.done)
	if !keep || !g.isCurrent(shared) {
		g.drop(shared)
	}
}

func (g *RefreshGate) isCurrent(shared *sharedRefresh) bool {
	return g.now().Sub(shared.started) < g.remember
}

// sweep drops what is remembered no longer. A refresh that is running stays, however long it
// takes: a second one would end the session. All are remembered equally long, so behind the
// first one that still is there is nothing to drop. It is called with mu held.
func (g *RefreshGate) sweep() {
	for place := g.inOrder.Front(); place != nil; {
		shared := place.Value.(*sharedRefresh)
		place = place.Next() // before shared leaves the list
		if !shared.ended {
			continue
		}
		if g.isCurrent(shared) {
			return
		}
		g.drop(shared)
	}
}

// drop is called with mu held. A newer refresh with the same token stays: Forget may have
// dropped this one before.
func (g *RefreshGate) drop(shared *sharedRefresh) {
	if g.byKey[shared.key] == shared {
		delete(g.byKey, shared.key)
		g.inOrder.Remove(shared.place)
	}
}

// copyOf copies all that a caller could change.
func copyOf(tokens *Tokens) *Tokens {
	t := *tokens
	if t.Device != nil {
		device := *t.Device
		t.Device = &device
	}
	if t.User != nil {
		user := *t.User
		user.Fields, user.Raw = maps.Clone(user.Fields), bytes.Clone(user.Raw)
		t.User = &user
	}
	return &t
}
