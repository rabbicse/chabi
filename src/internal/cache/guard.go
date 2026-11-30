package cache

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// CallTimeout limits each call, so a slow server cannot slow sign-ins much.
	CallTimeout = 250 * time.Millisecond
	// FailureLimit failures in a row make the Guard stop calling the server.
	FailureLimit = 3
	// Pause is how long it then waits before one call checks the server again.
	Pause = 2 * time.Second
)

// Guard keeps a slow or failed Backend from slowing Chabi down. It limits how
// long each call takes. After several failures in a row it stops calling the
// backend, apart from one check after each pause, and returns ErrUnavailable.
//
// BeginWrite and EndWrite are always sent, even if the caller has gone away:
// another instance may still be reading the value they clear.
type Guard struct {
	b        Backend
	log      *slog.Logger
	now      func() time.Time
	failed   atomic.Int64
	mu       sync.Mutex
	failures int       // in a row
	retryAt  time.Time // when to check next; used once failures >= FailureLimit
	unsure   bool      // a call has failed, and none made since has worked
	trusted  time.Time // when a call last worked after a failure
}

func NewGuard(b Backend, log *slog.Logger) *Guard {
	return &Guard{b: b, log: log, now: time.Now}
}

// SetClock replaces the time source; for tests.
func (g *Guard) SetClock(now func() time.Time) { g.now = now }

// Available reports whether the backend is being used.
func (g *Guard) Available() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failures < FailureLimit
}

// Failures is how many calls have failed since the start. Calls that were
// never sent are not counted.
func (g *Guard) Failures() int64 { return g.failed.Load() }

// TrustedSince returns the time before which nothing in the backend can be
// trusted. Another instance may have failed to clear a value during an outage,
// so once a call has failed, values from before the next one that works may
// be wrong. It is zero if no call has failed.
func (g *Guard) TrustedSince() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.unsure {
		return g.now()
	}
	return g.trusted
}

func (g *Guard) admit() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failures < FailureLimit {
		return true
	}
	if now := g.now(); !now.Before(g.retryAt) {
		g.retryAt = now.Add(Pause) // this call is the check; others wait for the next
		return true
	}
	return false
}

// record notes a result. cancelled means the caller gave up, which says
// nothing about the backend, so the next call may check it instead. before is
// Failures() when the call began: if it has changed, the call began before the
// latest failure, so its success does not show that the backend has recovered.
func (g *Guard) record(err error, cancelled bool, before int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	down := g.failures >= FailureLimit
	switch {
	case err == nil && before != g.failed.Load():
	case err == nil:
		if g.unsure {
			g.unsure, g.trusted = false, g.now()
		}
		g.failures = 0
		if down {
			g.log.Info("the shared cache is available again")
		}
	case cancelled:
		if down {
			g.retryAt = g.now()
		}
	default:
		g.failed.Add(1)
		g.unsure = true
		g.failures = min(g.failures+1, FailureLimit)
		g.retryAt = g.now().Add(Pause)
		if !down && g.failures == FailureLimit {
			g.log.Error("the shared cache is unavailable; using the main database and each instance's own rate limits", "error", err)
		}
	}
}

func (g *Guard) call(ctx context.Context, fn func(context.Context) error) error {
	if !g.admit() {
		return ErrUnavailable
	}
	before := g.Failures()
	callCtx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	err := fn(callCtx)
	g.record(err, ctx.Err() != nil, before)
	return err
}

func (g *Guard) always(ctx context.Context, fn func(context.Context) error) error {
	before := g.Failures()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), CallTimeout)
	defer cancel()
	err := fn(ctx)
	g.record(err, false, before)
	return err
}

func (g *Guard) Ping(ctx context.Context) error {
	return g.call(ctx, g.b.Ping)
}

func (g *Guard) Close() error { return g.b.Close() }

func (g *Guard) Read(ctx context.Context, key string) (value []byte, fence string, err error) {
	err = g.call(ctx, func(ctx context.Context) (err error) {
		value, fence, err = g.b.Read(ctx, key)
		return err
	})
	return value, fence, err
}

func (g *Guard) Fill(ctx context.Context, key, fence string, value []byte, ttl time.Duration) error {
	return g.call(ctx, func(ctx context.Context) error { return g.b.Fill(ctx, key, fence, value, ttl) })
}

func (g *Guard) BeginWrite(ctx context.Context, key, token string, hold time.Duration) error {
	return g.always(ctx, func(ctx context.Context) error { return g.b.BeginWrite(ctx, key, token, hold) })
}

func (g *Guard) EndWrite(ctx context.Context, key, token string, value []byte, ttl, hold time.Duration) error {
	return g.always(ctx, func(ctx context.Context) error { return g.b.EndWrite(ctx, key, token, value, ttl, hold) })
}

func (g *Guard) Take(ctx context.Context, key string, perSecond float64, burst int) (ok bool, wait time.Duration, err error) {
	err = g.call(ctx, func(ctx context.Context) (err error) {
		ok, wait, err = g.b.Take(ctx, key, perSecond, burst)
		return err
	})
	return ok, wait, err
}
