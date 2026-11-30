package cached

import (
	"context"
	"fmt"
	"sync"
)

// group makes sure each key has at most one load running. A caller only ever
// shares a load that starts after it called, never one already running: that
// one may have read the record before a write this caller must see. So a
// caller waits for two loads at most.
type group struct {
	mu   sync.Mutex
	keys map[string]*queue
}

type queue struct{ next *result } // the load that starts when this one ends

type result struct {
	done chan struct{}
	raw  []byte
	err  error
}

// do runs load without the caller's cancellation, because others may be
// waiting for the result. Each caller still stops waiting when its own
// context ends.
func (g *group) do(ctx context.Context, key string, load func(context.Context) ([]byte, error)) ([]byte, error) {
	g.mu.Lock()
	if g.keys == nil {
		g.keys = map[string]*queue{}
	}
	var r *result
	if q, running := g.keys[key]; !running {
		r = &result{done: make(chan struct{})}
		g.keys[key] = &queue{}
		go g.run(context.WithoutCancel(ctx), key, r, load)
	} else {
		if q.next == nil {
			q.next = &result{done: make(chan struct{})}
		}
		r = q.next
	}
	g.mu.Unlock()
	select {
	case <-r.done:
		return r.raw, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *group) run(ctx context.Context, key string, r *result, load func(context.Context) ([]byte, error)) {
	for r != nil {
		loadCtx, cancel := context.WithTimeout(ctx, loadTimeout)
		r.raw, r.err = safely(loadCtx, load)
		cancel()
		close(r.done)
		g.mu.Lock()
		q := g.keys[key]
		r, q.next = q.next, nil
		if r == nil {
			delete(g.keys, key)
		}
		g.mu.Unlock()
	}
}

// safely turns a panic into an error. Loads run in a goroutine of their own,
// where a panic would stop the whole server.
func safely(ctx context.Context, load func(context.Context) ([]byte, error)) (raw []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			raw, err = nil, fmt.Errorf("loading a record panicked: %v", p)
		}
	}()
	return load(ctx)
}
