package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/chabi-fullstack-vite-go/chabi"
)

func newTestRefresher(ck *clock, call func(rt string) (chabi.Tokens, error)) *refresher {
	return newRefresher(func(_ context.Context, rt string) (chabi.Tokens, error) { return call(rt) }, ck.Now)
}

func TestRefresherMergesConcurrentCalls(t *testing.T) {
	ck := newClock()
	var calls atomic.Int32
	release := make(chan struct{})
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		calls.Add(1)
		<-release
		return chabi.Tokens{AccessToken: "new", RefreshToken: "rt-2", ExpiresIn: 900}, nil
	})
	var wg sync.WaitGroup
	results := make([]string, 6)
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := r.Do(context.Background(), "rt-1", "sid")
			if err == nil {
				results[i] = tok.RefreshToken
			}
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); r.waiting() < 6; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d callers arrived", r.waiting())
		}
	}
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("%d upstream calls, want 1", n)
	}
	for i, got := range results {
		if got != "rt-2" {
			t.Errorf("caller %d got %q", i, got)
		}
	}
}

func TestRefresherRemembersResultsForTenSeconds(t *testing.T) {
	ck := newClock()
	var calls atomic.Int32
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		calls.Add(1)
		return chabi.Tokens{AccessToken: "new", RefreshToken: "rt-2", ExpiresIn: 900, RefreshExpiresIn: 1000}, nil
	})
	r.Do(context.Background(), "rt-1", "sid")
	ck.Add(4 * time.Second)
	tok, err := r.Do(context.Background(), "rt-1", "sid")
	if err != nil || calls.Load() != 1 {
		t.Fatalf("second call within 10 s: %v, %d calls", err, calls.Load())
	}
	// A remembered answer reports the lifetime left, not the original one.
	if tok.ExpiresIn != 896 || tok.RefreshExpiresIn != 996 {
		t.Errorf("remembered lifetimes %d %d, want 896 996", tok.ExpiresIn, tok.RefreshExpiresIn)
	}
	if got := r.latest("rt-1"); got != "rt-2" {
		t.Errorf("latest = %q", got)
	}
	ck.Add(6 * time.Second)
	r.Do(context.Background(), "rt-1", "sid")
	if calls.Load() != 2 {
		t.Errorf("after 10 s: %d calls, want 2", calls.Load())
	}
}

func TestRefresherRemembersRefusalsButNotTransientFailures(t *testing.T) {
	ck := newClock()
	var calls atomic.Int32
	var answer error
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		calls.Add(1)
		return chabi.Tokens{}, answer
	})
	answer = chabi.Unavailable()
	r.Do(context.Background(), "rt-1", "sid")
	r.Do(context.Background(), "rt-1", "sid")
	if calls.Load() != 2 {
		t.Errorf("transient failure remembered: %d calls", calls.Load())
	}
	answer = chabi.FromChabi("invalid_refresh_token", "x", nil)
	r.Do(context.Background(), "rt-2", "sid")
	_, err := r.Do(context.Background(), "rt-2", "sid")
	var e *chabi.Error
	if calls.Load() != 3 || !errors.As(err, &e) || e.Code != "invalid_refresh_token" {
		t.Errorf("refusal not remembered: %d calls, %v", calls.Load(), err)
	}
}

func TestRefresherForgetsASession(t *testing.T) {
	ck := newClock()
	var calls atomic.Int32
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		calls.Add(1)
		return chabi.Tokens{AccessToken: "new", RefreshToken: rt + "+", ExpiresIn: 900}, nil
	})
	r.Do(context.Background(), "rt-a", "sid-1")
	r.Do(context.Background(), "rt-b", "sid-1")
	r.Do(context.Background(), "rt-c", "sid-2")
	r.forget("sid-1")
	if r.latest("rt-a") != "rt-a" || r.latest("rt-b") != "rt-b" {
		t.Error("sid-1 entries survived forget")
	}
	if r.latest("rt-c") != "rt-c+" {
		t.Error("another session's entry was forgotten")
	}
}

func TestRefresherCallerCancellationDoesNotCancelTheCall(t *testing.T) {
	ck := newClock()
	release := make(chan struct{})
	var calls atomic.Int32
	r := newRefresher(func(ctx context.Context, rt string) (chabi.Tokens, error) {
		calls.Add(1)
		<-release
		if ctx.Err() != nil {
			return chabi.Tokens{}, ctx.Err()
		}
		return chabi.Tokens{RefreshToken: "rt-2", ExpiresIn: 900}, nil
	}, ck.Now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { _, err := r.Do(ctx, "rt-1", "sid"); done <- err }()
	for r.waiting() < 1 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err == nil {
		t.Error("a cancelled caller got a result")
	}
	close(release)
	tok, err := r.Do(context.Background(), "rt-1", "sid")
	if err != nil || tok.RefreshToken != "rt-2" || calls.Load() != 1 {
		t.Errorf("the shared call did not survive its first caller: %v %v %d", tok, err, calls.Load())
	}
}
