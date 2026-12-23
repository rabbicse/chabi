package main

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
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
	if got := r.newest(context.Background(), "rt-1"); got != "rt-2" {
		t.Errorf("newest = %q", got)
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
	if r.newest(context.Background(), "rt-a") != "rt-a" || r.newest(context.Background(), "rt-b") != "rt-b" || r.size() != 1 {
		t.Error("sid-1 entries survived forget")
	}
	if r.newest(context.Background(), "rt-c") != "rt-c+" {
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

// Finished entries leave the map once their 10 seconds are over, even if
// their refresh token is never presented again, so the map holds no more
// refresh tokens than were refreshed in the last 10 seconds.
func TestRefresherSweepsExpiredEntries(t *testing.T) {
	ck := newClock()
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		return chabi.Tokens{AccessToken: "new", RefreshToken: rt + "+", ExpiresIn: 900}, nil
	})
	r.Do(context.Background(), "rt-a", "sid-a")
	ck.Add(9 * time.Second)
	r.Do(context.Background(), "rt-b", "sid-b")
	if n := r.size(); n != 2 {
		t.Fatalf("%d entries within the window, want 2", n)
	}
	ck.Add(time.Second) // rt-a is 10 s old now
	r.Do(context.Background(), "rt-c", "sid-c")
	if n := r.size(); n != 2 {
		t.Errorf("%d entries, want 2 (rt-a swept)", n)
	}
	if got := r.newest(context.Background(), "rt-b"); got != "rt-b+" {
		t.Errorf("an entry inside the window was swept: newest = %q", got)
	}
	// Many distinct refreshes, one a second: never more than a window's worth.
	for i := range 200 {
		ck.Add(time.Second)
		r.Do(context.Background(), "rt-many-"+strconv.Itoa(i), "sid")
		if n := r.size(); n > 11 {
			t.Fatalf("after %d refreshes the map holds %d entries", i+1, n)
		}
	}
}

// The background sweep empties the map without any further refresh, and
// stops when its context ends.
func TestRefresherSweepLoop(t *testing.T) {
	ck := newClock()
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		return chabi.Tokens{AccessToken: "new", RefreshToken: "rt-2", ExpiresIn: 900}, nil
	})
	r.Do(context.Background(), "rt-1", "sid")
	ck.Add(rememberFor)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { r.sweepEvery(ctx, time.Millisecond); close(stopped) }()
	for deadline := time.Now().Add(2 * time.Second); r.size() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the sweep did not remove the expired entry")
		}
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the sweep did not stop")
	}
}

// Sign-out during a refresh waits for it, so it ends the session with the
// newest refresh token rather than the spent one.
func TestRefresherNewestWaitsForAnInFlightRefresh(t *testing.T) {
	ck := newClock()
	release := make(chan struct{})
	r := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) {
		<-release
		return chabi.Tokens{AccessToken: "new", RefreshToken: "rt-2", ExpiresIn: 900}, nil
	})
	go r.Do(context.Background(), "rt-1", "sid")
	for deadline := time.Now().Add(2 * time.Second); r.waiting() < 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the refresh did not start")
		}
	}
	got := make(chan string)
	go func() { got <- r.newest(context.Background(), "rt-1") }()
	select {
	case v := <-got:
		t.Fatalf("newest answered %q before the refresh ended", v)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if v := <-got; v != "rt-2" {
		t.Errorf("newest = %q, want rt-2", v)
	}
	// Bounded by its context when the refresh never ends.
	stuck := newTestRefresher(ck, func(rt string) (chabi.Tokens, error) { select {} })
	go stuck.Do(context.Background(), "rt-9", "sid")
	for stuck.waiting() < 1 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if v := stuck.newest(ctx, "rt-9"); v != "rt-9" {
		t.Errorf("newest after its deadline = %q, want the token itself", v)
	}
}
