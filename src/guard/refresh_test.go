package guard

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// stallingTransport behaves normally until stall is called. After that, each
// request waits until it is released or its context ends, like a server that
// accepts connections and never answers.
type stallingTransport struct {
	stalled     atomic.Bool
	requests    atomic.Int64
	hadDeadline atomic.Bool
	started     chan struct{} // receives once per stalled request
	release     chan struct{} // closed to let stalled requests through
}

func newStallingTransport() *stallingTransport {
	return &stallingTransport{started: make(chan struct{}, 100), release: make(chan struct{})}
}

func (s *stallingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.requests.Add(1)
	if s.stalled.Load() {
		_, ok := r.Context().Deadline()
		s.hadDeadline.Store(ok)
		s.started <- struct{}{}
		select {
		case <-s.release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (s *stallingTransport) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-s.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no JWKS request was made")
	}
}

// warmGuard returns a guard that has already fetched its keys, and a function
// that moves its clock forward.
func warmGuard(t *testing.T, f *fakeChabi, s jwt.Signer, client *http.Client) (*Guard, func(time.Duration)) {
	t.Helper()
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var offset atomic.Int64
	g.now = func() time.Time { return start.Add(time.Duration(offset.Load())) }
	if _, err := g.Verify(t.Context(), f.token(t, s, nil)); err != nil {
		t.Fatal(err)
	}
	return g, func(d time.Duration) { offset.Add(int64(d)) }
}

func TestStalledRefreshIsSharedAndNotRepeated(t *testing.T) {
	f := newFakeChabi(t)
	k := f.addKey(t, "k1")
	tr := newStallingTransport()
	const timeout = 500 * time.Millisecond
	g, advance := warmGuard(t, f, k, &http.Client{Transport: tr, Timeout: timeout})
	tok := f.token(t, k, nil)
	advance(10 * time.Minute)
	tr.stalled.Store(true)

	const checks = 6
	var wg sync.WaitGroup
	errs := make([]error, checks)
	begin := time.Now()
	for i := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = g.Verify(context.Background(), tok)
		}()
	}
	wg.Wait()
	elapsed := time.Since(begin)
	for _, err := range errs {
		if err != nil {
			t.Errorf("valid token rejected while the keys endpoint was stalled: %v", err)
		}
	}
	// One after another, these would take 6 timeouts.
	if elapsed > 3*timeout {
		t.Errorf("%d checks took %v with a %v timeout: they waited for each other", checks, elapsed, timeout)
	}

	// The failed refresh must not be tried again by the next request.
	if _, err := g.Verify(context.Background(), tok); err != nil {
		t.Errorf("valid token rejected after a failed refresh: %v", err)
	}
	if n := tr.requests.Load(); n != 2 {
		t.Errorf("JWKS requested %d times, want 2 (the first fetch and one failed refresh)", n)
	}

	// Once the retry window has passed and Chabi is back, it recovers.
	tr.stalled.Store(false)
	k2 := f.addKey(t, "k2")
	advance(minRefetch + time.Second)
	if _, err := g.Verify(context.Background(), f.token(t, k2, nil)); err != nil {
		t.Errorf("new key not picked up after recovery: %v", err)
	}
}

func TestStalledRefreshDoesNotDelayFreshKeys(t *testing.T) {
	f := newFakeChabi(t)
	k := f.addKey(t, "k1")
	tr := newStallingTransport()
	g, advance := warmGuard(t, f, k, &http.Client{Transport: tr, Timeout: 30 * time.Second})
	tok := f.token(t, k, nil)
	unknown := f.token(t, jwt.Signer{Key: k.Key, KeyID: "made-up"}, nil)
	advance(minRefetch + time.Second) // still well inside CacheTTL
	tr.stalled.Store(true)

	unknownDone := make(chan error, 1)
	go func() {
		_, err := g.Verify(context.Background(), unknown)
		unknownDone <- err
	}()
	tr.waitStarted(t)

	done := make(chan error, 1)
	go func() {
		_, err := g.Verify(context.Background(), tok)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("valid token rejected: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("a token with a made-up key ID delayed a check whose key was cached and fresh")
	}
	close(tr.release)
	if err := <-unknownDone; err == nil {
		t.Error("token with a made-up key ID accepted")
	}
}

func TestCancelledRequestDoesNotCancelTheSharedRefresh(t *testing.T) {
	f := newFakeChabi(t)
	k := f.addKey(t, "k1")
	tr := newStallingTransport()
	g, advance := warmGuard(t, f, k, &http.Client{Transport: tr, Timeout: 30 * time.Second})
	rotated := f.token(t, f.addKey(t, "k2"), nil)
	advance(minRefetch + time.Second)
	tr.stalled.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := g.Verify(ctx, rotated)
		first <- err
	}()
	tr.waitStarted(t)
	cancel()
	select {
	case err := <-first:
		if err == nil {
			t.Error("token accepted before its key was fetched")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a cancelled request kept waiting for the refresh")
	}

	second := make(chan error, 1)
	go func() {
		_, err := g.Verify(context.Background(), rotated)
		second <- err
	}()
	close(tr.release)
	if err := <-second; err != nil {
		t.Errorf("token signed with the rotated key rejected: %v", err)
	}
	if n := tr.requests.Load(); n != 2 {
		t.Errorf("JWKS requested %d times, want 2: the cancelled request took the refresh down with it", n)
	}
}

func TestStaleKeysWaitOnlyBrieflyForARefresh(t *testing.T) {
	f := newFakeChabi(t)
	k := f.addKey(t, "k1")
	tr := newStallingTransport()
	defer close(tr.release)
	g, advance := warmGuard(t, f, k, &http.Client{Transport: tr, Timeout: 8 * time.Second})
	tok := f.token(t, k, nil)
	advance(10 * time.Minute)
	tr.stalled.Store(true)

	begin := time.Now()
	if _, err := g.Verify(context.Background(), tok); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if d := time.Since(begin); d > 4*time.Second {
		t.Errorf("a check with a usable old key waited %v for a stalled refresh", d)
	}

	// The wait counts from the start of the refresh, so later checks made
	// during the same refresh do not wait again.
	begin = time.Now()
	for range 20 {
		if _, err := g.Verify(context.Background(), tok); err != nil {
			t.Fatalf("valid token rejected: %v", err)
		}
	}
	if d := time.Since(begin); d > 4*time.Second {
		t.Errorf("20 later checks took %v: each one waited again", d)
	}
}

func TestRefreshHasATimeLimitWithoutAClientTimeout(t *testing.T) {
	f := newFakeChabi(t)
	k := f.addKey(t, "k1")
	tr := newStallingTransport()
	defer close(tr.release)
	tr.stalled.Store(true)
	g, err := New(Config{Issuer: f.srv.URL, Audience: "app-1", HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := g.Verify(ctx, f.token(t, k, nil))
		done <- err
	}()
	tr.waitStarted(t)
	if !tr.hadDeadline.Load() {
		t.Error("the refresh has no time limit, so one stalled request would block every later refresh")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("token accepted with no keys available")
		}
	case <-time.After(3 * time.Second):
		t.Error("a cancelled request kept waiting for the first fetch")
	}
}
