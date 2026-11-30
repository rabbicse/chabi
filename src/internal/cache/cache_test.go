package cache_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/cache/cachetest"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const secret = "a-test-secret-of-at-least-32-chars"

func newSealer(t *testing.T, s string) *cache.Sealer {
	t.Helper()
	sl, err := cache.NewSealer(s)
	if err != nil {
		t.Fatal(err)
	}
	return sl
}

func TestSealerRoundTripHidesTheValue(t *testing.T) {
	s, now := newSealer(t, secret), time.Now()
	sealed := s.Seal("key", []byte("client-secret-hash"), now, now.Add(time.Minute))
	if bytes.Contains(sealed, []byte("client-secret-hash")) {
		t.Fatal("the sealed value is readable")
	}
	got, loaded, ok := s.Open("key", sealed, now)
	if !ok || string(got) != "client-secret-hash" || !loaded.Equal(now) {
		t.Fatalf("Open = %q, %v, %v", got, loaded, ok)
	}
}

func TestSealerRejects(t *testing.T) {
	s, now := newSealer(t, secret), time.Now()
	sealed := s.Seal("key", []byte("value"), now, now.Add(time.Minute))
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, _, ok := s.Open("key", bad, now); ok {
			t.Fatalf("accepted a value with byte %d changed", i)
		}
	}
	if _, _, ok := s.Open("other-key", sealed, now); ok {
		t.Error("accepted a value copied from another key")
	}
	if _, _, ok := newSealer(t, strings.Repeat("x", 32)).Open("key", sealed, now); ok {
		t.Error("accepted a value sealed with another secret")
	}
	if _, _, ok := s.Open("key", sealed, now.Add(time.Minute)); ok {
		t.Error("accepted an expired value, so replaying old values would work")
	}
	for _, b := range [][]byte{nil, {}, []byte("short"), sealed[:len(sealed)-1]} {
		if _, _, ok := s.Open("key", b, now); ok {
			t.Errorf("accepted a damaged value of %d bytes", len(b))
		}
	}
	if _, err := cache.NewSealer(strings.Repeat("x", 31)); err == nil {
		t.Error("accepted a secret shorter than 32 characters")
	}
}

func TestSealerKeysAreHiddenAndStable(t *testing.T) {
	s := newSealer(t, secret)
	k := s.Key("ratelimit", "192.0.2.1")
	if strings.Contains(k, "192.0.2.1") {
		t.Errorf("key %q shows the address", k)
	}
	if k != newSealer(t, secret).Key("ratelimit", "192.0.2.1") {
		t.Error("instances with the same secret use different keys")
	}
	if k == s.Key("tenant", "192.0.2.1") || k == s.Key("ratelimit", "192.0.2.2") ||
		k == newSealer(t, strings.Repeat("x", 32)).Key("ratelimit", "192.0.2.1") {
		t.Error("different inputs or secrets share a key")
	}
}

// flaky is a Backend that can be told to fail or hang.
type flaky struct {
	*cachetest.Memory
	down  atomic.Bool
	hang  atomic.Bool
	calls atomic.Int64
}

func (f *flaky) gate(ctx context.Context) error {
	f.calls.Add(1)
	if f.hang.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	if f.down.Load() {
		return errors.New("connection refused")
	}
	return ctx.Err() // as a real client does
}

func (f *flaky) Read(ctx context.Context, key string) ([]byte, string, error) {
	if err := f.gate(ctx); err != nil {
		return nil, "", err
	}
	return f.Memory.Read(ctx, key)
}

func (f *flaky) BeginWrite(ctx context.Context, key, token string, hold time.Duration) error {
	if err := f.gate(ctx); err != nil {
		return err
	}
	return f.Memory.BeginWrite(ctx, key, token, hold)
}

func newGuard() (*cache.Guard, *flaky, *testutil.Clock) {
	f, clock := &flaky{Memory: cachetest.NewMemory()}, testutil.NewClock()
	g := cache.NewGuard(f, testutil.Logger())
	g.SetClock(clock.Now)
	return g, f, clock
}

func TestGuardConformance(t *testing.T) {
	cachetest.Run(t, cache.NewGuard(cachetest.NewMemory(), testutil.Logger()))
}

func TestGuardStopsCallingAFailedBackendAndRecovers(t *testing.T) {
	g, f, clock := newGuard()
	f.down.Store(true)
	for range 50 {
		if _, _, err := g.Read(t.Context(), "k"); err == nil {
			t.Fatal("a failed read returned no error")
		}
	}
	if n := f.calls.Load(); n != cache.FailureLimit {
		t.Fatalf("a failing backend was called %d times, want %d", n, cache.FailureLimit)
	}
	if g.Available() {
		t.Error("reported as available during the outage")
	}

	// After the pause, only one call checks whether it is back.
	clock.Advance(cache.Pause)
	for range 10 {
		_, _, _ = g.Read(t.Context(), "k")
	}
	if n := f.calls.Load(); n != cache.FailureLimit+1 {
		t.Fatalf("%d calls after one pause, want %d", n, cache.FailureLimit+1)
	}

	f.down.Store(false)
	clock.Advance(cache.Pause)
	for range 5 {
		if _, _, err := g.Read(t.Context(), "k"); err != nil {
			t.Fatalf("not used again after recovery: %v", err)
		}
	}
	if !g.Available() {
		t.Error("reported as unavailable after recovery")
	}
}

func TestGuardLimitsAHangingCall(t *testing.T) {
	g, f, _ := newGuard()
	f.hang.Store(true)
	begin := time.Now()
	if _, _, err := g.Read(context.Background(), "k"); err == nil {
		t.Fatal("a hanging read returned no error")
	}
	if d := time.Since(begin); d > 5*cache.CallTimeout {
		t.Errorf("a hanging read took %v, limit %v", d, cache.CallTimeout)
	}
}

// Callers who give up say nothing about the backend, so they must not be able
// to switch the cache and shared limits off.
func TestGuardIgnoresCancelledCallers(t *testing.T) {
	g, f, clock := newGuard()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.hang.Store(true)
	for range 2 * cache.FailureLimit {
		_, _, _ = g.Read(ctx, "k")
	}
	f.hang.Store(false)
	if _, _, err := g.Read(t.Context(), "k"); err != nil {
		t.Fatalf("cancelled callers stopped the backend being used: %v", err)
	}

	// A cancelled check must not leave the guard closed for good either.
	f.down.Store(true)
	for range cache.FailureLimit {
		_, _, _ = g.Read(t.Context(), "k")
	}
	clock.Advance(cache.Pause)
	f.down.Store(false)
	f.hang.Store(true)
	_, _, _ = g.Read(ctx, "k")
	f.hang.Store(false)
	if _, _, err := g.Read(t.Context(), "k"); err != nil {
		t.Fatalf("a cancelled check blocked recovery: %v", err)
	}
}

// Another instance may still be serving the cached copy, so a write must try
// to clear it even while this instance has stopped reading.
func TestGuardAlwaysTriesWritesAndFinishesThem(t *testing.T) {
	g, f, _ := newGuard()
	f.down.Store(true)
	for range cache.FailureLimit {
		_, _, _ = g.Read(t.Context(), "k")
	}
	f.down.Store(false)
	before := f.calls.Load()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.BeginWrite(ctx, "k", "t", time.Minute); err != nil {
		t.Fatalf("the write was not sent: %v", err)
	}
	if f.calls.Load() != before+1 {
		t.Fatal("the write never reached the backend")
	}
}

func TestGuardReportsWhenTheBackendCanBeTrusted(t *testing.T) {
	g, f, clock := newGuard()
	read := func() { _, _, _ = g.Read(t.Context(), "k") }
	read()
	if !g.TrustedSince().IsZero() {
		t.Error("a backend that never failed is not fully trusted")
	}
	// Even one failure may have been a lost write on another instance.
	f.down.Store(true)
	read()
	clock.Advance(time.Minute)
	f.down.Store(false)
	read()
	back := clock.Now()
	clock.Advance(time.Minute)
	read()
	if got := g.TrustedSince(); !got.Equal(back) {
		t.Errorf("TrustedSince = %v, want the first answer after the failure, %v", got, back)
	}
}

// slowRead holds its first Read until released, then lets it succeed.
type slowRead struct {
	*flaky
	slow             atomic.Bool
	started, release chan struct{}
}

func (s *slowRead) Read(ctx context.Context, key string) ([]byte, string, error) {
	if s.slow.CompareAndSwap(true, false) {
		close(s.started)
		<-s.release
		return s.Memory.Read(ctx, key)
	}
	return s.flaky.Read(ctx, key)
}

func TestCallFromBeforeAFailureDoesNotProveRecovery(t *testing.T) {
	b := &slowRead{flaky: &flaky{Memory: cachetest.NewMemory()}, started: make(chan struct{}), release: make(chan struct{})}
	clock := testutil.NewClock()
	g := cache.NewGuard(b, testutil.Logger())
	g.SetClock(clock.Now)
	b.slow.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); _, _, _ = g.Read(context.Background(), "k") }()
	<-b.started
	b.down.Store(true)
	_, _, _ = g.Read(t.Context(), "k")
	close(b.release)
	<-done
	clock.Advance(time.Minute)
	if got := g.TrustedSince(); !got.Equal(clock.Now()) {
		t.Errorf("TrustedSince = %v during the outage, want now, %v", got, clock.Now())
	}
}
