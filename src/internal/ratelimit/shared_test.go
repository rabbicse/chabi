package ratelimit

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeShared is one budget used by several instances.
type fakeShared struct {
	left int
	err  error
	keys []string
}

func (f *fakeShared) Take(_ context.Context, key string, perSecond float64, burst int) (bool, time.Duration, error) {
	f.keys = append(f.keys, key)
	if f.err != nil {
		return false, 0, f.err
	}
	if perSecond != 1 || burst != 5 {
		return false, 0, errors.New("wrong limits")
	}
	if f.left == 0 {
		return false, 7 * time.Second, nil
	}
	f.left--
	return true, 0, nil
}

func newShared(f *fakeShared) *Shared {
	local := New(60, 5)
	start := time.Now()
	local.SetClock(func() time.Time { return start })
	return NewShared(local, f, func(id string) string { return "hidden:" + id })
}

func TestSharedLimitCoversAllInstances(t *testing.T) {
	f := &fakeShared{left: 5}
	a, b := newShared(f), newShared(f)
	for i := range 5 {
		if ok, _ := []*Shared{a, b}[i%2].Allow("ip"); !ok {
			t.Fatalf("request %d was refused", i+1)
		}
	}
	for _, s := range []*Shared{a, b} {
		if ok, wait := s.Allow("ip"); ok || wait != 7*time.Second {
			t.Fatalf("over the shared limit: %v, %v", ok, wait)
		}
	}
	for _, k := range f.keys {
		if k != "hidden:ip" {
			t.Fatalf("the shared server was sent the key %q", k)
		}
	}
}

// An outage must never switch the limit off. The local budget also counts
// requests made before it, so an outage does not give out a new burst.
func TestSharedLimitFallsBackToTheLocalLimit(t *testing.T) {
	f := &fakeShared{left: 100}
	s := newShared(f)
	for range 3 {
		s.Allow("ip")
	}
	f.err = errors.New("connection refused")
	allowed := 0
	for range 20 {
		if ok, _ := s.Allow("ip"); ok {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("%d requests allowed during the outage, want the 2 left in the local budget", allowed)
	}
	if n := s.LocalOnly(); n != 2 {
		t.Errorf("LocalOnly = %d, want 2", n)
	}
}

// A flood is refused locally, so it does not reach the shared server.
func TestSharedLimitStopsFloodsLocally(t *testing.T) {
	f := &fakeShared{left: 100}
	s := newShared(f)
	for range 1000 {
		s.Allow("ip")
	}
	if len(f.keys) != 5 {
		t.Fatalf("%d of 1000 requests reached the shared server, want 5", len(f.keys))
	}
}

func TestSharedLimitCanBeSwitchedOff(t *testing.T) {
	f := &fakeShared{}
	s := NewShared(New(0, 5), f, func(id string) string { return id })
	if ok, _ := s.Allow("ip"); !ok || len(f.keys) != 0 {
		t.Fatalf("a disabled limit refused a request or called the shared server: %v, %v", ok, f.keys)
	}
}
