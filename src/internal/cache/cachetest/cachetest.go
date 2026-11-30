// Package cachetest holds the rules every cache.Backend must follow, and an
// in-memory Backend for tests that do not need a real server.
package cachetest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/cache"
)

var seq atomic.Int64

// Run checks a Backend. It uses keys of its own, so the server may be shared.
func Run(t *testing.T, b cache.Backend) {
	ctx := context.Background()
	const ttl, hold = time.Minute, time.Minute
	newKey := func() string { return fmt.Sprintf("cachetest:%d:%d", time.Now().UnixNano(), seq.Add(1)) }
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, key string) (string, string) {
		t.Helper()
		v, fence, err := b.Read(ctx, key)
		must(t, err)
		return string(v), fence
	}
	want := func(t *testing.T, key, value string) {
		t.Helper()
		if got, _ := read(t, key); got != value {
			t.Fatalf("value = %q, want %q", got, value)
		}
	}

	t.Run("Ping", func(t *testing.T) { must(t, b.Ping(ctx)) })

	t.Run("FillThenRead", func(t *testing.T) {
		key := newKey()
		v, fence := read(t, key)
		if v != "" {
			t.Fatalf("a new key has the value %q", v)
		}
		must(t, b.Fill(ctx, key, fence, []byte("a\x00b\xff"), ttl))
		want(t, key, "a\x00b\xff")
	})

	t.Run("ValuesExpire", func(t *testing.T) {
		key := newKey()
		_, fence := read(t, key)
		must(t, b.Fill(ctx, key, fence, []byte("v"), 50*time.Millisecond))
		eventually(t, "the value never expired", func() bool { v, _ := read(t, key); return v == "" })
	})

	t.Run("BeginWriteDeletesAndBlocksFills", func(t *testing.T) {
		key := newKey()
		_, before := read(t, key)
		must(t, b.Fill(ctx, key, before, []byte("old"), ttl))
		must(t, b.BeginWrite(ctx, key, "t1", hold))
		want(t, key, "")
		_, during := read(t, key)
		for _, fence := range []string{before, during} {
			must(t, b.Fill(ctx, key, fence, []byte("stale"), ttl))
			want(t, key, "")
		}
	})

	// A reader that loaded the old record before the write must not be able
	// to store it after the write.
	t.Run("SlowReaderCannotFillAfterWrite", func(t *testing.T) {
		key := newKey()
		_, before := read(t, key)
		must(t, b.BeginWrite(ctx, key, "t1", hold))
		_, during := read(t, key)
		must(t, b.EndWrite(ctx, key, "t1", nil, ttl, hold))
		for _, fence := range []string{before, during} {
			must(t, b.Fill(ctx, key, fence, []byte("stale"), ttl))
			want(t, key, "")
		}
		_, after := read(t, key)
		must(t, b.Fill(ctx, key, after, []byte("new"), ttl))
		want(t, key, "new")
	})

	t.Run("EndWriteStoresValue", func(t *testing.T) {
		key := newKey()
		_, before := read(t, key)
		must(t, b.BeginWrite(ctx, key, "t1", hold))
		must(t, b.EndWrite(ctx, key, "t1", []byte("written"), ttl, hold))
		want(t, key, "written")
		must(t, b.Fill(ctx, key, before, []byte("stale"), ttl))
		want(t, key, "written")
	})

	// The database may apply two overlapping writes in either order, so
	// neither may leave its value in the cache.
	t.Run("OverlappingWritesStoreNothing", func(t *testing.T) {
		for _, order := range [][2]string{{"t1", "t2"}, {"t2", "t1"}} {
			key := newKey()
			must(t, b.BeginWrite(ctx, key, "t1", hold))
			must(t, b.BeginWrite(ctx, key, "t2", hold))
			for _, tok := range order {
				must(t, b.EndWrite(ctx, key, tok, []byte(tok), ttl, hold))
			}
			want(t, key, "")
			_, fence := read(t, key)
			must(t, b.Fill(ctx, key, fence, []byte("stale"), ttl))
			want(t, key, "")
		}
	})

	// If BeginWrite was lost, EndWrite is the only call that clears the value.
	t.Run("EndWriteWithoutBeginDeletes", func(t *testing.T) {
		key := newKey()
		_, fence := read(t, key)
		must(t, b.Fill(ctx, key, fence, []byte("old"), ttl))
		must(t, b.EndWrite(ctx, key, "t1", []byte("unordered"), ttl, hold))
		want(t, key, "")
		must(t, b.Fill(ctx, key, fence, []byte("stale"), ttl))
		want(t, key, "")
	})

	t.Run("AbandonedWriteStopsBlocking", func(t *testing.T) {
		key := newKey()
		must(t, b.BeginWrite(ctx, key, "t1", 50*time.Millisecond))
		eventually(t, "a write that never ended blocks caching for good", func() bool {
			_, fence := read(t, key)
			must(t, b.Fill(ctx, key, fence, []byte("v"), ttl))
			v, _ := read(t, key)
			return v == "v"
		})
	})

	t.Run("TakeAllowsTheBurstThenRefills", func(t *testing.T) {
		key := newKey()
		take := func() (bool, time.Duration) {
			ok, wait, err := b.Take(ctx, key, 5, 3)
			must(t, err)
			return ok, wait
		}
		for i := range 3 {
			if ok, _ := take(); !ok {
				t.Fatalf("request %d of the burst was refused", i+1)
			}
		}
		ok, wait := take()
		if ok {
			t.Fatal("a request over the burst was allowed")
		}
		if wait <= 0 || wait > 200*time.Millisecond {
			t.Fatalf("wait = %v, want up to 200ms at 5 a second", wait)
		}
		eventually(t, "the budget never refilled", func() bool { ok, _ := take(); return ok })
		if ok, _, err := b.Take(ctx, newKey(), 5, 3); err != nil || !ok {
			t.Fatalf("another key shares the budget: %v %v", ok, err)
		}
	})

	t.Run("TakeIsAtomic", func(t *testing.T) {
		key := newKey()
		var allowed atomic.Int64
		var wg sync.WaitGroup
		for range 40 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, _, err := b.Take(ctx, key, 0.001, 10)
				if err != nil {
					t.Error(err)
				} else if ok {
					allowed.Add(1)
				}
			}()
		}
		wg.Wait()
		if n := allowed.Load(); n != 10 {
			t.Fatalf("%d of 40 concurrent requests were allowed, want exactly 10", n)
		}
	})
}

func eventually(t *testing.T, failure string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(failure)
}
