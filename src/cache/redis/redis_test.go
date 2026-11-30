package rediscache_test

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	rediscache "github.com/rabbicse/chabi/src/cache/redis"
	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/cache/cachetest"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// redisURL returns CHABI_TEST_REDIS_URL. When it is unset the test fails if
// CHABI_TEST_REQUIRE_SERVICES=1 (as in CI) and is skipped otherwise.
func redisURL(t *testing.T) string {
	t.Helper()
	if u := os.Getenv("CHABI_TEST_REDIS_URL"); u != "" {
		return u
	}
	if os.Getenv("CHABI_TEST_REQUIRE_SERVICES") == "1" {
		t.Fatal("CHABI_TEST_REDIS_URL is not set, but CHABI_TEST_REQUIRE_SERVICES=1 requires this service")
	}
	t.Skip("set CHABI_TEST_REDIS_URL to run this test")
	return ""
}

func open(t *testing.T, url string) cache.Backend {
	t.Helper()
	b, err := rediscache.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestRedisConformance(t *testing.T) {
	b := open(t, redisURL(t))
	t.Run("Direct", func(t *testing.T) { cachetest.Run(t, b) })
	t.Run("Guarded", func(t *testing.T) { cachetest.Run(t, cache.NewGuard(b, testutil.Logger())) })
}

// Nothing Chabi stores may stay in Redis for good.
func TestRedisKeysExpire(t *testing.T) {
	raw := redisURL(t)
	b, ctx := open(t, raw), t.Context()
	opt, err := redis.ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := redis.NewClient(opt)
	defer c.Close()
	base := "expirytest:" + time.Now().Format("150405.000000000")
	for _, err := range []error{
		b.Fill(ctx, base+":filled", "", []byte("v"), time.Minute),
		b.BeginWrite(ctx, base+":begun", "t", time.Minute),
		b.BeginWrite(ctx, base+":ended", "t", time.Minute),
		b.EndWrite(ctx, base+":ended", "t", []byte("v"), time.Minute, time.Minute),
		b.EndWrite(ctx, base+":overlap", "t", []byte("v"), time.Minute, time.Minute),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := b.Take(ctx, base+":taken", 0.5, 10); err != nil {
		t.Fatal(err)
	}
	keys, err := c.Keys(ctx, "*"+base+"*").Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 6 { // a value, a fence, a value and a fence, a fence, and a bucket
		t.Fatalf("found %d keys, want 6: %q", len(keys), keys)
	}
	for _, k := range keys {
		if d := c.PTTL(ctx, k).Val(); d <= 0 || d > 2*time.Minute {
			t.Errorf("%s expires in %v", k, d)
		}
	}
}

// proxy stands between Chabi and Redis and can stop forwarding or go away.
type proxy struct {
	addr   string
	frozen atomic.Bool
}

func startProxy(t *testing.T, target string) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &proxy{addr: ln.Addr().String()}
	pump := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			for p.frozen.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				in.Close()
				continue
			}
			go pump(out, in)
			go pump(in, out)
		}
	}()
	return p
}

func TestRedisFrozenThenRecovers(t *testing.T) {
	u, err := url.Parse(redisURL(t))
	if err != nil {
		t.Fatal(err)
	}
	p := startProxy(t, u.Host)
	t.Cleanup(func() { p.frozen.Store(false) })
	u.Host = p.addr
	// Settings in the URL must not weaken Chabi's own limits.
	u.RawQuery = "max_retries=10&read_timeout=30s&pool_timeout=30s&dialer_retries=10"
	g := cache.NewGuard(open(t, u.String()), testutil.Logger())
	if _, _, err := g.Read(t.Context(), "k"); err != nil {
		t.Fatal(err)
	}

	p.frozen.Store(true)
	begin := time.Now()
	for range 100 {
		if _, _, err := g.Read(context.Background(), "k"); err == nil {
			t.Fatal("a frozen server answered")
		}
	}
	if d := time.Since(begin); d > 8*cache.CallTimeout {
		t.Errorf("100 calls to a frozen server took %v", d)
	}

	p.frozen.Store(false)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, _, err := g.Read(t.Context(), "k"); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("Redis was not used again after it recovered")
		}
	}
}

func TestUnreachableRedisFailsFast(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	g := cache.NewGuard(open(t, "redis://"+addr), testutil.Logger())
	begin := time.Now()
	for range 20 {
		if _, _, err := g.Read(t.Context(), "k"); err == nil {
			t.Fatal("a closed port answered")
		}
	}
	if d := time.Since(begin); d > 8*cache.CallTimeout {
		t.Errorf("20 calls took %v", d)
	}
}

func TestOpenErrorsHideThePassword(t *testing.T) {
	for _, u := range []string{"redis://:hunter2secret@host:port/0", "http://:hunter2secret@host", "redis://:hunter2secret@host/not-a-number", "redis://:hunter2secret@host/0?unknown=1"} {
		_, err := rediscache.Open(u)
		if err == nil {
			t.Errorf("accepted %q", strings.ReplaceAll(u, "hunter2secret", "..."))
		} else if strings.Contains(err.Error(), "hunter2secret") {
			t.Error("the error shows the password")
		}
	}
}

// A full Redis refuses new data but still answers reads, so a write must still
// be able to remove the old copy. This briefly changes the server's memory
// limit, so the server must not be used for anything else.
func TestFullRedisStillClearsOldCopies(t *testing.T) {
	raw := redisURL(t)
	b, ctx := open(t, raw), t.Context()
	opt, err := redis.ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := redis.NewClient(opt)
	t.Cleanup(func() { c.Close() }) // runs after the limit is restored
	old, err := c.ConfigGet(ctx, "maxmemory").Result()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.ConfigSet(context.Background(), "maxmemory", old["maxmemory"]).Err(); err != nil {
			t.Errorf("cannot restore the memory limit: %v", err)
		}
	})
	base := "fulltest:" + time.Now().Format("150405.000000000")
	for _, name := range []string{":begin", ":end"} {
		if err := b.Fill(ctx, base+name, "", []byte("old"), time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.ConfigSet(ctx, "maxmemory", "1").Err(); err != nil {
		t.Fatal(err)
	}
	if err := b.Fill(ctx, base+":new", "", []byte("v"), time.Minute); err == nil {
		t.Fatal("Redis is not full, so this test shows nothing")
	}
	beginErr := b.BeginWrite(ctx, base+":begin", "t", time.Minute)
	endErr := b.EndWrite(ctx, base+":end", "t", []byte("unordered"), time.Minute, time.Minute)
	for name, err := range map[string]error{":begin": beginErr, ":end": endErr} {
		v, fence, readErr := b.Read(ctx, base+name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if err != nil || v != nil || !strings.HasPrefix(fence, "w:") {
			t.Errorf("%s: error %v, old copy %q, fence %q; want the copy removed and a fence in place", name, err, v, fence)
		}
	}
}
