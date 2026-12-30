package social_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

// newOIDC starts a fake provider and a client that may talk to it. The test
// moves the returned clock.
func newOIDC(t *testing.T) (*socialtest.OIDCFake, *social.Client, *time.Time) {
	t.Helper()
	f := socialtest.NewOIDC(t)
	now := t0
	return f, f.Client(5 * time.Second), &now
}

func wantDiscoveryFailure(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("succeeded, want reason %q", reason)
	}
	if f := failure(t, err); f.Reason != reason {
		t.Fatalf("reason = %q, want %q", f.Reason, reason)
	}
}

func TestDiscover(t *testing.T) {
	f, c, now := newOIDC(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Discover(ctx, f.Issuer, t0); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := f.Hits("discovery"); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
	*now = t0.Add(59 * time.Minute)
	if err := c.Discover(ctx, f.Issuer, *now); err != nil || f.Hits("discovery") != 1 {
		t.Fatalf("within the hour: err %v, fetches %d", err, f.Hits("discovery"))
	}
	*now = t0.Add(61 * time.Minute)
	if err := c.Discover(ctx, f.Issuer, *now); err != nil || f.Hits("discovery") != 2 {
		t.Fatalf("after the hour: err %v, fetches %d", err, f.Hits("discovery"))
	}

	// Discovery goes through the guarded client: without Allow, loopback is
	// refused even when plain HTTP is not.
	guarded := social.NewWithEgress(social.Production, time.Second, social.Egress{AllowHTTP: true})
	wantDiscoveryFailure(t, guarded.Discover(ctx, f.Issuer, *now), social.ReasonAddressBlocked)
	if got := f.Hits("discovery"); got != 2 {
		t.Fatalf("a refused address was asked: %d fetches", got)
	}
}

// A removed issuer is issuer_mismatch too: the document names no issuer, which
// is not the configured one.
func TestDiscoveryIssuerMustMatch(t *testing.T) {
	cases := map[string]func(issuer string) any{
		"trailing slash": func(s string) any { return s + "/" },
		"other case":     func(s string) any { return strings.Replace(s, "/oidc", "/OIDC", 1) },
		"other host":     func(string) any { return "https://login.example.com/oidc" },
		"removed":        func(string) any { return nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f, c, now := newOIDC(t)
			f.TamperDiscovery = func(doc map[string]any) {
				if v := change(f.Issuer); v != nil {
					doc["issuer"] = v
				} else {
					delete(doc, "issuer")
				}
			}
			wantDiscoveryFailure(t, c.Discover(context.Background(), f.Issuer, *now), "issuer_mismatch")
		})
	}
}

func TestDiscoveryEndpointRules(t *testing.T) {
	const base = "http://127.0.0.1/"
	long := func(n int) string { return base + strings.Repeat("a", n-len(base)) }
	bad := map[string]any{
		"empty":      "",
		"ftp":        "ftp://x/y",
		"javascript": "javascript:alert(1)",
		"user info":  "http://u:p@127.0.0.1/x",
		"fragment":   "http://127.0.0.1/x#f",
		"too long":   long(2049),
		"number":     7,
	}
	for _, endpoint := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		t.Run(endpoint, func(t *testing.T) {
			f, _, now := newOIDC(t)
			var value any
			f.TamperDiscovery = func(doc map[string]any) { doc[endpoint] = value }
			discover := func() error {
				// A new client, so no earlier answer is cached.
				return f.Client(5*time.Second).Discover(context.Background(), f.Issuer, *now)
			}
			for name, v := range bad {
				t.Run(name, func(t *testing.T) {
					value = v
					wantDiscoveryFailure(t, discover(), "discovery_invalid")
				})
			}
			value = long(2048)
			if err := discover(); err != nil {
				t.Fatalf("2048 bytes: %v", err)
			}
		})
	}
	t.Run("https only", func(t *testing.T) {
		f := socialtest.NewOIDC(t)
		const u = "http://login.example.com/x"
		if f.StrictClient(time.Second).CheckURL(u, 2048) {
			t.Error("a strict client accepted http")
		}
		if !f.Client(time.Second).CheckURL(u, 2048) {
			t.Error("AllowHTTP did not accept http")
		}
	})
}

func TestOIDCHTTPLimits(t *testing.T) {
	cases := map[string]struct {
		set    func(f *socialtest.OIDCFake)
		reason string
	}{
		"big body": {func(f *socialtest.OIDCFake) { f.BigBody = true }, "provider_body_too_large"},
		"slow":     {func(f *socialtest.OIDCFake) { f.Delay = 2 * time.Second }, "provider_timeout"},
		"status":   {func(f *socialtest.OIDCFake) { f.Fail["discovery"] = 500 }, "provider_status"},
		"redirect": {func(f *socialtest.OIDCFake) { f.Redirect = true }, "provider_redirect"},
		"not JSON": {func(f *socialtest.OIDCFake) { f.DiscoveryBody = "<html>" }, "discovery_invalid"},
		"null":     {func(f *socialtest.OIDCFake) { f.DiscoveryBody = "null" }, "discovery_invalid"},
	}
	for name, tc := range cases {
		t.Run("discovery "+name, func(t *testing.T) {
			f := socialtest.NewOIDC(t)
			tc.set(f)
			c := f.Client(500 * time.Millisecond)
			wantDiscoveryFailure(t, c.Discover(context.Background(), f.Issuer, t0), tc.reason)
		})
	}
}

func TestDiscoveryOutageIsRateLimited(t *testing.T) {
	f, c, now := newOIDC(t)
	f.Fail["discovery"] = 503
	for _, after := range []time.Duration{0, 30 * time.Second, 59 * time.Second} {
		*now = t0.Add(after)
		wantDiscoveryFailure(t, c.Discover(context.Background(), f.Issuer, *now), "provider_status")
	}
	if got := f.Hits("discovery"); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
	f.Fail["discovery"] = 0
	*now = t0.Add(61 * time.Second)
	if err := c.Discover(context.Background(), f.Issuer, *now); err != nil {
		t.Fatalf("after a minute: %v", err)
	}
	if got := f.Hits("discovery"); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestSlowIssuerDoesNotBlockAnother(t *testing.T) {
	slow, c, now := newOIDC(t)
	slow.Delay = 2 * time.Second
	fast := socialtest.NewOIDC(t)
	done := make(chan error, 1)
	go func() { done <- c.Discover(context.Background(), slow.Issuer, t0) }()
	for slow.Hits("discovery") == 0 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if err := c.Discover(context.Background(), fast.Issuer, *now); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("another issuer waited %v", d)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestIssuerCacheIsBounded(t *testing.T) {
	t.Cleanup(social.SetMaxCachedIssuers(3))
	first, c, now := newOIDC(t)
	fakes := []*socialtest.OIDCFake{first, socialtest.NewOIDC(t), socialtest.NewOIDC(t), socialtest.NewOIDC(t)}
	ask := func(i, hits int) {
		t.Helper()
		*now = now.Add(time.Second)
		if err := c.Discover(context.Background(), fakes[i].Issuer, *now); err != nil {
			t.Fatal(err)
		}
		if got := fakes[i].Hits("discovery"); got != hits {
			t.Fatalf("issuer %d: fetches = %d, want %d", i, got, hits)
		}
		if n := c.CachedIssuers(); n > 3 {
			t.Fatalf("%d issuers cached", n)
		}
	}
	for i := range fakes {
		ask(i, 1)
	}
	if n := c.CachedIssuers(); n != 3 {
		t.Fatalf("%d issuers cached, want 3", n)
	}
	ask(0, 2) // dropped by the fourth; now the second goes
	ask(2, 1) // used again, so the fourth is now the oldest
	ask(1, 2) // and goes
	ask(2, 1) // still cached
}

func TestCallerGivingUpDoesNotPoisonDiscovery(t *testing.T) {
	f, c, now := newOIDC(t)
	f.Delay = 600 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	// The outcome of this call does not matter, only what it leaves behind.
	_ = c.Discover(ctx, f.Issuer, *now)

	f.Delay = 0
	*now = t0.Add(10 * time.Second) // inside the one-minute failure window
	if err := c.Discover(context.Background(), f.Issuer, *now); err != nil {
		t.Fatalf("a caller that gave up broke the next one: %v", err)
	}
}

func TestDefaultClientIsStrictForDiscovery(t *testing.T) {
	f := socialtest.NewOIDC(t)
	err := f.StrictClient(time.Second).Discover(context.Background(), f.Issuer, t0)
	wantDiscoveryFailure(t, err, "issuer_invalid")
	if got := f.Hits("discovery"); got != 0 {
		t.Fatalf("a strict client asked the fake %d times", got)
	}
}
