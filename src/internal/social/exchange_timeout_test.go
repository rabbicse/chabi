package social_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
)

// Each request of an exchange is well under the client's own timeout (5
// seconds here), but together they take longer than one exchange may.
func TestOIDCExchangeHasOneDeadline(t *testing.T) {
	const step = 300 * time.Millisecond
	for name, prepare := range map[string]func(e *oidcEnv){
		// Discovery, token and keys: the document cached by the start expires.
		"keys": func(e *oidcEnv) { *e.now = e.now.Add(2 * time.Hour) },
		// Token and one more fetch of the keys, for a key ID that is new.
		"key refetch": func(e *oidcEnv) {
			e.ok(oidcAlice)
			*e.now = e.now.Add(2 * time.Minute)
			e.f.RotateKey()
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOIDCEnv(t)
			code := e.code(oidcAlice)
			prepare(e)
			e.f.Delay = step
			restore := social.SetExchangeTimeout(step * 3 / 2)
			defer restore()
			id, err := e.exchange(code)
			e.refused(id, err, "provider_timeout")
		})
	}
	t.Run("long enough", func(t *testing.T) {
		e := newOIDCEnv(t)
		code := e.code(oidcAlice)
		*e.now = e.now.Add(2 * time.Hour)
		e.f.Delay = step
		if _, err := e.exchange(code); err != nil {
			t.Fatal(err)
		}
	})
}

// An exchange that ran out of time while it fetched the keys says nothing about
// the provider: the next one fetches them, and is not refused for a minute.
func TestOIDCExchangeDeadlineIsNotRemembered(t *testing.T) {
	e := newOIDCEnv(t)
	first, second := e.code(oidcAlice), e.code(oidcAlice)
	// The token endpoint answers at once and the keys do not come in time.
	var fast atomic.Bool
	e.f.TamperJWKS = func(map[string]any) {
		if !fast.Load() {
			time.Sleep(time.Second)
		}
	}
	restore := social.SetExchangeTimeout(400 * time.Millisecond)
	defer restore()
	id, err := e.exchange(first)
	e.refused(id, err, "provider_timeout")
	if n := e.f.Hits("jwks"); n != 1 {
		t.Fatalf("%d key requests, want the first one cut short", n)
	}
	restore()

	fast.Store(true)
	if _, err := e.exchange(second); err != nil {
		t.Fatalf("the next exchange: %v", err)
	}
}

// Waiting for another caller's fetch counts too.
func TestOIDCExchangeDeadlineCoversWaiting(t *testing.T) {
	e := newOIDCEnv(t)
	code := e.code(oidcAlice)
	*e.now = e.now.Add(2 * time.Hour)
	e.f.Delay = 2 * time.Second
	now, before := *e.now, e.f.Hits("discovery")
	done := make(chan error, 1)
	go func() { done <- e.c.Discover(context.Background(), e.f.Issuer, now) }()
	for e.f.Hits("discovery") == before {
		time.Sleep(time.Millisecond)
	}
	defer social.SetExchangeTimeout(200 * time.Millisecond)()
	start := time.Now()
	id, err := e.exchange(code)
	e.refused(id, err, "provider_timeout")
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("waited %v for another caller", d)
	}
	if err := <-done; err != nil {
		t.Fatalf("the other caller: %v", err)
	}
}
