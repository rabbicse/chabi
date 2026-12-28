package chabi

import (
	"context"
	"crypto/rsa"
	"errors"
	"io"
	"math"
	"net/http"
	"sync"
	"time"
)

const (
	// minRefetch is the shortest time between two fetches once there are keys, whether the
	// last one worked or not. Tokens with made-up key IDs cannot be used to hammer Chabi,
	// and an outage is not retried on every request. Two things follow from it. A TTL below
	// it is not honoured: a known key is then used until the next fetch is due. And it does
	// not hold for an empty cache: after a start during an outage, tokens cause one fetch
	// after another, though never two at a time.
	minRefetch = 30 * time.Second
	// staleWait is how long after the start of a fetch a caller waits for it before it
	// uses an old key that it already has.
	staleWait = time.Second

	defaultCacheTTL    = 5 * time.Minute
	defaultKeysTimeout = 5 * time.Second
)

type keyCacheOptions struct {
	url string
	// ttl is how long fetched keys are used without asking again. 0 is 5 min.
	ttl time.Duration
	// timeout is for a whole fetch, to the end of the answer. 0 is 5 s.
	timeout           time.Duration
	allowInsecureHTTP bool
	// client is the application's own, or nil. It is copied and never changed.
	client *http.Client
	// now is the clock, or nil for time.Now.
	now func() time.Time
}

// keyCache holds the key set of one Chabi. It fetches the set when it is needed. A fetch
// belongs to the cache and not to the caller that started it: everybody who needs one
// waits for the same one. A fetch that fails changes no key, so tokens keep being verified
// while Chabi is down.
type keyCache struct {
	url     string
	ttl     time.Duration
	timeout time.Duration
	client  *http.Client
	now     func() time.Time

	// mu protects the fields below. It is never held during a fetch.
	mu        sync.Mutex
	keys      keySet    // nil until a fetch has worked
	fetched   time.Time // when keys were fetched
	attempted time.Time // when the last fetch ended, also when it failed
	failed    error     // why the last fetch failed, safe to print, or nil when it worked
	running   *keyFetch // or nil
}

// keyFetch is one fetch, shared by every caller that needs it.
type keyFetch struct {
	done  chan struct{} // closed when the fetch has ended and the cache holds its outcome
	brief chan struct{} // closed staleWait after the start, unless the fetch ended before
}

func newKeyCache(opts keyCacheOptions) (*keyCache, error) {
	if _, err := secureURL(opts.url, opts.allowInsecureHTTP, "the JWKS URL"); err != nil {
		return nil, err
	}
	if opts.ttl < 0 || opts.timeout < 0 {
		return nil, errors.New("chabi: the cache time and the time limit must not be negative")
	}
	if opts.ttl == 0 {
		opts.ttl = defaultCacheTTL
	}
	if opts.timeout == 0 {
		opts.timeout = defaultKeysTimeout
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	return &keyCache{url: opts.url, ttl: opts.ttl, timeout: opts.timeout, client: newHTTPClient(opts.client), now: opts.now}, nil
}

// key gives the key that Chabi publishes for a key ID and an algorithm. It is nil without
// an error when Chabi publishes none, which only a fetch that worked can tell. The error
// is ErrKeysUnavailable: the cache does not have the key, and the newest fetch failed or
// ctx ended before it. Then the key may be a new one, also when others are cached, and the
// token must not be called invalid.
func (c *keyCache) key(ctx context.Context, kid, alg string) (*rsa.PublicKey, error) {
	old, fetch, err := c.lookup(ctx, kid, alg)
	if fetch == nil {
		return old, err
	}
	if old != nil {
		select {
		case <-fetch.done:
		case <-fetch.brief:
			return old, nil
		case <-ctx.Done():
			return old, nil
		}
	} else {
		select {
		case <-fetch.done:
		case <-ctx.Done():
			return nil, keysUnavailable(ctx.Err())
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cached(kid, alg)
}

// lookup gives what the cache holds, as cached does, and the fetch to wait for, or nil when
// the cache's answer is the one to use. It starts that fetch unless one is running.
func (c *keyCache) lookup(ctx context.Context, kid, alg string) (*rsa.PublicKey, *keyFetch, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.wallClock()
	key, err := c.cached(kid, alg)
	if key != nil && since(now, c.fetched) < c.ttl {
		return key, nil, nil
	}
	if c.running == nil && (c.keys == nil || since(now, c.attempted) >= minRefetch) {
		c.running = c.start(ctx)
	}
	return key, c.running, err
}

// cached is the cache's answer as it stands. The caller must hold mu.
func (c *keyCache) cached(kid, alg string) (*rsa.PublicKey, error) {
	if c.keys != nil {
		if key := c.keys(kid, alg); key != nil {
			return key, nil
		}
	}
	if c.failed != nil {
		return nil, keysUnavailable(c.failed)
	}
	return nil, nil
}

// start fetches the keys in the background. The caller must hold mu. The fetch keeps the
// values of ctx but not its end, because others may be waiting for it.
func (c *keyCache) start(ctx context.Context) *keyFetch {
	fetch := &keyFetch{done: make(chan struct{}), brief: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
	timer := time.AfterFunc(staleWait, func() { close(fetch.brief) })
	go func() {
		defer cancel()
		defer timer.Stop()
		keys, err := c.loadInTime(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.attempted = c.wallClock()
		if err == nil {
			c.keys, c.fetched = keys, c.attempted
		}
		c.failed = err
		c.running = nil
		close(fetch.done)
	}()
	return fetch
}

// loadInTime is load, given up when ctx ends. An application's own transport may not look
// at ctx, and must not keep the cache from trying again. What load brings after that is
// dropped. Such a transport keeps one goroutine per attempt until it returns.
func (c *keyCache) loadInTime(ctx context.Context) (keySet, error) {
	type outcome struct {
		keys keySet
		err  error
	}
	ended := make(chan outcome, 1)
	go func() {
		keys, err := c.load(ctx)
		ended <- outcome{keys, err}
	}()
	select {
	case o := <-ended:
		return o.keys, o.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// load fetches the key set. Its errors are safe to print.
func (c *keyCache) load(ctx context.Context) (keySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, causeOf(ctx, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	res, err := c.client.Do(req)
	if err != nil {
		return nil, causeOf(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK { // also a redirect, which the client does not follow
		return nil, errNotAKeySet
	}
	text, err := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes+1))
	if err != nil {
		return nil, causeOf(ctx, err)
	}
	if len(text) > maxAnswerBytes {
		return nil, errNotAKeySet
	}
	return parseKeySet(text)
}

// wallClock is the time without the monotonic reading of time.Now, which may stand still
// while a computer sleeps and would make old keys look fresh.
func (c *keyCache) wallClock() time.Time { return c.now().Round(0) }

// since is the time from then to now. A clock that was set back counts as long ago, so
// that nothing waits for it to catch up.
func since(now, then time.Time) time.Duration {
	if elapsed := now.Sub(then); elapsed >= 0 {
		return elapsed
	}
	return math.MaxInt64
}
