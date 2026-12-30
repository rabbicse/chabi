package chabi

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

const testJWKSURL = "https://id.example.com/.well-known/jwks.json"

// entry is one member of a key set. A change replaces a member, and nil removes it.
func entry(key *rsa.PrivateKey, kid, alg string, changes map[string]any) map[string]any {
	e := map[string]any{
		"kty": "RSA", "use": "sig", "kid": kid, "alg": alg,
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	for name, value := range changes {
		if value == nil {
			delete(e, name)
		} else {
			e[name] = value
		}
	}
	return e
}

func keySetOf(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	text, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func answerWith(status int, body string) roundTrip {
	return func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1, Request: r}, nil
	}
}

// failing is a server that cannot be reached.
func failing(*http.Request) (*http.Response, error) { return nil, syscall.ECONNREFUSED }

// stalled is a server that never answers.
func stalled(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// after is a server that takes a while.
func after(d time.Duration, then roundTrip) roundTrip {
	return func(r *http.Request) (*http.Response, error) {
		select {
		case <-time.After(d):
			return then(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
}

// jwksServer is the key set endpoint without a network, so that it works in a bubble.
type jwksServer struct {
	mu      sync.Mutex
	answer  roundTrip
	fetches int
}

func (s *jwksServer) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.fetches++
	answer := s.answer
	s.mu.Unlock()
	return answer(r)
}

func (s *jwksServer) becomes(answer roundTrip) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *jwksServer) fetched(t *testing.T, want int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetches != want {
		t.Errorf("%d fetches of the key set, want %d", s.fetches, want)
	}
}

func newTestCache(t *testing.T, answer roundTrip) (*keyCache, *jwksServer) {
	t.Helper()
	server := &jwksServer{answer: answer}
	c, err := newKeyCache(keyCacheOptions{url: testJWKSURL, client: &http.Client{Transport: server}})
	if err != nil {
		t.Fatal(err)
	}
	return c, server
}

// gives checks what the cache answers. A nil want is an unknown key.
func gives(t *testing.T, c *keyCache, kid, alg string, want *rsa.PrivateKey) {
	t.Helper()
	got, err := c.key(t.Context(), kid, alg)
	if err != nil {
		t.Errorf("key(%q, %s): %v", kid, alg, err)
		return
	}
	sameKey(t, kid+" "+alg, got, want)
}

// isOutage checks that the cache does not know whether there is such a key.
func isOutage(t *testing.T, c *keyCache, kid string, cause error) {
	t.Helper()
	got, err := c.key(t.Context(), kid, RS256)
	failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable)
	if got != nil || errors.Unwrap(err) != cause {
		t.Errorf("key(%q): a key: %t, cause %v, want none and %v", kid, got != nil, errors.Unwrap(err), cause)
	}
}

func sameKey(t *testing.T, what string, got *rsa.PublicKey, want *rsa.PrivateKey) {
	t.Helper()
	if want == nil && got != nil || want != nil && (got == nil || !got.Equal(&want.PublicKey)) {
		t.Errorf("%s: a key: %t, want one: %t (or it is another key)", what, got != nil, want != nil)
	}
}

// takes checks how long something takes on the bubble's clock.
func takes(t *testing.T, want time.Duration, do func()) {
	t.Helper()
	start := time.Now()
	do()
	if took := time.Since(start); took != want {
		t.Errorf("it took %v, want %v", took, want)
	}
}

func TestUnusableKeysAreLeftOut(t *testing.T) {
	good, other, short := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1), fakechabi.RSAKey(t, 1024, 0)
	keys, err := parseKeySet([]byte(keySetOf(t,
		entry(other, "ec", RS256, map[string]any{"kty": "EC"}),
		entry(other, "enc", RS256, map[string]any{"use": "enc"}),
		entry(short, "short", RS256, nil),
		entry(other, "ps", "PS256", nil),
		entry(other, "modulus", RS256, map[string]any{"n": "not base64!"}),
		entry(other, "exponent", RS256, map[string]any{"e": "AA"}),
		entry(other, "none", RS256, map[string]any{"n": nil}),
		entry(other, "alg empty", "", nil),
		entry(other, "alg null", RS256, map[string]any{"alg": json.RawMessage("null")}),
		entry(other, "use empty", RS256, map[string]any{"use": ""}),
		entry(other, "use null", RS256, map[string]any{"use": json.RawMessage("null")}),
		entry(other, "", RS256, nil),
		nil,
		entry(good, "good", RS256, nil),
	)))
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"ec", "enc", "short", "ps", "modulus", "exponent", "none", "alg empty", "alg null", "use empty", "use null", ""} {
		for _, alg := range []string{RS256, RS384, RS512, "PS256", ""} {
			sameKey(t, kid+" "+alg, keys(kid, alg), nil)
		}
	}
	sameKey(t, "good", keys("good", RS256), good)
}

func TestAKeyVerifiesOnlyTheAlgorithmItIsPublishedFor(t *testing.T) {
	bound, open := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1)
	set := keySetOf(t, entry(bound, "bound", RS512, nil), entry(open, "open", "", map[string]any{"alg": nil}))
	synctest.Test(t, func(t *testing.T) {
		c, _ := newTestCache(t, answerWith(200, set))
		gives(t, c, "bound", RS512, bound)
		for _, alg := range []string{RS256, RS384, "rs512", "PS512", "HS256", "none", ""} {
			gives(t, c, "bound", alg, nil)
		}
		for _, alg := range []string{RS256, RS384, RS512} {
			gives(t, c, "open", alg, open)
		}
		for _, alg := range []string{"PS512", "HS256", "none", ""} {
			gives(t, c, "open", alg, nil)
		}
	})
}

func TestOnlyAKeySetIsReadAsOne(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	good := keySetOf(t, entry(key, "k", RS256, nil))
	for _, text := range []string{
		"", "null", "7", `"keys"`, "[]", "[" + good + "]", good + good, good + "x", good[:len(good)-1], "<html>",
		`{"keys":"x"}`, `{"keys":{}}`, `{"keys":[7]}`, `{"keys":[[]]}`,
		keySetOf(t, entry(key, "k", RS256, nil), entry(key, "l", RS256, map[string]any{"kid": 7})),
		keySetOf(t, entry(key, "k", RS256, nil), entry(key, "l", RS256, map[string]any{"alg": []string{RS256}})),
	} {
		if keys, err := parseKeySet([]byte(text)); err == nil || keys != nil {
			t.Errorf("%.60q was taken for a key set", text)
		} else if err != errNotAKeySet {
			t.Errorf("%.60q: the error is %v, which may quote the answer", text, err)
		}
	}
	// Names are compared exactly, which encoding/json does not do for a struct.
	for _, text := range []string{"{}", `{"keys":null}`, `{"keys":[]}`, `{"keys":[null]}`, strings.Replace(good, "keys", "KEYS", 1), strings.Replace(good, "kid", "KID", 1)} {
		keys, err := parseKeySet([]byte(text))
		if err != nil {
			t.Errorf("%.60q: %v", text, err)
			continue
		}
		sameKey(t, text, keys("k", RS256), nil)
	}
}

func TestMadeUpKeyIDsCannotHammerTheJWKSEndpoint(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	good := answerWith(200, keySetOf(t, entry(key, "k", RS256, nil)))
	for name, later := range map[string]roundTrip{"working": good, "failing": failing} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, server := newTestCache(t, good)
				gives(t, c, "k", RS256, key)
				server.fetched(t, 1)
				server.becomes(later)
				time.Sleep(time.Minute)

				// Two windows of 30 s, with 100 key IDs in each: one fetch per window.
				for window := range 2 {
					for i := range 100 {
						kid := fmt.Sprintf("made-up-%d-%d", window, i)
						if name == "working" {
							gives(t, c, kid, RS256, nil)
						} else {
							isOutage(t, c, kid, syscall.ECONNREFUSED)
						}
						server.fetched(t, 2+window)
						time.Sleep(299 * time.Millisecond)
					}
					time.Sleep(100 * time.Millisecond) // 30 s since the window's fetch
				}
				gives(t, c, "k", RS256, key)
			})
		})
	}
}

func TestConcurrentVerificationsShareOneFetch(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		c, server := newTestCache(t, after(2*time.Second, answerWith(200, set)))
		first, cancel := context.WithCancel(t.Context())
		firstDone := make(chan error, 1)
		go func() {
			_, err := c.key(first, "k", RS256)
			firstDone <- err
		}()
		synctest.Wait()

		var others sync.WaitGroup
		for range 49 {
			others.Go(func() { gives(t, c, "k", RS256, key) })
		}
		synctest.Wait()
		// Everybody waits, and nobody holds the lock while they do.
		if !c.mu.TryLock() {
			t.Fatal("the mutex is held during a fetch")
		}
		c.mu.Unlock()

		takes(t, 0, func() {
			cancel()
			failed(t, <-firstDone, ErrKeysUnavailable, CodeIdentityUnavailable)
		})
		takes(t, 2*time.Second, others.Wait)
		server.fetched(t, 1)
		gives(t, c, "k", RS256, key)
		server.fetched(t, 1)
	})
}

func TestAKeyThatIsFreshNeedsNoFetchThatIsRunning(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		c, server := newTestCache(t, answerWith(200, set))
		gives(t, c, "k", RS256, key)
		time.Sleep(time.Minute)
		server.becomes(stalled)
		go c.key(t.Context(), "made-up", RS256)
		synctest.Wait()
		server.fetched(t, 2)
		if !c.mu.TryLock() {
			t.Fatal("the mutex is held during a fetch")
		}
		c.mu.Unlock()
		takes(t, 0, func() { gives(t, c, "k", RS256, key) })
		time.Sleep(defaultKeysTimeout) // a bubble must not end before what runs in it
	})
}

func TestAnOutageDoesNotTurnValidTokensIntoInvalidOnes(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	redirect := func(r *http.Request) (*http.Response, error) {
		res, err := answerWith(302, set)(r)
		res.Header.Set("Location", testJWKSURL+"?elsewhere")
		return res, err
	}
	for name, c := range map[string]struct {
		answer roundTrip
		// How long a known key and an unknown one take while a fetch is tried.
		known, unknown time.Duration
		cause          error
	}{
		"no connection": {answer: failing, cause: syscall.ECONNREFUSED},
		"stalled":       {answer: stalled, known: time.Second, unknown: 5 * time.Second, cause: context.DeadlineExceeded},
		"a 503":         {answer: answerWith(503, set), cause: errNotAKeySet},
		"a 201":         {answer: answerWith(201, set), cause: errNotAKeySet},
		"a redirect":    {answer: redirect, cause: errNotAKeySet},
		"not JSON":      {answer: answerWith(200, "<html>"), cause: errNotAKeySet},
		"a wrong type":  {answer: answerWith(200, `{"keys":"x"}`), cause: errNotAKeySet},
		"too large":     {answer: answerWith(200, set+strings.Repeat(" ", maxAnswerBytes)), cause: errNotAKeySet},
		"cut short": {answer: func(r *http.Request) (*http.Response, error) {
			res, err := answerWith(200, "")(r)
			res.Body = io.NopCloser(io.MultiReader(strings.NewReader(set), errReader{io.ErrUnexpectedEOF}))
			return res, err
		}, cause: errConnectionClosed},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cache, server := newTestCache(t, answerWith(200, set))
				gives(t, cache, "k", RS256, key)
				server.becomes(c.answer)
				for try := range 3 {
					time.Sleep(6 * time.Minute) // past the TTL and the floor
					takes(t, c.known, func() { gives(t, cache, "k", RS256, key) })
					server.fetched(t, 2+try)
					time.Sleep(10 * time.Second) // the fetch is over; the next is not due
					takes(t, 0, func() { gives(t, cache, "k", RS256, key) })
					server.fetched(t, 2+try)
				}
				server.becomes(answerWith(200, set))
				time.Sleep(time.Minute)
				gives(t, cache, "k", RS256, key)
				server.fetched(t, 5)
			})
			synctest.Test(t, func(t *testing.T) {
				// Without any keys it is an outage, not an unknown key, and nothing is
				// gained by waiting before the next try.
				cache, server := newTestCache(t, c.answer)
				for try := range 3 {
					takes(t, c.unknown, func() {
						got, err := cache.key(t.Context(), "k", RS256)
						e := failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable)
						if got != nil || e.Status != 503 || !errors.Is(err, c.cause) {
							t.Errorf("got a key: %t, status %d, cause %v; want the cause %v", got != nil, e.Status, errors.Unwrap(err), c.cause)
						}
						noMarkerIn(t, err, "id.example.com", "html")
					})
					server.fetched(t, 1+try)
				}
				server.becomes(answerWith(200, set))
				gives(t, cache, "k", RS256, key)
			})
		})
	}
}

func TestAKeyThatAFailedFetchDidNotBringIsNotUnknown(t *testing.T) {
	old, next := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1)
	set := keySetOf(t, entry(old, "old", RS256, nil))
	rotated := keySetOf(t, entry(old, "old", RS256, nil), entry(next, "next", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		c, server := newTestCache(t, answerWith(200, set))
		gives(t, c, "old", RS256, old)
		time.Sleep(time.Minute)

		// Chabi signs with a new key and cannot be reached.
		server.becomes(failing)
		isOutage(t, c, "next", syscall.ECONNREFUSED)
		server.fetched(t, 2)
		// Nor before the next fetch is due, and the old key works on.
		time.Sleep(29 * time.Second)
		server.becomes(answerWith(200, rotated))
		isOutage(t, c, "next", syscall.ECONNREFUSED)
		gives(t, c, "old", RS256, old)
		server.fetched(t, 2)

		time.Sleep(time.Second)
		gives(t, c, "next", RS256, next)
		server.fetched(t, 3)
		// The newest fetch worked, so what it did not bring is unknown.
		gives(t, c, "made-up", RS256, nil)

		// The cause is that of the newest attempt.
		time.Sleep(time.Minute)
		server.becomes(failing)
		isOutage(t, c, "newer", syscall.ECONNREFUSED)
		time.Sleep(time.Minute)
		server.becomes(answerWith(503, ""))
		isOutage(t, c, "newer", errNotAKeySet)
	})
}

func TestNoMoreThanTheLimitIsReadOfAKeySet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		endless := &countingReader{}
		c, _ := newTestCache(t, func(r *http.Request) (*http.Response, error) {
			res, err := answerWith(200, "")(r)
			res.Body = io.NopCloser(endless)
			return res, err
		})
		isOutage(t, c, "k", errNotAKeySet)
		if endless.n != maxAnswerBytes+1 {
			t.Errorf("%d bytes were read, want %d", endless.n, maxAnswerBytes+1)
		}
	})
}

// countingReader is far more than the limit, and counts what is read of it.
type countingReader struct{ n int }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.n > 4*maxAnswerBytes {
		return 0, io.EOF
	}
	r.n += len(p)
	return len(p), nil
}

func TestTheTimesKeptHaveNoMonotonicReading(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	server := &jwksServer{answer: answerWith(200, keySetOf(t, entry(key, "k", RS256, nil)))}
	// Not in a bubble, and with the default clock: the real time.Now carries the reading.
	c, err := newKeyCache(keyCacheOptions{url: testJWKSURL, client: &http.Client{Transport: server}})
	if err != nil {
		t.Fatal(err)
	}
	gives(t, c, "k", RS256, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := time.Now(); now == now.Round(0) {
		t.Fatal("time.Now has no monotonic reading, so this test shows nothing")
	}
	if c.fetched.IsZero() || c.fetched != c.fetched.Round(0) || c.attempted != c.attempted.Round(0) {
		t.Error("a time was kept with its monotonic reading")
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestACallerWhoseContextEndsIsNotToldTheKeyIsUnknown(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		c, server := newTestCache(t, stalled)
		unavailable := func(kid string) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			takes(t, 300*time.Millisecond, func() {
				_, err := c.key(ctx, kid, RS256)
				failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable)
				if errors.Unwrap(err) != context.DeadlineExceeded {
					t.Errorf("the cause is %v", errors.Unwrap(err))
				}
			})
		}
		unavailable("k")
		time.Sleep(10 * time.Second)
		server.becomes(answerWith(200, set))
		gives(t, c, "k", RS256, key)

		// With keys: the fetch that would have found a new one had not ended.
		server.becomes(stalled)
		time.Sleep(6 * time.Minute)
		unavailable("new")
		// A known key needs no fetch to end.
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		takes(t, 0, func() {
			got, err := c.key(ended, "k", RS256)
			if err != nil {
				t.Fatal(err)
			}
			sameKey(t, "k", got, key)
		})
		time.Sleep(defaultKeysTimeout)
	})
}

func TestTheStaleWaitRunsFromTheStartOfTheFetch(t *testing.T) {
	key, next := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		c, server := newTestCache(t, answerWith(200, set))
		gives(t, c, "k", RS256, key)
		time.Sleep(6 * time.Minute)
		server.becomes(after(3*time.Second, answerWith(200, keySetOf(t, entry(next, "k", RS256, nil)))))

		var first sync.WaitGroup
		first.Go(func() { takes(t, time.Second, func() { gives(t, c, "k", RS256, key) }) })
		time.Sleep(900 * time.Millisecond)
		takes(t, 100*time.Millisecond, func() { gives(t, c, "k", RS256, key) })
		first.Wait()
		// From then on the old key is used at once, until the fetch ends.
		takes(t, 0, func() { gives(t, c, "k", RS256, key) })
		time.Sleep(2 * time.Second)
		synctest.Wait()
		takes(t, 0, func() { gives(t, c, "k", RS256, next) })
		server.fetched(t, 2)
	})
}

func TestAFetchEndsByItsTimeLimit(t *testing.T) {
	key, late := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		// It does not look at its context.
		c, server := newTestCache(t, func(r *http.Request) (*http.Response, error) {
			<-release
			return answerWith(200, keySetOf(t, entry(late, "late", RS256, nil)))(r)
		})
		takes(t, 5*time.Second, func() {
			_, err := c.key(t.Context(), "k", RS256)
			failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable)
			if errors.Unwrap(err) != context.DeadlineExceeded {
				t.Errorf("the cause is %v", errors.Unwrap(err))
			}
		})
		server.becomes(answerWith(200, set))
		takes(t, 0, func() { gives(t, c, "k", RS256, key) })
		server.fetched(t, 2)

		// What the first fetch brings after its limit is not used.
		close(release)
		synctest.Wait()
		gives(t, c, "late", RS256, nil)
		gives(t, c, "k", RS256, key)
	})
}

func TestAKeySetWithNoUsableKeyReplacesTheKeys(t *testing.T) {
	key := fakechabi.RSAKey(t, 2048, 0)
	set := keySetOf(t, entry(key, "k", RS256, nil))
	for _, empty := range []string{"{}", `{"keys":[]}`, keySetOf(t, entry(key, "k", RS256, map[string]any{"use": "enc"}))} {
		synctest.Test(t, func(t *testing.T) {
			c, server := newTestCache(t, answerWith(200, set))
			gives(t, c, "k", RS256, key)
			time.Sleep(6 * time.Minute)
			server.becomes(answerWith(200, empty))
			gives(t, c, "k", RS256, nil)
			// It was a fetch that worked: the floor holds, and there is no outage.
			gives(t, c, "k", RS256, nil)
			server.fetched(t, 2)
			time.Sleep(30 * time.Second)
			server.becomes(answerWith(200, set))
			gives(t, c, "k", RS256, key)
			server.fetched(t, 3)
		})
	}
}

func TestAClockSetBackDoesNotStopTheFetches(t *testing.T) {
	key, next := fakechabi.RSAKey(t, 2048, 0), fakechabi.RSAKey(t, 2048, 1)
	synctest.Test(t, func(t *testing.T) {
		var setBack atomic.Int64 // by how much, in nanoseconds
		server := &jwksServer{answer: answerWith(200, keySetOf(t, entry(key, "k", RS256, nil)))}
		c, err := newKeyCache(keyCacheOptions{url: testJWKSURL, client: &http.Client{Transport: server}, now: func() time.Time {
			return time.Now().Add(-time.Duration(setBack.Load()))
		}})
		if err != nil {
			t.Fatal(err)
		}
		gives(t, c, "k", RS256, key)
		gives(t, c, "next", RS256, nil)
		server.fetched(t, 1)
		server.becomes(answerWith(200, keySetOf(t, entry(next, "next", RS256, nil))))
		setBack.Store(int64(time.Hour))
		gives(t, c, "next", RS256, next) // the floor
		server.fetched(t, 2)
		server.becomes(answerWith(200, keySetOf(t, entry(key, "next", RS256, nil))))
		setBack.Store(int64(2 * time.Hour))
		gives(t, c, "next", RS256, key) // the TTL
		server.fetched(t, 3)
	})
}

func TestKeysAreNotFetchedOverPlainHTTP(t *testing.T) {
	for _, c := range []struct {
		url      string
		insecure bool
		ok       bool
	}{
		{"https://id.example.com/jwks", false, true},
		{"http://localhost:8080/jwks", false, true},
		{"http://127.0.0.1/jwks", false, true},
		{"http://id.example.com/jwks", true, true},
		{"http://id.example.com/jwks", false, false},
		{"http://localhost.example.com/jwks", false, false},
		{"https://user:marker@id.example.com/jwks", true, false},
		{"ftp://id.example.com/jwks", true, false},
		{"/marker/jwks", true, false},
		{"", true, false},
	} {
		_, err := newKeyCache(keyCacheOptions{url: c.url, allowInsecureHTTP: c.insecure})
		if (err == nil) != c.ok {
			t.Errorf("%q, allowed %t: %v", c.url, c.insecure, err)
		}
		if err != nil {
			noMarkerIn(t, err, "marker", "example.com")
		}
	}
	for _, o := range []keyCacheOptions{{ttl: -1}, {timeout: -1}} {
		o.url = testJWKSURL
		if _, err := newKeyCache(o); err == nil {
			t.Errorf("a negative duration was accepted: %+v", o)
		}
	}
}

func TestTheCacheReadsChabisKeySet(t *testing.T) {
	fake := fakechabi.New(t)
	c, err := newKeyCache(keyCacheOptions{url: fake.URL + fakechabi.JWKS})
	if err != nil {
		t.Fatal(err)
	}
	key := fake.Key()
	for _, alg := range []string{RS256, RS384, RS512} {
		gives(t, c, fakechabi.PublishedID(key.ID, alg), alg, key.Private)
	}
	gives(t, c, fakechabi.PublishedID(key.ID, RS512), RS256, nil)
	if n := fake.JWKSFetches(); n != 1 {
		t.Errorf("%d fetches, want 1", n)
	}
	seen := fake.RequestsTo(fakechabi.JWKS)[0]
	if a, u := seen.Header.Get("Accept"), seen.Header.Get("User-Agent"); a != "application/json" || u != userAgent {
		t.Errorf("Accept = %q, User-Agent = %q", a, u)
	}
}
