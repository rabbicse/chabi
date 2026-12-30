package e2e

import (
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// switchable forwards connections to Redis until it is cut. Cutting it closes
// every connection and refuses new ones, like a server that has stopped.
type switchable struct {
	addr, target string
	mu           sync.Mutex
	ln           net.Listener
	conns        map[net.Conn]bool
}

func (s *switchable) restore(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		t.Fatal("cannot listen for the Redis proxy")
	}
	s.mu.Lock()
	s.addr, s.ln, s.conns = ln.Addr().String(), ln, map[net.Conn]bool{}
	s.mu.Unlock()
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", s.target)
			if err != nil {
				in.Close()
				continue
			}
			s.mu.Lock()
			if s.ln != ln { // cut while connecting
				s.mu.Unlock()
				in.Close()
				out.Close()
				continue
			}
			s.conns[in], s.conns[out] = true, true
			s.mu.Unlock()
			pump := func(dst, src net.Conn) { _, _ = io.Copy(dst, src); dst.Close(); src.Close() }
			go pump(out, in)
			go pump(in, out)
		}
	}()
}

func (s *switchable) cut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return
	}
	s.ln.Close()
	s.ln = nil
	for c := range s.conns {
		c.Close()
	}
}

// redisProxy points the settings of a server at Redis, through a proxy of its
// own. Failures never show the URL.
func redisProxy(t *testing.T, env map[string]string) *switchable {
	t.Helper()
	u, err := url.Parse(serviceDSN(t, "CHABI_TEST_REDIS_URL"))
	if err != nil {
		t.Fatal("CHABI_TEST_REDIS_URL is not a valid URL")
	}
	p := &switchable{addr: "127.0.0.1:0", target: u.Host}
	p.restore(t)
	t.Cleanup(p.cut)
	u.Host = p.addr
	env["CHABI_REDIS_URL"] = u.String()
	return p
}

// withRedis adds Redis, through a proxy, to the settings of a server. The
// random secret also gives each test its own keys.
func withRedis(t *testing.T, env map[string]string, mode string) *switchable {
	t.Helper()
	p := redisProxy(t, env)
	env["CHABI_REDIS_SECRET"] = randomHex(t, 24)
	env["CHABI_CACHE_MODE"] = mode
	// Long enough that a change seen at once cannot be due to expiry.
	env["CHABI_CACHE_TTL"] = "5m"
	return p
}

// TestRedisWithEachDatabase runs two servers with Redis on each database and
// in each cache mode: while Redis works, after it stops, and once it is back.
func TestRedisWithEachDatabase(t *testing.T) {
	for _, db := range []struct {
		name string
		env  func(*testing.T) map[string]string
	}{{"postgres", postgresEnv}, {"mysql", mysqlEnv}, {"mongodb", mongoEnv}} {
		for _, mode := range []string{"cache-aside", "write-through"} {
			t.Run(db.name+"/"+mode, func(t *testing.T) {
				env := db.env(t)
				redis := withRedis(t, env, mode)
				a := startProcess(t, env)
				b := startProcess(t, env)
				checkInstancesShareState(t, a, b, env["CHABI_ADMIN_KEY"])
				checkInstancesShareMFA(t, a, b, env["CHABI_ADMIN_KEY"])
				t.Run("SSO", func(t *testing.T) { checkInstancesShareSSO(t, a, b, env["CHABI_ADMIN_KEY"]) })
				t.Run("SSOIgnoresAnOldCopy", func(t *testing.T) {
					alone := maps.Clone(env)
					own := redisProxy(t, alone) // the same Redis and secret, over its own connection
					checkSSOIgnoresAnOldCopy(t, b, startProcess(t, alone), env["CHABI_ADMIN_KEY"], own)
				})
				t.Run("Invitations", func(t *testing.T) { checkInstancesShareInvitations(t, a, b, env["CHABI_ADMIN_KEY"]) })
				checkRedisOutage(t, a, b, env["CHABI_ADMIN_KEY"], redis)
				// Last: checkRedisOutage needs servers that have not lost Redis yet.
				t.Run("SSORedisOutage", func(t *testing.T) { checkSSODuringRedisOutage(t, a, b, env["CHABI_ADMIN_KEY"], redis) })
			})
		}
	}
}

func checkRedisOutage(t *testing.T, pa, pb *process, adminKey string, redis *switchable) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	A, B := instance{"A", pa}, instance{"B", pb}
	both := []instance{A, B}

	var tn struct{ ID string }
	c.want(ctx, "create the tenant on A", A, "POST", "/api/v1/tenants", adminKey,
		map[string]string{"slug": "redis-" + randomHex(t, 6), "name": "Redis"}, http.StatusCreated, &tn)
	tenantPath := "/api/v1/tenants/" + tn.ID
	var app struct {
		ID           string
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "create the application on A", A, "POST", tenantPath+"/applications", adminKey,
		map[string]string{"name": "app", "type": "confidential"}, http.StatusCreated, &app)
	appPath := tenantPath + "/applications/" + app.ID
	email, password := "u-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)
	body := func(secret string) map[string]string {
		return map[string]string{"client_id": app.ClientID, "client_secret": secret, "email": email, "password": password}
	}
	c.want(ctx, "register on A", A, "POST", "/api/v1/auth/register", "", body(app.ClientSecret), http.StatusCreated, nil)
	login := func(step, secret string, want int) {
		t.Helper()
		for _, on := range both {
			for range 2 { // the second sign-in can use the cache
				c.want(ctx, step+" on "+on.name, on, "POST", "/api/v1/auth/login", "", body(secret), want, nil)
			}
		}
	}

	// changes checks that a change made on one server applies at once on both.
	changes := func(when string, on instance) {
		t.Helper()
		login(when+": sign in", app.ClientSecret, http.StatusOK)
		for _, change := range []struct {
			what, path, off string
			// Each refuses the application.
		}{{"application", appPath, "disabled"}, {"tenant", tenantPath, "suspended"}} {
			c.want(ctx, when+": turn off the "+change.what, on, "PATCH", change.path, adminKey,
				map[string]string{"status": change.off}, http.StatusOK, nil)
			login(when+": sign in with the "+change.what+" off", app.ClientSecret, http.StatusUnauthorized)
			c.want(ctx, when+": turn on the "+change.what, on, "PATCH", change.path, adminKey,
				map[string]string{"status": "active"}, http.StatusOK, nil)
			login(when+": sign in with the "+change.what+" back on", app.ClientSecret, http.StatusOK)
		}
		old := app.ClientSecret
		c.want(ctx, when+": rotate the secret", on, "POST", appPath+"/rotate-secret", adminKey, nil, http.StatusOK, &app)
		if app.ClientSecret == "" || app.ClientSecret == old {
			t.Fatalf("%s: the secret did not change", when)
		}
		login(when+": sign in with the old secret", old, http.StatusUnauthorized)
		login(when+": sign in with the new secret", app.ClientSecret, http.StatusOK)
	}

	changes("with Redis", A)
	for _, on := range both {
		m := metrics(t, c.http, on)
		if m["chabi_redis_available"] != "1" || m[`chabi_cache_lookups_total{result="hit"}`] == "0" || m["chabi_rate_limit_local_total"] != "0" {
			t.Fatalf("%s did not use Redis: %v", on.name, m)
		}
	}

	redis.cut()
	changes("without Redis", B)
	for _, on := range both {
		c.want(ctx, "readiness without Redis", on, "GET", "/readyz", "", nil, http.StatusOK, nil)
		m := metrics(t, c.http, on)
		if m["chabi_redis_available"] != "0" || m["chabi_rate_limit_local_total"] == "0" {
			t.Fatalf("%s did not notice that Redis had stopped: %v", on.name, m)
		}
	}

	redis.restore(t)
	for _, on := range both {
		for end := time.Now().Add(20 * time.Second); metrics(t, c.http, on)["chabi_redis_available"] != "1"; time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not use Redis again", on.name)
			}
			c.want(ctx, "sign in while Redis recovers", on, "POST", "/api/v1/auth/login", "", body(app.ClientSecret), http.StatusOK, nil)
		}
	}
	changes("after Redis came back", A)
}

// metrics returns a server's Redis metrics by name and labels.
func metrics(t *testing.T, client *http.Client, on instance) map[string]string {
	t.Helper()
	res, err := client.Get(on.p.HTTPURL + "/metrics")
	if err != nil {
		t.Fatalf("no metrics from %s", on.name)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		for _, prefix := range []string{"chabi_redis_", "chabi_cache_", "chabi_rate_limit_"} {
			if strings.HasPrefix(name, prefix) {
				out[name] = value
			}
		}
	}
	return out
}

// TestRateLimitIsSharedThroughRedis sends requests to two servers in turn. The
// budget must be for both together, and an outage must not switch it off.
func TestRateLimitIsSharedThroughRedis(t *testing.T) {
	const burst = 8
	env := map[string]string{"CHABI_DB_DRIVER": "memory", "CHABI_DB_DSN": "", "CHABI_RATE_LIMIT_PER_MINUTE": "1", "CHABI_RATE_LIMIT_BURST": "8"}
	redis := withRedis(t, env, "off")
	both := []instance{{"A", startProcess(t, env)}, {"B", startProcess(t, env)}}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	// allowed sends n requests and counts those that were not rate-limited.
	// They have no credentials, so those are refused for another reason.
	allowed := func(n int) int {
		t.Helper()
		count := 0
		for i := range n {
			on := both[i%2]
			status, ok := c.call(t.Context(), on, "POST", "/api/v1/auth/login", "", map[string]string{}, nil)
			if !ok {
				t.Fatalf("no response from %s", on.name)
			}
			if status != http.StatusTooManyRequests {
				count++
			}
		}
		return count
	}
	if n := allowed(burst); n != burst {
		t.Fatalf("%d of the first %d requests were allowed", n, burst)
	}
	if n := allowed(4); n != 0 {
		t.Fatalf("%d requests over the shared budget were allowed", n)
	}
	// Each server has spent 6 of its own 8: 4 allowed, and 2 that the shared
	// limit refused.
	redis.cut()
	if n := allowed(20); n != 4 {
		t.Fatalf("%d requests were allowed during the outage, want the 4 left in the servers' own budgets", n)
	}
}

// TestStartsWhileRedisIsDown also checks that a server starts using Redis
// later without being restarted.
func TestStartsWhileRedisIsDown(t *testing.T) {
	env := map[string]string{}
	redis := withRedis(t, env, "cache-aside")
	redis.cut()
	on := instance{"A", startProcess(t, env)}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	attempt := func() {
		t.Helper()
		c.want(t.Context(), "sign in with an unknown application", on, "POST", "/api/v1/auth/login", "",
			map[string]string{"client_id": "unknown", "email": "a@e2e.test", "password": "not-a-real-password"}, http.StatusUnauthorized, nil)
	}
	for range 5 {
		attempt()
	}
	if m := metrics(t, c.http, on); m["chabi_redis_available"] != "0" {
		t.Fatalf("Redis is down, but the metrics say %v", m)
	}
	redis.restore(t)
	for end := time.Now().Add(20 * time.Second); metrics(t, c.http, on)["chabi_redis_available"] != "1"; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server never started using Redis")
		}
		attempt()
	}
}
