package e2e

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// Two servers as one for single sign-on (not ready to use; not independently
// reviewed), through REST: what one server changes, the other applies in the
// very next call. No check waits or tries again between the two. As in
// sso_test.go, a failure names the step and an error code only.

// ssoStories sets the story up through the first server and returns it once
// for each server: the same tenant, applications and user, with every call
// going to that server. The servers must have sharedIssuer as their issuer.
func ssoStories(ctx context.Context, t *testing.T, c *apiClient, servers ...instance) []*ssoStory {
	t.Helper()
	first := newSSOStory(ctx, t, c, servers[0], nil)
	first.issuer = sharedIssuer
	stories := make([]*ssoStory, len(servers))
	for i, on := range servers {
		if i > 0 { // newSSOStory has done it for the first
			on.p.hide(first.secrets()...)
		}
		s := *first
		s.d = restSSO{url: on.p.HTTPURL, http: c.http}
		stories[i] = &s
	}
	return stories
}

// setSignInApp makes applicationID the tenant's sign-in app; "" clears it.
func (s *ssoStory) setSignInApp(step string, c *apiClient, on instance, adminKey, applicationID string) {
	s.t.Helper()
	c.want(s.ctx, step, on, "PUT", "/api/v1/tenants/"+s.tenantID+"/sso-application", adminKey,
		map[string]string{"application_id": applicationID}, http.StatusNoContent, nil)
}

// refreshes uses tok's refresh token, which must work, and returns the new
// tokens. The server looks app and the tenant up through its cache, if any.
func (s *ssoStory) refreshes(step string, app ssoApp, tok tokenSet) tokenSet {
	s.t.Helper()
	next, e := s.d.refresh(s.ctx, app.appCreds, tok.Refresh)
	s.want(step, e, "")
	return next
}

// cannotRefresh wants tok's session to have ended. tok's refresh token must
// not have been used before: a used one is refused in any case.
func (s *ssoStory) cannotRefresh(step string, app ssoApp, tok tokenSet) {
	s.t.Helper()
	_, e := s.d.refresh(s.ctx, app.appCreds, tok.Refresh)
	s.want(step, e, "invalid_refresh_token")
}

// TestSSOAcrossInstances runs two servers on one SQLite database, so that the
// checks also run where there is no database server.
func TestSSOAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"CHABI_DB_DSN":    "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR":  filepath.Join(dir, "keys"),
		"CHABI_ISSUER":    sharedIssuer,
		"CHABI_ADMIN_KEY": randomHex(t, 24),
	}
	a := startProcess(t, env) // A migrates the database and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareSSO(t, a, b, env["CHABI_ADMIN_KEY"])
}

// checkInstancesShareSSO checks that two servers act as one for single
// sign-on. They must share a database, key directory, admin key and
// sharedIssuer. Just before a setting changes on one server, the other has
// looked up the tenant and the application, so with Redis both are cached.
func checkInstancesShareSSO(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	stories := ssoStories(ctx, t, c, A, B)
	onA, onB := stories[0], stories[1]
	appA, appB := onA.a, onA.b

	// Step 1: a sign-in on A opens an application on B, and A accepts B's code.
	r := onA.signingIn(appA, "", "")
	first := onA.opens("step 1: sign in on A", r)
	_, user := onA.tokens("step 1: exchange A's code on A", appA, r, first)
	r = onB.request(appB, "none", first.SSOToken)
	tokB, sameUser := onA.tokens("step 1: exchange B's code on A", appB, r, onB.opens("step 1: use the token on B", r))
	if user != sameUser {
		t.Fatal("step 1: the two applications got ID tokens for different users")
	}
	tokB = onB.refreshes("step 1: refresh on B", appB, tokB)

	// Step 2: a shared logout on A holds at once on B.
	onA.want("step 2: shared logout on A", onA.d.logout(ctx, onA.signIn.appCreds, first.SSOToken, ""), "")
	onB.refused("step 2: the ended token on B", onB.signIn, onB.request(appB, "", first.SSOToken), "login_required")
	onB.cannotRefresh("step 2: refresh on B after the shared logout", appB, tokB)
	onB.want("step 2: the access token on B after the shared logout", onB.d.whoAmI(ctx, tokB.Access), "invalid_token")

	// Step 3: A clears the sign-in app. The refresh on B, just before, has
	// looked up the tenant.
	r = onB.signingIn(appB, "", "")
	second := onB.opens("step 3: sign in again on B", r)
	tokB, _ = onB.tokens("step 3: exchange the code on B", appB, r, second)
	r = onA.request(appA, "", second.SSOToken)
	tokA, _ := onA.tokens("step 3: exchange the other application's code on A", appA, r, onA.opens("step 3: use the token on A", r))
	tokB = onB.refreshes("step 3: refresh on B", appB, tokB)
	onA.setSignInApp("step 3: clear the sign-in app on A", c, A, adminKey, "")
	onB.refused("step 3: use the token on B without a sign-in app", onB.signIn, onB.request(appB, "", second.SSOToken), "sso_not_allowed")
	onB.cannotRefresh("step 3: refresh on B without a sign-in app", appB, tokB)
	onB.cannotRefresh("step 3: refresh the other application's session on B", appA, tokA)

	// Step 4: B turns single sign-on off for one application, which A has just
	// looked up. A refuses that one at once, and still opens the other.
	onA.setSignInApp("step 4: set the sign-in app again on A", c, A, adminKey, onA.signIn.id)
	r = onA.signingIn(appB, "", "")
	third := onA.opens("step 4: sign in on A", r)
	tokB, _ = onA.tokens("step 4: exchange the code on A", appB, r, third)
	onA.refreshes("step 4: refresh on A", appB, tokB)
	c.want(ctx, "step 4: turn single sign-on off on B", B, "PUT", "/api/v1/tenants/"+onB.tenantID+"/applications/"+appB.id+"/sso", adminKey,
		map[string]bool{"enabled": false}, http.StatusNoContent, nil)
	onA.refused("step 4: sign in on A for that application", onA.signIn, onA.signingIn(appB, "", ""), "sso_not_allowed")
	onA.refused("step 4: use the token on A for that application", onA.signIn, onA.request(appB, "", third.SSOToken), "sso_not_allowed")
	onA.opens("step 4: use the token on A for the other application", onA.request(appA, "", third.SSOToken))
}

// checkSSODuringRedisOutage checks that single sign-on works on both servers
// while Redis has stopped, and that what ended meanwhile stays ended once it
// is back. redis is the connection of both servers.
//
// Shared sign-ins are never cached, so after the outage "the ended token"
// only shows that single sign-on still works. The check that can fail because
// of the cache is "the new secret": Redis still has a copy of the first
// application from before the outage, with its old secret, and a server that
// used it would refuse the new one.
func checkSSODuringRedisOutage(t *testing.T, pa, pb *process, adminKey string, redis *switchable) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	stories := ssoStories(ctx, t, c, A, B)
	onA, onB := stories[0], stories[1]
	appA, appB := onA.a, onA.b

	r := onA.signingIn(appA, "", "")
	first := onA.opens("with Redis: sign in on A", r)
	onA.tokens("with Redis: exchange the code on A", appA, r, first) // caches appA

	redis.cut()
	r = onB.request(appB, "", first.SSOToken)
	tokB, _ := onB.tokens("without Redis: exchange the code on B", appB, r, onB.opens("without Redis: use the token on B", r))
	tokB = onB.refreshes("without Redis: refresh on B", appB, tokB)
	r = onA.signingIn(appA, "login", first.SSOToken)
	again := onA.opens("without Redis: sign in again on A", r)
	tokA, _ := onA.tokens("without Redis: exchange the new code on A", appA, r, again)
	onB.refused("without Redis: the replaced token on B", onB.signIn, onB.request(appB, "", first.SSOToken), "login_required")
	onB.want("without Redis: shared logout on B", onB.d.logout(ctx, onB.signIn.appCreds, again.SSOToken, ""), "")
	var rotated struct {
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "without Redis: rotate the first application's secret on B", B, "POST",
		"/api/v1/tenants/"+onB.tenantID+"/applications/"+appA.id+"/rotate-secret", adminKey, nil, http.StatusOK, &rotated)
	if rotated.ClientSecret == "" || rotated.ClientSecret == appA.ClientSecret {
		t.Fatal("without Redis: the first application's secret did not change")
	}
	appA.ClientSecret = rotated.ClientSecret
	for i, on := range []instance{A, B} {
		stories[i].a = appA
		on.p.hide(stories[i].secrets()...)
	}
	onA.cannotRefresh("without Redis: refresh B's session on A", appB, tokB)
	onA.cannotRefresh("without Redis: refresh A's session on A", appA, tokA)
	onA.refused("without Redis: the ended token on A", onA.signIn, onA.request(appA, "", again.SSOToken), "login_required")
	for _, on := range []instance{A, B} {
		if m := metrics(t, c.http, on); m["chabi_redis_available"] != "0" {
			t.Fatalf("%s did not notice that Redis had stopped: %v", on.name, m)
		}
	}

	redis.restore(t)
	for i, on := range []instance{A, B} {
		s := stories[i]
		ended := func(when string) {
			t.Helper()
			s.refused(when+": the ended token on "+on.name, s.signIn, s.request(appB, "", again.SSOToken), "login_required")
			// Once the secret is accepted, the made-up refresh token is refused;
			// with the old copy the answer would be invalid_client.
			_, e := s.d.refresh(ctx, appA.appCreds, "chr_unknown")
			s.want(when+": the new secret on "+on.name, e, "invalid_refresh_token")
		}
		ended("just after Redis came back")
		// Each request also gives the server a chance to try Redis again.
		for end := time.Now().Add(20 * time.Second); metrics(t, c.http, on)["chabi_redis_available"] != "1"; time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not use Redis again", on.name)
			}
			ended("while Redis recovers")
		}
		ended("with Redis again")
	}
}

// checkSSOIgnoresAnOldCopy clears the sign-in app on a server that has lost
// Redis, so it cannot remove the old copy of the tenant. The other server, B,
// still has Redis and that copy. B must refuse single sign-on at once all the
// same, because single sign-on reads the database. redis is alone's own
// connection.
//
// One slow call to Redis makes B distrust its copies, and then the try proves
// nothing. Only a try in which B counted a failed call is made again, with a
// new tenant. A try that ends before C clears the sign-in app has checked no
// refusal by B; every try that gets that far checks them, and the test passes
// only after such a try.
func checkSSOIgnoresAnOldCopy(t *testing.T, pb, alone *process, adminKey string, redis *switchable) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	B, C := instance{"B", pb}, instance{"C", alone}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	const tries = 3
	for range tries {
		if trySSOIgnoresAnOldCopy(ctx, t, c, B, C, adminKey, redis) {
			return
		}
	}
	t.Fatalf("calls from B to Redis failed in each of %d tries, so none shows that B ignores an old copy", tries)
}

// trySSOIgnoresAnOldCopy is one try. It returns false if B had no old copy
// and a call from B to Redis failed during the try. Without such a failure, a
// missing copy fails the test.
func trySSOIgnoresAnOldCopy(ctx context.Context, t *testing.T, c *apiClient, B, C instance, adminKey string, redis *switchable) bool {
	t.Helper()
	const hits, misses, failures = `chabi_cache_lookups_total{result="hit"}`, `chabi_cache_lookups_total{result="miss"}`, "chabi_redis_failures_total"
	start := metrics(t, c.http, B)
	// onlyHits reports whether B looked something up between two readings, and
	// found all of it in the cache.
	onlyHits := func(from, to map[string]string) bool {
		return to[misses] != "" && to[misses] == from[misses] && to[hits] != from[hits]
	}
	s := ssoStories(ctx, t, c, B)[0]

	r := s.signingIn(s.b, "", "")
	got := s.opens("sign in on B", r)
	tok, _ := s.tokens("exchange the code on B", s.b, r, got)
	before := metrics(t, c.http, B)
	tok = s.refreshes("refresh on B", s.b, tok)
	warm := metrics(t, c.http, B)
	if !onlyHits(before, warm) {
		if warm[failures] != start[failures] {
			return false
		}
		t.Fatalf("B does not have the tenant and the application cached: %v, then %v", before, warm)
	}

	redis.cut() // does nothing if an earlier try got this far
	connected := metrics(t, c.http, C)
	s.setSignInApp("clear the sign-in app on C, without Redis", c, C, adminKey, "")
	s.refused("use the token on B at once", s.signIn, s.request(s.b, "", got.SSOToken), "sso_not_allowed")
	s.cannotRefresh("refresh on B at once", s.b, tok)

	// This proves something only if B still had the old copy: C could not touch
	// it, and B's last refresh, which looked the tenant up, did not load it again.
	if now := metrics(t, c.http, C); now[failures] == connected[failures] {
		t.Fatalf("C did not lose Redis: %v, then %v", connected, now)
	}
	if after := metrics(t, c.http, B); !onlyHits(warm, after) {
		if after[failures] != start[failures] {
			return false
		}
		t.Fatalf("B no longer had the old copy of the tenant: %v, then %v", warm, after)
	}
	return true
}
