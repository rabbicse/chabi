package e2e

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// serviceDSN returns the DSN in environment variable name. When it is unset the
// test fails if CHABI_TEST_REQUIRE_SERVICES=1 (as in CI) and is skipped
// otherwise. It follows serviceDSN in cmd/chabi, which this module cannot import.
func serviceDSN(t *testing.T, name string) string {
	t.Helper()
	if dsn := os.Getenv(name); dsn != "" {
		return dsn
	}
	if os.Getenv("CHABI_TEST_REQUIRE_SERVICES") == "1" {
		t.Fatalf("%s is not set, but CHABI_TEST_REQUIRE_SERVICES=1 requires this service", name)
	}
	t.Skipf("set %s to run this test", name)
	return ""
}

const sharedIssuer = "https://id.e2e.test"

// TestInstancesShareState starts two servers on one PostgreSQL schema, one
// signing-key directory, one issuer and one CHABI_OPAQUE_KEY, and checks
// that they act as one. Its own database failures have fixed text, so the DSN
// never reaches them. A server's log can hold connection details, so
// startProcess withholds it (see failureLog).
func TestInstancesShareState(t *testing.T) {
	env := postgresEnv(t)
	a := startProcess(t, env) // A migrates the schema and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareState(t, a, b, env["CHABI_ADMIN_KEY"])
	checkInstancesShareMFA(t, a, b, env["CHABI_ADMIN_KEY"])
	t.Run("SSO", func(t *testing.T) { checkInstancesShareSSO(t, a, b, env["CHABI_ADMIN_KEY"]) })
	t.Run("UserFields", func(t *testing.T) { checkUserFieldsWithRedis(t, env) })
	t.Run("Invitations", func(t *testing.T) { checkInstancesShareInvitations(t, a, b, env["CHABI_ADMIN_KEY"]) })
	checkInstancesShareOPAQUE(t, a, b, env["CHABI_ADMIN_KEY"])
}

// postgresEnv returns the settings of servers that share a new schema.
func postgresEnv(t *testing.T) map[string]string {
	t.Helper()
	dsn := serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")

	schema := "chabi_e2e_" + randomHex(t, 6) // lower-case hex and underscores only: safe in SQL
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("cannot open the PostgreSQL connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Fatal("cannot reach PostgreSQL with CHABI_TEST_POSTGRES_DSN")
	}
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close()
		t.Fatal("cannot create the test schema")
	}
	// Registered before either server starts, so it runs after both have stopped.
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, err := admin.ExecContext(cctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
		if err != nil {
			t.Error("cannot drop the test schema")
		}
	})

	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return map[string]string{
		"CHABI_DB_DRIVER":  "postgres",
		"CHABI_DB_DSN":     dsn + sep + "search_path=" + schema,
		"CHABI_KEYS_DIR":   t.TempDir(),
		"CHABI_ISSUER":     sharedIssuer,
		"CHABI_ADMIN_KEY":  randomHex(t, 24),
		"CHABI_MFA_KEY":    randomHex(t, 24),
		"CHABI_OPAQUE_KEY": opaqueKey(t),
	}
}

// TestInstancesShareStateMySQL is TestInstancesShareState on MySQL, with a
// database of its own.
func TestInstancesShareStateMySQL(t *testing.T) {
	env := mysqlEnv(t)
	a := startProcess(t, env) // A migrates the database and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareState(t, a, b, env["CHABI_ADMIN_KEY"])
	checkInstancesShareMFA(t, a, b, env["CHABI_ADMIN_KEY"])
	t.Run("SSO", func(t *testing.T) { checkInstancesShareSSO(t, a, b, env["CHABI_ADMIN_KEY"]) })
	t.Run("UserFields", func(t *testing.T) { checkUserFieldsWithRedis(t, env) })
	t.Run("Invitations", func(t *testing.T) { checkInstancesShareInvitations(t, a, b, env["CHABI_ADMIN_KEY"]) })
	checkInstancesShareOPAQUE(t, a, b, env["CHABI_ADMIN_KEY"])
}

// mysqlEnv returns the settings of servers that share a new database.
func mysqlEnv(t *testing.T) map[string]string {
	t.Helper()
	cfg, err := mysql.ParseDSN(serviceDSN(t, "CHABI_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal("CHABI_TEST_MYSQL_DSN is not a valid DSN")
	}
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal("cannot open the MySQL connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name := "chabi_e2e_" + randomHex(t, 6) // lower-case hex and underscores only: safe in SQL
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close()
		t.Fatal("cannot create the test database")
	}
	// Registered before either server starts, so it runs after both have stopped.
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_, err := admin.ExecContext(cctx, "DROP DATABASE "+name)
		admin.Close()
		if err != nil {
			t.Error("cannot drop the test database")
		}
	})

	cfg.DBName = name
	return map[string]string{
		"CHABI_DB_DRIVER":  "mysql",
		"CHABI_DB_DSN":     cfg.FormatDSN(),
		"CHABI_KEYS_DIR":   t.TempDir(),
		"CHABI_ISSUER":     sharedIssuer,
		"CHABI_ADMIN_KEY":  randomHex(t, 24),
		"CHABI_MFA_KEY":    randomHex(t, 24),
		"CHABI_OPAQUE_KEY": opaqueKey(t),
	}
}

// TestInstancesShareStateMongoDB is TestInstancesShareState on MongoDB, with a
// database of its own.
func TestInstancesShareStateMongoDB(t *testing.T) {
	env := mongoEnv(t)
	a := startProcess(t, env) // A creates the indexes and the keys first
	env["CHABI_AUTO_MIGRATE"] = "false"
	b := startProcess(t, env) // B checks that the indexes exist
	checkInstancesShareState(t, a, b, env["CHABI_ADMIN_KEY"])
	checkInstancesShareMFA(t, a, b, env["CHABI_ADMIN_KEY"])
	t.Run("SSO", func(t *testing.T) { checkInstancesShareSSO(t, a, b, env["CHABI_ADMIN_KEY"]) })
	t.Run("UserFields", func(t *testing.T) { checkUserFieldsWithRedis(t, env) })
	t.Run("Invitations", func(t *testing.T) { checkInstancesShareInvitations(t, a, b, env["CHABI_ADMIN_KEY"]) })
	checkInstancesShareOPAQUE(t, a, b, env["CHABI_ADMIN_KEY"])
}

// mongoEnv returns the settings of servers that share a new database.
func mongoEnv(t *testing.T) map[string]string {
	t.Helper()
	dsn := serviceDSN(t, "CHABI_TEST_MONGODB_DSN")
	base, query, _ := strings.Cut(dsn, "?")
	slash := strings.LastIndexByte(base, '/')
	if slash < len("mongodb://") {
		t.Fatal("CHABI_TEST_MONGODB_DSN has no database name")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(dsn))
	if err != nil {
		t.Fatal("CHABI_TEST_MONGODB_DSN is not a valid connection string")
	}
	name := "chabi_e2e_" + randomHex(t, 6)
	// Registered before either server starts, so it runs after both have stopped.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if client.Database(name).Drop(ctx) != nil {
			t.Error("cannot drop the test database")
		}
		_ = client.Disconnect(ctx)
	})
	return map[string]string{
		"CHABI_DB_DRIVER":  "mongodb",
		"CHABI_DB_DSN":     base[:slash+1] + name + "?" + query,
		"CHABI_KEYS_DIR":   t.TempDir(),
		"CHABI_ISSUER":     sharedIssuer,
		"CHABI_ADMIN_KEY":  randomHex(t, 24),
		"CHABI_MFA_KEY":    randomHex(t, 24),
		"CHABI_OPAQUE_KEY": opaqueKey(t),
	}
}

// instance is one server under test, named for failure messages.
type instance struct {
	name string
	p    *process
}

// checkInstancesShareState holds the checks of TestInstancesShareState, apart
// from the storage: a and b must share a database, key directory, issuer and
// admin key. Failures name the step, the server and a status code only; no
// token, password, key or response body is ever included.
func checkInstancesShareState(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{
		t:    t,
		http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}},
	}
	defer c.http.CloseIdleConnections()

	// Step 1: the same signing keys.
	jwksA, jwksB := c.jwks(ctx, A), c.jwks(ctx, B)
	if !reflect.DeepEqual(jwksA, jwksB) {
		t.Fatal("step 1: A and B serve different JWKS")
	}

	// Set up a tenant, an application and a user through A. B must see them.
	tenant := randomHex(t, 6)
	var tn struct{ ID string }
	c.want(ctx, "setup: create the tenant on A", A, "POST", "/api/v1/tenants", adminKey,
		map[string]string{"slug": "e2e-" + tenant, "name": "E2E " + tenant}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "setup: create the application on A", A, "POST", "/api/v1/tenants/"+tn.ID+"/applications", adminKey,
		map[string]string{"name": "e2e-app", "type": "confidential"}, http.StatusCreated, &app)
	email, password := "u-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)
	creds := func(extra map[string]string) map[string]string {
		m := map[string]string{"client_id": app.ClientID, "client_secret": app.ClientSecret}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	c.want(ctx, "setup: register on A", A, "POST", "/api/v1/auth/register", "",
		creds(map[string]string{"email": email, "password": password}), http.StatusCreated, nil)
	login := func(step string, on instance) tokenPair {
		var out tokenPair
		c.want(ctx, step, on, "POST", "/api/v1/auth/login", "",
			creds(map[string]string{"email": email, "password": password}), http.StatusOK, &out)
		return out
	}
	refresh := func(step string, on instance, token string, want int, out *tokenPair) {
		c.want(ctx, step, on, "POST", "/api/v1/auth/refresh", "",
			creds(map[string]string{"refresh_token": token}), want, out)
	}
	me := func(step string, on instance, access string, want int) {
		c.want(ctx, step, on, "GET", "/api/v1/users/me", access, nil, want, nil)
	}

	// Step 2: a token works on the other server in both directions.
	s1 := login("step 2: sign in on A", A)
	me("step 2: A's access token on B", B, s1.Access, http.StatusOK)
	var s1b tokenPair
	refresh("step 2: refresh on B", B, s1.Refresh, http.StatusOK, &s1b)
	if s1b.Access == "" || s1b.Refresh == "" {
		t.Fatal("step 2: B's refresh returned an empty token")
	}
	// s1b.Refresh belongs to the first session and is not used again: nothing
	// sent in step 3 may touch the race session or its audit trail.
	me("step 2: B's new access token on A", A, s1b.Access, http.StatusOK)

	// Step 3: one refresh token sent to both servers at once, on a new session.
	s2 := login("step 3: sign in on A for the race", A)
	sid := c.sessionID(s2.Access)
	if sid == "" || sid == c.sessionID(s1.Access) {
		t.Fatal("step 3: the race session has no session ID of its own")
	}
	me("step 3: the race session's access token on A", A, s2.Access, http.StatusOK)
	me("step 3: the race session's access token on B", B, s2.Access, http.StatusOK)

	type result struct {
		status int
		tokens tokenPair
		err    bool
	}
	var (
		results [2]result
		wg      sync.WaitGroup
		start   = make(chan struct{})
	)
	for i, on := range []instance{A, B} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
			defer rcancel()
			var out tokenPair
			status, ok := c.call(rctx, on, "POST", "/api/v1/auth/refresh", "",
				creds(map[string]string{"refresh_token": s2.Refresh}), &out)
			results[i] = result{status: status, tokens: out, err: !ok}
		}()
	}
	close(start)
	wg.Wait()

	wins := 0
	for i, r := range results {
		name := []string{"A", "B"}[i]
		switch {
		case r.err:
			t.Fatalf("step 3: the racing refresh on %s got no response", name)
		case r.status == http.StatusOK:
			wins++
		case r.status != http.StatusUnauthorized:
			t.Fatalf("step 3: the racing refresh on %s returned %d, want 200 or 401", name, r.status)
		}
	}
	if wins > 1 {
		t.Fatalf("step 3: %d racing refreshes succeeded, want at most 1", wins)
	}

	// The audit trail comes first. Any later refresh with a token of this
	// session could itself be reported as reuse, so no further refresh request
	// is sent until the event for the race has been found. The tenant is this
	// test's own and only this race has caused such an event, so the filtered
	// first page holds it.
	for _, on := range []instance{A, B} {
		var events []struct {
			Type     string
			Metadata map[string]string
		}
		c.want(ctx, "step 3: read the audit log on "+on.name, on, "GET",
			"/api/v1/tenants/"+tn.ID+"/audit-events?type=token.reuse_detected&limit=100", adminKey, nil, http.StatusOK, &events)
		found := false
		for _, e := range events {
			if e.Type == "token.reuse_detected" && e.Metadata["session_id"] == sid {
				found = true
			}
		}
		if !found {
			t.Fatalf("step 3: %s has no token.reuse_detected event for the race session", on.name)
		}
	}

	// Either way the session is revoked, on both servers.
	for _, on := range []instance{A, B} {
		me("step 3: the original access token after the race on "+on.name, on, s2.Access, http.StatusUnauthorized)
	}
	for i, r := range results {
		if r.status != http.StatusOK {
			continue
		}
		from := []string{"A", "B"}[i]
		if r.tokens.Access == "" || r.tokens.Refresh == "" {
			t.Fatalf("step 3: the successful refresh on %s returned an empty token", from)
		}
		for _, on := range []instance{A, B} {
			me("step 3: the new access token from "+from+"'s refresh, used on "+on.name, on, r.tokens.Access, http.StatusUnauthorized)
		}
		// Limit: the first of these two requests uses the new refresh token up,
		// so the second server's 401 would come even if the session were still
		// active. It shows the token is dead, not that the session is revoked.
		// The revocation is shown by the access-token checks above, the first
		// server's 401 here, and the session list.
		for _, on := range []instance{A, B} {
			refresh("step 3: the new refresh token from "+from+"'s refresh, used on "+on.name, on, r.tokens.Refresh, http.StatusUnauthorized, nil)
		}
	}

	var sessions []struct {
		ID        string
		RevokedAt string `json:"revoked_at"`
	}
	c.want(ctx, "step 3: list sessions on B", B, "GET",
		"/api/v1/tenants/"+tn.ID+"/sessions?limit=100", adminKey, nil, http.StatusOK, &sessions)
	revoked := false
	for _, s := range sessions {
		if s.ID == sid && s.RevokedAt != "" {
			revoked = true
		}
	}
	if !revoked {
		t.Fatal("step 3: the race session is not marked revoked")
	}
}

type tokenPair struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

// apiClient makes JSON calls. Nothing from a request or response reaches a
// failure message.
type apiClient struct {
	t    *testing.T
	http *http.Client
}

// call sends one request and returns its status. It decodes the "data" of a
// 200 or 201 response into out. ok is false when no response arrived.
func (c *apiClient) call(ctx context.Context, on instance, method, path, bearer string, body, out any) (status int, ok bool) {
	status, raw, ok := c.send(ctx, on, method, path, bearer, body)
	if ok && out != nil && (status == http.StatusOK || status == http.StatusCreated) {
		ok = json.Unmarshal(raw, &struct {
			Data any `json:"data"`
		}{Data: out}) == nil
	}
	return status, ok
}

// send sends one request and returns its status and body. ok is false when no
// complete response arrived.
func (c *apiClient) send(ctx context.Context, on instance, method, path, bearer string, body any) (status int, raw []byte, ok bool) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, false
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, on.p.HTTPURL+path, rd)
	if err != nil {
		return 0, nil, false
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer res.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, raw, err == nil
}

// want calls and fails the test unless the status is the wanted one.
func (c *apiClient) want(ctx context.Context, step string, on instance, method, path, bearer string, body any, want int, out any) {
	c.t.Helper()
	status, ok := c.call(ctx, on, method, path, bearer, body, out)
	if !ok && status == 0 {
		c.t.Fatalf("%s: no response from %s", step, on.name)
	}
	if status != want {
		c.t.Fatalf("%s: %s returned %d, want %d", step, on.name, status, want)
	}
	if !ok {
		c.t.Fatalf("%s: %s sent a response that is not the documented envelope", step, on.name)
	}
}

// jwks returns the decoded key set of a server and fails unless it holds at
// least one RSA key (two empty sets would also be equal).
func (c *apiClient) jwks(ctx context.Context, on instance) any {
	c.t.Helper()
	req, err := http.NewRequestWithContext(ctx, "GET", on.p.HTTPURL+"/.well-known/jwks.json", nil)
	if err != nil {
		c.t.Fatal("step 1: cannot build the JWKS request")
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("step 1: no JWKS response from %s", on.name)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		c.t.Fatalf("step 1: JWKS from %s returned %d", on.name, res.StatusCode)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || json.Unmarshal(raw, &set) != nil {
		c.t.Fatalf("step 1: the JWKS from %s is not valid JSON", on.name)
	}
	for _, k := range set.Keys {
		if k["kty"] == "RSA" {
			return set
		}
	}
	c.t.Fatalf("step 1: the JWKS from %s has no RSA key", on.name)
	return nil
}

// sessionID reads the "sid" claim of an access token without verifying it.
func (c *apiClient) sessionID(access string) string {
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct{ Sid string }
	if json.Unmarshal(raw, &struct {
		Sid *string `json:"sid"`
	}{Sid: &claims.Sid}) != nil {
		return ""
	}
	return claims.Sid
}
