package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/server"
)

const testAdminKey = "integration-admin-key-0123456789abcdef"

type instance struct {
	t      *testing.T
	base   string
	cancel context.CancelFunc
	done   chan error
	logs   *syncBuffer
	log    *slog.Logger // writes to logs, as the server does
}

// syncBuffer collects the server's log. It is deliberately not readable as
// text: logs can contain working tokens (the log mailer), so tests may only
// ask whether a string appears.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) contains(s string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Contains(b.buf.String(), s)
}

// logged reports whether the server's log contains s. It never exposes the log.
func (in *instance) logged(s string) bool { return in.logs.contains(s) }

// start boots the real server (config -> store -> migrations -> HTTP) on a free
// port. Its settings stay in the environment until the test ends.
func start(t *testing.T, dir string, env map[string]string, exts ...server.Extension) *instance {
	t.Helper()
	vars := settings(t, dir, env)
	for k, v := range vars {
		t.Setenv(k, v)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return startWith(t, cfg, exts...)
}

// startParallel is start for a parallel test, which may not change the
// environment.
func startParallel(t *testing.T, dir string, env map[string]string, exts ...server.Extension) *instance {
	t.Helper()
	vars := settings(t, dir, env)
	cfg, err := config.LoadFrom(func(key string) string { return vars[key] })
	if err != nil {
		t.Fatal(err)
	}
	return startWith(t, cfg, exts...)
}

// settings are those of a test server on a free port, with env in place of the
// defaults.
func settings(t *testing.T, dir string, env map[string]string) map[string]string {
	t.Helper()
	vars := map[string]string{
		"CHABI_HTTP_ADDR": freeAddr(t), "CHABI_ISSUER": "https://id.chabi.test", "CHABI_ADMIN_KEY": testAdminKey,
		"CHABI_DB_DRIVER": "sqlite", "CHABI_DB_DSN": "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR": filepath.Join(dir, "keys"), "CHABI_RSA_BITS": "2048", "CHABI_PBKDF2_ITERATIONS": "100000",
		"CHABI_SHUTDOWN_TIMEOUT": "5s",
	}
	maps.Copy(vars, env)
	return vars
}

// startWith runs the server and waits until it is ready.
func startWith(t *testing.T, cfg *config.Config, exts ...server.Extension) *instance {
	t.Helper()
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	in := &instance{t: t, base: "http://" + cfg.HTTPAddr, cancel: cancel, done: make(chan error, 1), logs: logs,
		log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: level}))}
	go func() {
		in.done <- server.Run(ctx, cfg, "test", in.log, exts...)
	}()
	// One deadline covers every probe and every pause. It is not the server's
	// context: the server keeps running after start returns.
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelProbe()
	probe := &http.Client{}
	for {
		reqCtx, cancelReq := context.WithTimeout(probeCtx, 2*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, in.base+"/readyz", nil)
		if err != nil {
			cancelReq()
			t.Fatal(err)
		}
		res, err := probe.Do(req)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 && probeCtx.Err() == nil {
				cancelReq()
				return in
			}
		}
		cancelReq()
		select {
		case err := <-in.done:
			t.Fatalf("server exited during startup: %v", err)
		case <-probeCtx.Done():
			t.Fatal("server did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (in *instance) stop() {
	in.t.Helper()
	// The client may hold a connection it dialed but never used (net/http
	// parks one when an idle connection frees up mid-dial). The server's
	// graceful shutdown waits up to five seconds for such a connection to
	// send a request, which is as long as the test's shutdown timeout, so
	// close the client's idle connections first, as a client exiting would.
	http.DefaultClient.CloseIdleConnections()
	in.cancel()
	select {
	case err := <-in.done:
		if err != nil {
			in.t.Fatalf("shutdown returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		in.t.Fatal("server did not shut down")
	}
}

// call returns the status and the response's data.
func (in *instance) call(method, path, auth string, body any) (int, map[string]any) {
	in.t.Helper()
	status, out := in.callRaw(method, path, auth, body)
	data, _ := out["data"].(map[string]any)
	return status, data
}

// callRaw returns the status and the whole response body.
func (in *instance) callRaw(method, path, auth string, body any) (int, map[string]any) {
	in.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, in.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id, secret, ok := strings.Cut(auth, ":"); ok {
		req.SetBasicAuth(id, secret)
	} else if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		in.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// TestServerLifecycle runs the real process wiring against SQLite, restarts
// it, and checks that data, sessions and signing keys all survive.
func TestServerLifecycle(t *testing.T) {
	dir := t.TempDir()
	in := start(t, dir, nil)

	status, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	if status != 201 {
		t.Fatalf("create tenant: %d", status)
	}
	tid := tenant["id"].(string)
	_, app := in.call("POST", "/api/v1/tenants/"+tid+"/applications", testAdminKey, map[string]any{"name": "web"})
	client := fmt.Sprint(app["client_id"], ":", app["client_secret"])
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	if status, _ := in.call("POST", "/api/v1/auth/register", client, creds); status != 201 {
		t.Fatalf("register: %d", status)
	}
	status, login := in.call("POST", "/api/v1/auth/login", client, creds)
	if status != 200 {
		t.Fatalf("login: %d", status)
	}
	access, refresh := login["access_token"].(string), login["refresh_token"].(string)

	if info, err := os.Stat(filepath.Join(dir, "chabi.db")); err != nil || info.Size() == 0 {
		t.Fatalf("database file not created: %v", err)
	}
	keys, _ := filepath.Glob(filepath.Join(dir, "keys", "*.pem"))
	if len(keys) != 1 {
		t.Fatalf("expected one generated signing key, found %d", len(keys))
	}
	in.stop()

	// Second boot: same database and keys, no admin key, schema already current.
	in = start(t, dir, map[string]string{"CHABI_ADMIN_KEY": ""})
	defer in.stop()
	if again, _ := filepath.Glob(filepath.Join(dir, "keys", "*.pem")); len(again) != 1 {
		t.Fatal("a second signing key was generated on restart")
	}
	if status, me := in.call("GET", "/api/v1/users/me", access, nil); status != 200 || me["email"] != "ada@example.com" {
		t.Fatalf("access token issued before the restart was rejected after it: %d %v", status, me)
	}
	if status, _ := in.call("POST", "/api/v1/auth/refresh", client, map[string]any{"refresh_token": refresh}); status != 200 {
		t.Fatalf("session did not survive the restart: %d", status)
	}
	if status, _ := in.call("POST", "/api/v1/auth/refresh", client, map[string]any{"refresh_token": refresh}); status != 401 {
		t.Fatalf("refresh token reuse not detected on SQLite: %d", status)
	}
	if status, _ := in.call("GET", "/api/v1/tenants", testAdminKey, nil); status != 401 {
		t.Fatalf("root API reachable without a configured admin key: %d", status)
	}
}

func TestCLI(t *testing.T) {
	run := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := server.Main(args, "1.2.3", &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := run("version"); code != 0 || strings.TrimSpace(out) != "1.2.3" {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, out := run("help"); code != 0 || !strings.Contains(out, "migrate") {
		t.Fatalf("help: %d %q", code, out)
	}
	if code, _ := run("frobnicate"); code != 2 {
		t.Fatalf("unknown command exit code %d", code)
	}
	t.Setenv("CHABI_ADMIN_KEY", "short")
	if code, out := run("serve"); code != 2 || !strings.Contains(out, "CHABI_ADMIN_KEY") {
		t.Fatalf("invalid configuration: %d %q", code, out)
	}
	t.Setenv("CHABI_ADMIN_KEY", "")

	dir := t.TempDir()
	t.Setenv("CHABI_DB_DSN", "file:"+filepath.Join(dir, "cli.db"))
	t.Setenv("CHABI_KEYS_DIR", filepath.Join(dir, "keys"))
	t.Setenv("CHABI_RSA_BITS", "2048")
	if code, out := run("migrate"); code != 0 || !strings.Contains(out, "0001_init") {
		t.Fatalf("migrate: %d %q", code, out)
	}
	if code, out := run("migrate"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("second migrate: %d %q", code, out)
	}
	if code, out := run("keygen"); code != 0 || !strings.Contains(out, "kid") {
		t.Fatalf("keygen: %d %q", code, out)
	}
	if code, _ := run("healthcheck", "-url", "http://127.0.0.1:1/readyz"); code != 1 {
		t.Fatalf("healthcheck against a dead port returned %d", code)
	}
}
