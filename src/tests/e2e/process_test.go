package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// chabiBinary is the server built once by TestMain.
var chabiBinary string

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	dir, err := os.MkdirTemp("", "chabi-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot create a build directory:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	chabiBinary = filepath.Join(dir, "chabi")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-X main.version=e2e", "-o", chabiBinary, ".")
	build.Dir = filepath.Join("..", "..", "cmd", "chabi")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building cmd/chabi failed: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

// process is a running CHABI server.
type process struct {
	HTTPURL, GRPCAddr, AdminKey string
	// logs is the server's output. It holds live tokens: never show it as it is.
	logs *logBuffer
	// secrets are values that a failed test must remove before it shows logs,
	// besides AdminKey and what redact knows by its form.
	secrets []string
}

// hide adds values, such as a password that the test made up, to those that are
// removed from the log before it is shown.
func (p *process) hide(values ...string) { p.secrets = append(p.secrets, values...) }

// logBuffer collects the server's output while the server is still writing.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The server's log mailer writes working verification and reset tokens to the
// log, so a log is never shown as it is. CHABI's opaque tokens are a prefix
// and 256 bits of URL-safe base64: chr_ (refresh token), chv_ (email
// verification), chp_ (password reset), chc_ (authorization code), chs_
// (client secret), chso_ (shared sign-in), chd_ (device), chl_ (OPAQUE login),
// chx_ and chn_ (social sign-in state and nonce), chi_ (invitation), wch_ (security key challenge),
// pch_ (passkey challenge), and wrg_ and prg_ (security key and passkey
// registration); wal_ is a security key sign-in in the service's tests. Access
// and ID tokens are JWTs. A password has no form to find it by: a test whose
// requests could be logged names it with hide.
var (
	opaqueToken = regexp.MustCompile(`(?:ch(?:so|[rvpcsdlxni])|[pw]ch|[pw]rg|wal)_[A-Za-z0-9_-]+`)
	jwtToken    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
)

// redact hides every secret value and every token in a server log.
func redact(log string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			log = strings.ReplaceAll(log, s, "[redacted]")
		}
	}
	log = opaqueToken.ReplaceAllString(log, "[redacted token]")
	return jwtToken.ReplaceAllString(log, "[redacted jwt]")
}

// failureLog is the text shown for a server's log after a failed test. A
// server that cannot reach its database logs the error as the driver words it,
// for example with the database user, name, host and port, and no redaction can
// find those parts reliably. So a log is shown, with the secrets and tokens
// removed, only for the drivers that make no database connection. Any other
// log is withheld.
func failureLog(driver, log string, secrets ...string) string {
	if driver != "sqlite" && driver != "memory" {
		return "server log withheld: it may contain database connection details"
	}
	return "server log (tokens and known secrets removed):\n" + redact(log, secrets...)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	return freeAddrs(t, 1)[0]
}

// freeAddrs returns n free addresses. Every listener stays open until all the
// addresses are chosen, so no two are the same.
func freeAddrs(t *testing.T, n int) []string {
	t.Helper()
	addrs := make([]string, n)
	for i := range addrs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("cannot find a free port: %v", err)
		}
		defer ln.Close()
		addrs[i] = ln.Addr().String()
	}
	return addrs
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("no randomness: %v", err)
	}
	return hex.EncodeToString(b)
}

// startProcess starts the server with SQLite storage, signing keys in a
// temporary directory and its own ports, then waits until it is ready. Values
// in env override the defaults. The process is stopped when the test ends,
// whether or not it started. If the test failed, the server's redacted log is
// shown, or, for a postgres server, only a note that the log is withheld.
func startProcess(t *testing.T, env map[string]string) *process {
	t.Helper()
	dir := t.TempDir()
	addrs := freeAddrs(t, 2)
	vars := map[string]string{
		"CHABI_HTTP_ADDR":             addrs[0],
		"CHABI_GRPC_ADDR":             addrs[1],
		"CHABI_DB_DRIVER":             "sqlite",
		"CHABI_DB_DSN":                "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR":              filepath.Join(dir, "keys"),
		"CHABI_ADMIN_KEY":             randomHex(t, 24),
		"CHABI_RSA_BITS":              "2048",
		"CHABI_PBKDF2_ITERATIONS":     "100000",
		"CHABI_RATE_LIMIT_PER_MINUTE": "100000",
		"CHABI_RATE_LIMIT_BURST":      "10000",
		"CHABI_SHUTDOWN_TIMEOUT":      "5s",
	}
	vars["CHABI_ISSUER"] = "http://" + vars["CHABI_HTTP_ADDR"]
	for k, v := range env {
		vars[k] = v
	}
	p := &process{AdminKey: vars["CHABI_ADMIN_KEY"], GRPCAddr: vars["CHABI_GRPC_ADDR"]}
	p.HTTPURL = "http://" + vars["CHABI_HTTP_ADDR"]

	cmd := exec.Command(chabiBinary, "serve")
	cmd.Dir = dir
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "CHABI_") && !strings.HasPrefix(kv, "KEYORA_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	for k, v := range vars {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	logs := &logBuffer{}
	p.logs = logs
	cmd.Stdout, cmd.Stderr = logs, logs

	exited := make(chan struct{})
	started := false
	t.Cleanup(func() {
		if started {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-exited:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-exited
			}
		}
		if t.Failed() {
			t.Log(failureLog(vars["CHABI_DB_DRIVER"], logs.String(), append([]string{p.AdminKey}, p.secrets...)...))
		}
	})
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start the server: %v", err)
	}
	started = true
	go func() { _ = cmd.Wait(); close(exited) }()

	if err := waitReady(p, vars["CHABI_GRPC_ADDR"] != "", exited); err != nil {
		t.Fatalf("the server did not become ready: %v", err)
	}
	return p
}

// waitReady waits up to 15 seconds for /readyz and, when gRPC is on, for the
// gRPC health check. It does not read the issuer or any transport setting.
func waitReady(p *process, grpcOn bool, exited <-chan struct{}) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	var conn *grpc.ClientConn
	if grpcOn {
		var err error
		if conn, err = grpc.NewClient(p.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy()); err != nil {
			return fmt.Errorf("cannot dial gRPC: %w", err)
		}
		defer conn.Close()
	}
	deadline := time.Now().Add(15 * time.Second)
	last := "no attempt made"
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return fmt.Errorf("the process exited during startup")
		default:
		}
		last = probe(client, conn, p)
		if last == "" {
			return nil
		}
		select {
		case <-exited:
			return fmt.Errorf("the process exited during startup")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("not ready after 15s: %s", last)
}

// probe returns "" when both checks pass, else what failed.
func probe(client *http.Client, conn *grpc.ClientConn, p *process) string {
	res, err := client.Get(p.HTTPURL + "/readyz")
	if err != nil {
		return "/readyz unreachable"
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Sprintf("/readyz status %d", res.StatusCode)
	}
	if conn == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return "gRPC health check failed"
	}
	if h.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		return "gRPC health status " + h.GetStatus().String()
	}
	return ""
}

func TestRedact(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln"
	log := `{"msg":"Confirm:\n\nchv_AbC-12_x\n","k":"adminkey123","r":"chr_Zz09-_","p":"chp_q","c":"chc_q","s":"chs_q","sso":"chso_q-1_Z","d":"chd_q","l":"chl_q","x":"chx_q","n":"chn_q-1","pk":"pch_q_2","wk":"wch_q-3","pr":"prg_q-4","wr":"wrg_q_5","wa":"wal_q-6","i":"chi_q-7","jwt":"` + jwt + `"}`
	got := redact(log, "adminkey123", "")
	for _, secret := range []string{"chv_", "adminkey123", "chr_", "chp_", "chc_", "chs_", "chso_", "chd_", "chl_", "chx_", "chn_", "pch_", "wch_", "prg_", "wrg_", "wal_", "chi_", "q-1", "q_2", "q-3", "q-4", "q_5", "q-6", "q-7", "eyJ"} {
		if strings.Contains(got, secret) {
			t.Errorf("redacted log still contains %q", secret)
		}
	}
	if !strings.Contains(got, `"msg"`) {
		t.Error("redaction removed more than the secrets")
	}
}

func TestFailureLog(t *testing.T) {
	// Dummy connection details, as pgx would put them in an error.
	log := `{"msg":"connect to database: failed to connect to 'host=db.dummy.invalid user=dummyuser database=dummydb' port 6543","k":"adminkey123","r":"chr_Zz09-_"}`
	dummies := []string{"db.dummy.invalid", "dummyuser", "dummydb", "6543", "adminkey123", "chr_"}

	for _, driver := range []string{"postgres", "mysql", "mongodb", "added-later"} {
		got := failureLog(driver, log, "adminkey123")
		for _, d := range dummies {
			if strings.Contains(got, d) {
				t.Errorf("the log shown for %s contains %q", driver, d)
			}
		}
		if !strings.Contains(got, "withheld") {
			t.Errorf("the %s log is not reported as withheld", driver)
		}
	}

	got := failureLog("sqlite", log, "adminkey123")
	for _, secret := range []string{"adminkey123", "chr_"} {
		if strings.Contains(got, secret) {
			t.Errorf("the log shown for sqlite contains %q", secret)
		}
	}
	if !strings.Contains(got, "failed to connect") || strings.Contains(got, "withheld") {
		t.Error("the sqlite log is not shown")
	}
}

// TestStartProcessOverrides checks that env overrides reach the server and
// that readiness does not depend on the issuer or on GraphQL.
func TestStartProcessOverrides(t *testing.T) {
	key := strings.Repeat("k", 40)
	p := startProcess(t, map[string]string{
		"CHABI_ADMIN_KEY":       key,
		"CHABI_ISSUER":          "https://id.example.test",
		"CHABI_GRAPHQL_ENABLED": "false",
	})
	if p.AdminKey != key {
		t.Fatal("the process does not report the overriding admin key")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	status := func(method, path, bearer string) int {
		req, err := http.NewRequest(method, p.HTTPURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := status("GET", "/api/v1/tenants", key); got != http.StatusOK {
		t.Errorf("the overriding admin key is refused: status %d", got)
	}
	if got := status("POST", "/graphql", ""); got != http.StatusNotFound {
		t.Errorf("GraphQL is still served: status %d", got)
	}
}
