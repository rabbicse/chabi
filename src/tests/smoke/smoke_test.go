package smoke

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

const (
	testIssuer = "https://issuer.test"
	marker     = "SECRET-MARKER"
)

// request is what a fake server saw.
type request struct {
	Method, Path string
	HasAuth      bool
	Body         string
	Auth         string // the Authorization header, as received
}

// fake is a CHABI look-alike. Overrides replace a route, keyed "METHOD path".
type fake struct {
	*httptest.Server
	mu   sync.Mutex
	seen []request
}

func (f *fake) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.seen...)
}

func writeBody(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func healthyRoutes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"GET /readyz": func(w http.ResponseWriter, _ *http.Request) {
			writeBody(w, 200, `{"status":"ok","database":"up","version":"v1"}`)
		},
		"GET /.well-known/openid-configuration": func(w http.ResponseWriter, _ *http.Request) {
			writeBody(w, 200, `{"issuer":"`+testIssuer+`","jwks_uri":"`+testIssuer+`/.well-known/jwks.json"}`)
		},
		"GET /.well-known/jwks.json": func(w http.ResponseWriter, _ *http.Request) {
			writeBody(w, 200, `{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"AQAB","e":"AQAB"}]}`)
		},
		"GET /api/v1/users/me": func(w http.ResponseWriter, _ *http.Request) {
			writeBody(w, 401, `{"error":{"code":"unauthenticated","message":"missing credentials"},"meta":{"request_id":"r1"}}`)
		},
		"POST /graphql": func(w http.ResponseWriter, _ *http.Request) {
			writeBody(w, 200, `{"data":{"__typename":"Query"}}`)
		},
	}
}

func newFake(t *testing.T, overrides map[string]http.HandlerFunc) *fake {
	t.Helper()
	return startFake(t, overrides, httptest.NewServer)
}

// newTLSFake is a fake served over HTTPS with a certificate nobody trusts.
func newTLSFake(t *testing.T) *fake {
	t.Helper()
	return startFake(t, nil, httptest.NewTLSServer)
}

func startFake(t *testing.T, overrides map[string]http.HandlerFunc, start func(http.Handler) *httptest.Server) *fake {
	t.Helper()
	routes := healthyRoutes()
	for k, v := range overrides {
		routes[k] = v
	}
	f := &fake{}
	f.Server = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		r.Body = io.NopCloser(bytes.NewReader(body)) // so a route can read it again
		f.mu.Lock()
		f.seen = append(f.seen, request{r.Method, r.URL.Path, r.Header.Get("Authorization") != "", string(body), r.Header.Get("Authorization")})
		f.mu.Unlock()
		if h, ok := routes[r.Method+" "+r.URL.Path]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

// serveGRPC serves the health service on a loopback port until the test ends.
func serveGRPC(t *testing.T, h healthpb.HealthServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healthpb.RegisterHealthServer(srv, h)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr().String()
}

func servingGRPC(t *testing.T) string {
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	return serveGRPC(t, hs)
}

// failingHealth answers every check with an error that carries server text.
type failingHealth struct {
	healthpb.UnimplementedHealthServer
}

func (failingHealth) Check(context.Context, *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	return nil, status.Error(codes.Internal, marker)
}

// closedAddr is a loopback address nobody listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// silentListener accepts connections and never answers.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	return ln.Addr().String()
}

func baseOptions(url string) Options {
	return Options{HTTPURL: url, Version: "v1", Issuer: testIssuer, Timeout: 10 * time.Second}
}

func TestValidate(t *testing.T) {
	opts := func(url string, mod func(*Options)) Options {
		o := baseOptions(url)
		if mod != nil {
			mod(&o)
		}
		return o
	}
	insecure := func(o *Options) { o.AllowInsecure = true }
	disposable := func(o *Options) { o.Disposable, o.AdminKey = true, "dummy-admin-key" }
	disposableInsecure := func(o *Options) { disposable(o); o.AllowInsecure = true }
	withGRPC := func(addr string) func(*Options) {
		return func(o *Options) { disposable(o); o.GRPC, o.GRPCAddr = true, addr }
	}
	tests := []struct {
		name string
		o    Options
		ok   bool
	}{
		{"https remote", opts("https://id.example.com", nil), true},
		{"ipv4 loopback", opts("http://127.0.0.1:8080", nil), true},
		{"ipv6 loopback", opts("http://[::1]:8080", nil), true},
		{"localhost", opts("http://localhost:8080", nil), true},
		{"http remote", opts("http://id.example.com", nil), false},
		{"http remote allowed", opts("http://id.example.com", insecure), true},
		{"userinfo", opts("https://user:pass@id.example.com", nil), false},
		{"userinfo user only", opts("https://user@id.example.com", nil), false},
		{"ftp", opts("ftp://127.0.0.1", nil), false},
		{"no host", opts("http://", nil), false},
		{"query", opts("https://id.example.com/?a=b", nil), false},
		{"fragment", opts("https://id.example.com/#a", nil), false},
		{"disposable local", opts("http://127.0.0.1:8080", disposable), true},
		{"disposable no key", opts("http://127.0.0.1:8080", func(o *Options) { o.Disposable = true }), false},
		{"disposable remote https", opts("https://id.example.com", disposable), false},
		{"disposable remote https insecure", opts("https://id.example.com", disposableInsecure), false},
		{"disposable localhost lookalike", opts("http://localhost.example.com", disposable), false},
		{"disposable localhost lookalike insecure", opts("http://localhost.example.com", disposableInsecure), false},
		{"disposable userinfo trick", opts("http://127.0.0.1@evil.test", disposable), false},
		{"disposable userinfo trick insecure", opts("http://127.0.0.1@evil.test", disposableInsecure), false},
		{"disposable unspecified", opts("http://0.0.0.0:8080", disposable), false},
		{"disposable unspecified insecure", opts("http://0.0.0.0:8080", disposableInsecure), false},
		// Over https, the plain HTTP rule cannot be what refuses it.
		{"disposable uppercase localhost", opts("https://LOCALHOST:8080", disposable), false},
		{"disposable remote grpc", opts("http://127.0.0.1:8080", withGRPC("id.example.com:9090")), false},
		{"disposable local grpc", opts("http://127.0.0.1:8080", withGRPC("127.0.0.1:9090")), true},
		{"disposable localhost grpc", opts("http://127.0.0.1:8080", withGRPC("localhost:9090")), true},
		{"missing url", opts("", nil), false},
		{"missing version", opts("https://id.example.com", func(o *Options) { o.Version = "" }), false},
		{"missing issuer", opts("https://id.example.com", func(o *Options) { o.Issuer = "" }), false},
		{"zero timeout", opts("https://id.example.com", func(o *Options) { o.Timeout = 0 }), false},
		{"negative timeout", opts("https://id.example.com", func(o *Options) { o.Timeout = -time.Second }), false},
		{"grpc without address", opts("https://id.example.com", func(o *Options) { o.GRPC = true }), false},
		{"grpc with address", opts("https://id.example.com", func(o *Options) { o.GRPC, o.GRPCAddr = true, "id.example.com:9090" }), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.o.Validate()
			if tc.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted, want refused")
			}
			if err != nil && (strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "dummy-admin-key")) {
				t.Fatalf("the error repeats a secret: %v", err)
			}
		})
	}
}

func TestRunIsReadOnly(t *testing.T) {
	f := newFake(t, nil)
	o := baseOptions(f.URL)
	o.GraphQL, o.GRPC, o.GRPCAddr = true, true, servingGRPC(t)
	o.AdminKey = "dummy-admin-key"
	var out bytes.Buffer
	if err := Run(context.Background(), o, &out); err != nil {
		t.Fatalf("a healthy server failed: %v", err)
	}
	for _, check := range []string{"ok readyz", "ok discovery", "ok jwks", "ok rest", "ok graphql", "ok grpc"} {
		if !strings.Contains(out.String(), check) {
			t.Errorf("output lacks %q:\n%s", check, out.String())
		}
	}
	posts := 0
	for _, r := range f.requests() {
		if r.HasAuth {
			t.Errorf("%s %s carried an Authorization header", r.Method, r.Path)
		}
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			posts++
			if r.Path != "/graphql" || !strings.Contains(r.Body, "{ __typename }") || strings.Contains(r.Body, "mutation") {
				t.Errorf("unexpected POST %s with body %q", r.Path, r.Body)
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.Path)
		}
	}
	if posts != 1 {
		t.Errorf("%d POST requests, want 1", posts)
	}
	if strings.Contains(out.String(), "dummy-admin-key") {
		t.Error("the output shows the admin key")
	}
}

func TestRunReportsFailures(t *testing.T) {
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { writeBody(w, status, body) }
	}
	tests := []struct {
		name      string
		overrides map[string]http.HandlerFunc
		mod       func(t *testing.T, f *fake, o *Options)
		want      string
	}{
		{"unavailable server", nil, func(_ *testing.T, f *fake, _ *Options) { f.Close() }, "readyz: unreachable"},
		{"readiness 503", map[string]http.HandlerFunc{"GET /readyz": reply(503, `{"status":"unavailable"}`)}, nil, "readyz: status 503"},
		{"readiness 200 with only the status wrong", map[string]http.HandlerFunc{"GET /readyz": reply(200,
			`{"status":"unavailable","database":"up","version":"v1"}`)}, nil, "readyz: the server is not ok"},
		{"wrong version", nil, func(_ *testing.T, _ *fake, o *Options) { o.Version = "other" }, "readyz: unexpected version"},
		{"wrong issuer", nil, func(_ *testing.T, _ *fake, o *Options) { o.Issuer = "https://wrong.test" }, "discovery: unexpected issuer"},
		{"wrong jwks_uri", map[string]http.HandlerFunc{"GET /.well-known/openid-configuration": reply(200,
			`{"issuer":"`+testIssuer+`","jwks_uri":"https://elsewhere.test/jwks.json"}`)}, nil, "discovery: unexpected jwks_uri"},
		{"empty JWKS", map[string]http.HandlerFunc{"GET /.well-known/jwks.json": reply(200, `{"keys":[]}`)}, nil, "jwks: no usable RSA key"},
		{"JWKS key without kid", map[string]http.HandlerFunc{"GET /.well-known/jwks.json": reply(200,
			`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`)}, nil, "jwks: no usable RSA key"},
		{"REST 404", map[string]http.HandlerFunc{"GET /api/v1/users/me": reply(404, `{}`)}, nil, "rest: status 404"},
		{"REST not CHABI format", map[string]http.HandlerFunc{"GET /api/v1/users/me": reply(401, `{"error":{"code":"","message":""}}`)}, nil, "rest: unexpected error format"},
		{"REST 401 with another code", map[string]http.HandlerFunc{"GET /api/v1/users/me": reply(401,
			`{"error":{"code":"unauthorized","message":"missing credentials"},"meta":{"request_id":"r1"}}`)}, nil, "rest: unexpected error code"},
		{"GraphQL 404", map[string]http.HandlerFunc{"POST /graphql": reply(404, `{}`)}, nil, "graphql: status 404"},
		{"GraphQL errors", map[string]http.HandlerFunc{"POST /graphql": reply(200,
			`{"data":{"__typename":"Query"},"errors":[{"message":"boom"}]}`)}, nil, "graphql: the response has errors"},
		{"GraphQL wrong type", map[string]http.HandlerFunc{"POST /graphql": reply(200, `{"data":{"__typename":"Other"}}`)}, nil, "graphql: unexpected __typename"},
		{"gRPC unavailable", nil, func(t *testing.T, _ *fake, o *Options) { o.GRPC, o.GRPCAddr = true, closedAddr(t) }, "grpc: health check failed with code Unavailable"},
		{"gRPC not serving", nil, func(t *testing.T, _ *fake, o *Options) {
			hs := health.NewServer()
			hs.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
			o.GRPC, o.GRPCAddr = true, serveGRPC(t, hs)
		}, "grpc: status NOT_SERVING"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.overrides)
			o := baseOptions(f.URL)
			o.GraphQL = true
			if tc.mod != nil {
				tc.mod(t, f, &o)
			}
			var out bytes.Buffer
			err := Run(context.Background(), o, &out)
			if err == nil {
				t.Fatal("Run succeeded")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestRunHonoursTimeout(t *testing.T) {
	release := make(chan struct{})
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	slowBody := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	tests := []struct {
		name string
		o    func(t *testing.T) Options
	}{
		{"no response", func(t *testing.T) Options {
			f := newFake(t, map[string]http.HandlerFunc{"GET /readyz": hang})
			return baseOptions(f.URL)
		}},
		{"endless body", func(t *testing.T) Options {
			f := newFake(t, map[string]http.HandlerFunc{"GET /readyz": slowBody})
			return baseOptions(f.URL)
		}},
		{"silent listener", func(t *testing.T) Options { return baseOptions("http://" + silentListener(t)) }},
		{"silent gRPC", func(t *testing.T) Options {
			o := baseOptions(newFake(t, nil).URL)
			o.GRPC, o.GRPCAddr = true, silentListener(t)
			return o
		}},
	}
	t.Cleanup(func() { close(release) })
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.o(t)
			o.Timeout = 200 * time.Millisecond
			start := time.Now()
			err := Run(context.Background(), o, io.Discard)
			if err == nil {
				t.Fatal("Run succeeded against a server that never answers")
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("Run took %v with a 200ms timeout", d)
			}
		})
	}
}

func TestRunRefusesRedirects(t *testing.T) {
	other := newFake(t, nil)
	redirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}
	first := newFake(t, map[string]http.HandlerFunc{"GET /readyz": redirect})
	o := baseOptions(first.URL)
	o.AdminKey = "dummy-admin-key"
	err := Run(context.Background(), o, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "readyz: status 307") {
		t.Fatalf("got %v, want a readyz failure with status 307", err)
	}
	if n := len(other.requests()); n != 0 {
		t.Fatalf("the redirect target received %d requests", n)
	}
}

func TestRunHidesServerText(t *testing.T) {
	leak := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { writeBody(w, status, body) }
	}
	tests := []struct {
		name      string
		overrides map[string]http.HandlerFunc
		mod       func(t *testing.T, o *Options)
	}{
		{"readiness body", map[string]http.HandlerFunc{"GET /readyz": leak(503, marker)}, nil},
		{"readiness json", map[string]http.HandlerFunc{"GET /readyz": leak(200, `{"status":"`+marker+`","version":"`+marker+`"}`)}, nil},
		{"readiness not json", map[string]http.HandlerFunc{"GET /readyz": leak(200, marker)}, nil},
		{"discovery issuer", map[string]http.HandlerFunc{"GET /.well-known/openid-configuration": leak(200, `{"issuer":"`+marker+`","jwks_uri":"`+marker+`"}`)}, nil},
		{"jwks", map[string]http.HandlerFunc{"GET /.well-known/jwks.json": leak(200, `{"keys":[{"kty":"`+marker+`"}]}`)}, nil},
		{"rest", map[string]http.HandlerFunc{"GET /api/v1/users/me": leak(500, marker)}, nil},
		{"rest error body", map[string]http.HandlerFunc{"GET /api/v1/users/me": leak(401, `{"error":{"code":"`+marker+`"}}`)}, nil},
		{"graphql errors", map[string]http.HandlerFunc{"POST /graphql": leak(200, `{"errors":[{"message":"`+marker+`"}]}`)}, nil},
		{"graphql body", map[string]http.HandlerFunc{"POST /graphql": leak(500, marker)}, nil},
		{"grpc status message", nil, func(t *testing.T, o *Options) {
			o.GRPC, o.GRPCAddr = true, serveGRPC(t, failingHealth{})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.overrides)
			o := baseOptions(f.URL)
			o.GraphQL, o.AdminKey = true, "dummy-admin-key"
			if tc.mod != nil {
				tc.mod(t, &o)
			}
			var out bytes.Buffer
			err := Run(context.Background(), o, &out)
			if err == nil {
				t.Fatal("Run succeeded")
			}
			for _, text := range []string{out.String(), err.Error()} {
				if strings.Contains(text, marker) || strings.Contains(text, "dummy-admin-key") {
					t.Fatalf("server text or a secret reached the output: %q", text)
				}
			}
		})
	}

	t.Run("transport error", func(t *testing.T) {
		o := baseOptions("http://" + closedAddr(t) + "/" + marker)
		err := Run(context.Background(), o, io.Discard)
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Fatalf("got %v, want an error without the URL", err)
		}
	})
}

func TestIsLocalHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true, "127.5.5.5": true,
		"LOCALHOST": false, "localhost.": false, "localhost.example.com": false,
		"0.0.0.0": false, "::": false, "10.0.0.1": false, "id.example.com": false, "": false,
	} {
		if got := isLocalHost(host); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}
