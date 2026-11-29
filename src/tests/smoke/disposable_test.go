package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/tests/journey"
)

// dummyKey stands for the admin key. Every test must prove that a server was
// sent it, and that it came back to nobody.
const dummyKey = "dummy-admin-key-for-tests"

func disposableOptions(url string) Options {
	o := baseOptions(url)
	o.Disposable, o.AdminKey = true, dummyKey
	return o
}

// recordingGRPC is a gRPC server on loopback. It answers health checks (as
// serving or, when unhealthy is set, with an error), records the metadata and
// method of every call, and answers every other call with reply.
type recordingGRPC struct {
	healthpb.UnimplementedHealthServer
	unhealthy bool
	reply     func(method, auth string) error
	Addr      string

	mu      sync.Mutex
	methods []string
	md      []metadata.MD
}

func serveRecordingGRPC(t *testing.T, unhealthy bool, reply func(method, auth string) error) *recordingGRPC {
	t.Helper()
	g := &recordingGRPC{unhealthy: unhealthy, reply: reply}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		auth := g.record(stream.Context(), method)
		if g.reply == nil {
			return status.Error(codes.Internal, "no reply")
		}
		return g.reply(method, auth)
	}))
	healthpb.RegisterHealthServer(srv, g)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	g.Addr = ln.Addr().String()
	return g
}

func (g *recordingGRPC) record(ctx context.Context, method string) (auth string) {
	md, _ := metadata.FromIncomingContext(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.methods = append(g.methods, method)
	g.md = append(g.md, md)
	if v := md.Get("authorization"); len(v) > 0 {
		auth = v[0]
	}
	return auth
}

func (g *recordingGRPC) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	g.record(ctx, "health")
	if g.unhealthy {
		return nil, status.Error(codes.Internal, "unhealthy")
	}
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

func (g *recordingGRPC) calls() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.methods)
}

// carriedKey reports whether any call carried the dummy key in any metadata.
func (g *recordingGRPC) carriedKey() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, md := range g.md {
		for _, vs := range md {
			for _, v := range vs {
				if strings.Contains(v, dummyKey) {
					return true
				}
			}
		}
	}
	return false
}

func (g *recordingGRPC) hasAuthorization() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, md := range g.md {
		if len(md.Get("authorization")) > 0 {
			return true
		}
	}
	return false
}

// requireNoKey fails if the dummy key is in the output, in the error or in
// anything the error wraps, and if the error wraps anything at all: the
// journey's own error must not be reachable.
func requireNoKey(t *testing.T, out string, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(out, dummyKey) {
		t.Errorf("the output shows the admin key:\n%s", out)
	}
	if u := errors.Unwrap(err); u != nil {
		t.Errorf("the error wraps another error: %q", u.Error())
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if strings.Contains(e.Error(), dummyKey) || strings.Contains(fmt.Sprintf("%#v %+v", e, e), dummyKey) {
			t.Errorf("an error shows the admin key: %q", e.Error())
		}
	}
}

// sawKey reports whether the fake received a request with the dummy key as a
// bearer credential on method and path.
func (f *fake) sawKey(method, path string) bool {
	for _, r := range f.requests() {
		if r.Method == method && r.Path == path && r.Auth == "Bearer "+dummyKey {
			return true
		}
	}
	return false
}

func (f *fake) anyAuth() bool {
	for _, r := range f.requests() {
		if r.HasAuth {
			return true
		}
	}
	return false
}

func (f *fake) posts() []string {
	var p []string
	for _, r := range f.requests() {
		if r.Method == http.MethodPost {
			p = append(p, r.Path)
		}
	}
	return p
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

const tenantsPath = "/api/v1/tenants"

func TestDisposableHidesSecrets(t *testing.T) {
	// REST, through Run.
	rest := map[string]http.HandlerFunc{
		"the key in error.code": func(w http.ResponseWriter, r *http.Request) {
			writeBody(w, 500, `{"error":{"code":`+jsonString(r.Header.Get("Authorization"))+`,"message":"failed"}}`)
		},
		"the key in error.message": func(w http.ResponseWriter, r *http.Request) {
			writeBody(w, 500, `{"error":{"code":"internal","message":`+jsonString(r.Header.Get("Authorization"))+`}}`)
		},
		"the key in a body that is not JSON": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(500)
			_, _ = io.WriteString(w, "failed: "+r.Header.Get("Authorization"))
		},
		"a malformed response that repeats the header": func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString(r.Header.Get("Authorization") + "\r\n\r\n")
			_ = buf.Flush()
		},
	}
	for name, h := range rest {
		t.Run("REST "+name, func(t *testing.T) {
			f := newFake(t, map[string]http.HandlerFunc{"POST " + tenantsPath: h})
			var out bytes.Buffer
			err := Run(context.Background(), disposableOptions(f.URL), &out)
			if !f.sawKey("POST", tenantsPath) {
				t.Fatalf("the server did not receive the key, so nothing was tested: %v", err)
			}
			requireNoKey(t, out.String(), err)
			if want := "journey:rest: failed at: admin creates tenant"; err.Error() != want {
				t.Errorf("error %q, want %q", err, want)
			}
			if !strings.Contains(out.String(), "ok rest\n") {
				t.Errorf("the read-only checks did not pass first:\n%s", out.String())
			}
		})
	}

	// GraphQL and gRPC run after the REST journey, so the shared step that
	// runs them is called directly.
	gql := map[string]http.HandlerFunc{
		"the key in the code and the message": func(w http.ResponseWriter, r *http.Request) {
			a := jsonString(r.Header.Get("Authorization"))
			writeBody(w, 200, `{"data":null,"errors":[{"message":`+a+`,"extensions":{"code":`+a+`}}]}`)
		},
		"the key in the code of a failing status": func(w http.ResponseWriter, r *http.Request) {
			writeBody(w, 500, `{"errors":[{"message":"failed","extensions":{"code":`+jsonString(r.Header.Get("Authorization"))+`}}]}`)
		},
		"a malformed response that repeats the header": func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString(r.Header.Get("Authorization") + "\r\n\r\n")
			_ = buf.Flush()
		},
	}
	for name, h := range gql {
		t.Run("GraphQL "+name, func(t *testing.T) {
			f := newFake(t, map[string]http.HandlerFunc{"POST /graphql": h})
			target, err := journeyTarget(strings.TrimRight(f.URL, "/"), NewHTTPClient(), disposableOptions(f.URL))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err = runJourney(ctx, "journey:graphql", journey.GraphQL, target)
			if !f.sawKey("POST", "/graphql") {
				t.Fatalf("the server did not receive the key, so nothing was tested: %v", err)
			}
			requireNoKey(t, "", err)
			if want := "journey:graphql: failed at: admin creates tenant"; err.Error() != want {
				t.Errorf("error %q, want %q", err, want)
			}
		})
	}

	grpcErrors := map[string]func(method, auth string) error{
		"the key in the status message": func(_, auth string) error {
			return status.Error(codes.Internal, auth)
		},
		"the key in the reason of an ErrorInfo": func(_, auth string) error {
			st, err := status.New(codes.PermissionDenied, auth).WithDetails(&errdetails.ErrorInfo{Domain: "chabi", Reason: auth})
			if err != nil {
				return err
			}
			return st.Err()
		},
	}
	for name, reply := range grpcErrors {
		t.Run("gRPC "+name, func(t *testing.T) {
			g := serveRecordingGRPC(t, false, reply)
			o := disposableOptions("http://127.0.0.1:1")
			o.GRPC, o.GRPCAddr = true, g.Addr
			target, err := journeyTarget("http://127.0.0.1:1", NewHTTPClient(), o)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err = runJourney(ctx, "journey:grpc", journey.GRPC, target)
			if !g.carriedKey() {
				t.Fatalf("the server did not receive the key, so nothing was tested: %v", err)
			}
			requireNoKey(t, "", err)
			if want := "journey:grpc: failed at: admin creates tenant"; err.Error() != want {
				t.Errorf("error %q, want %q", err, want)
			}
		})
	}
}

// An error that is not a journey step is reported with a fixed reason only. No
// server is involved: the journey function gets the key in its target and puts
// it in its error.
func TestRunJourneyHidesAPlainError(t *testing.T) {
	leak := func(_ context.Context, target journey.Target) error {
		return errors.New("plain error with " + target.AdminKey)
	}
	err := runJourney(context.Background(), "journey:rest", leak, journey.Target{AdminKey: dummyKey})
	requireNoKey(t, "", err)
	if want := "journey:rest: failed"; err.Error() != want {
		t.Errorf("error %q, want exactly %q", err, want)
	}
}

func TestDisposableStopsBeforeWriting(t *testing.T) {
	t.Run("wrong version", func(t *testing.T) {
		f := newFake(t, nil)
		g := serveRecordingGRPC(t, false, nil)
		o := disposableOptions(f.URL)
		o.Version, o.GraphQL, o.GRPC, o.GRPCAddr = "wrong", true, true, g.Addr
		var out bytes.Buffer
		err := Run(context.Background(), o, &out)
		if err == nil || err.Error() != "readyz: unexpected version" {
			t.Fatalf("got %v, want the version to be refused", err)
		}
		if len(f.requests()) == 0 {
			t.Fatal("the server was never reached, so nothing was tested")
		}
		if p := f.posts(); len(p) != 0 {
			t.Errorf("the server received POST requests: %v", p)
		}
		if f.anyAuth() || len(g.calls()) != 0 || g.carriedKey() {
			t.Error("a credential or a gRPC call was sent after a failed check")
		}
		requireNoKey(t, out.String(), err)
	})
	t.Run("the last read-only check fails", func(t *testing.T) {
		f := newFake(t, nil)
		g := serveRecordingGRPC(t, true, nil)
		o := disposableOptions(f.URL)
		o.GraphQL, o.GRPC, o.GRPCAddr = true, true, g.Addr
		var out bytes.Buffer
		err := Run(context.Background(), o, &out)
		if err == nil || err.Error() != "grpc: health check failed with code Internal" {
			t.Fatalf("got %v, want the gRPC health check to fail", err)
		}
		if !strings.Contains(out.String(), "ok graphql\n") || !slices.Equal(g.calls(), []string{"health"}) {
			t.Fatalf("the read-only checks did not run up to the last one:\n%s\ngRPC calls: %v", out.String(), g.calls())
		}
		if p := f.posts(); !slices.Equal(p, []string{"/graphql"}) {
			t.Errorf("POST requests %v, want only the read-only GraphQL query", p)
		}
		for _, r := range f.requests() {
			if r.Method == http.MethodPost && strings.Contains(r.Body, "mutation") {
				t.Errorf("a mutation was sent: %s", r.Body)
			}
		}
		if f.anyAuth() || g.hasAuthorization() || g.carriedKey() {
			t.Error("a credential was sent after a failed check")
		}
		requireNoKey(t, out.String(), err)
	})
}

// A read-only run sends no credential over gRPC either, even with the key set.
func TestReadOnlyRunSendsNoCredentialOverGRPC(t *testing.T) {
	f := newFake(t, nil)
	g := serveRecordingGRPC(t, false, nil)
	o := baseOptions(f.URL)
	o.GraphQL, o.GRPC, o.GRPCAddr, o.AdminKey = true, true, g.Addr, dummyKey
	var out bytes.Buffer
	if err := Run(context.Background(), o, &out); err != nil {
		t.Fatalf("a healthy server failed: %v", err)
	}
	if !slices.Equal(g.calls(), []string{"health"}) {
		t.Fatalf("gRPC calls %v, want one health check", g.calls())
	}
	if g.hasAuthorization() || g.carriedKey() {
		t.Error("the gRPC check carried a credential")
	}
}

func TestDisposableNeverFollowsRedirects(t *testing.T) {
	other := newFake(t, nil)
	f := newFake(t, map[string]http.HandlerFunc{
		"POST " + tenantsPath: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+tenantsPath, http.StatusTemporaryRedirect)
		},
	})
	var out bytes.Buffer
	err := Run(context.Background(), disposableOptions(f.URL), &out)
	if !f.sawKey("POST", tenantsPath) {
		t.Fatalf("the server did not receive the key, so nothing was tested: %v", err)
	}
	if got := other.requests(); len(got) != 0 {
		t.Fatalf("the redirect target received %d request(s), the first being %s %s", len(got), got[0].Method, got[0].Path)
	}
	requireNoKey(t, out.String(), err)
	if want := "journey:rest: failed at: admin creates tenant"; err.Error() != want {
		t.Errorf("error %q, want %q", err, want)
	}
}

func TestDisposableGRPCJourneyUsesTheSharedConnectionRules(t *testing.T) {
	g := serveRecordingGRPC(t, false, func(_, _ string) error { return status.Error(codes.Internal, "no") })
	_, port, _ := net.SplitHostPort(g.Addr)
	dialled := recordDials(t, g.Addr)
	o := disposableOptions("http://127.0.0.1:1")
	o.GRPC, o.GRPCAddr = true, "localhost:"+port
	target, err := journeyTarget("http://127.0.0.1:1", NewHTTPClient(), o)
	if err != nil {
		t.Fatal(err)
	}
	// With a name that is resolved, the dialler would get an address from a
	// lookup, and the hook could not tell. The target must not be resolved.
	if !strings.HasPrefix(target.GRPCAddr, "passthrough:///") {
		t.Errorf("the journey target %q is not resolved by passthrough", target.GRPCAddr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = runJourney(ctx, "journey:grpc", journey.GRPC, target)
	if !g.carriedKey() {
		t.Fatalf("the server did not receive the key, so nothing was tested: %v", err)
	}
	if len(*dialled) == 0 {
		t.Fatal("the journey did not use the shared dialler")
	}
	for _, addr := range *dialled {
		if addr != "127.0.0.1:"+port && addr != "[::1]:"+port {
			t.Errorf("dialled %q, want only 127.0.0.1 or ::1", addr)
		}
	}
}

func TestDisposableRefusesRemoteTargets(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) {
		for _, url := range []string{"http://192.0.2.10:8080", "https://id.example.com"} {
			dialled := recordDials(t, "")
			o := disposableOptions(url)
			o.AllowInsecure = true
			err := Run(context.Background(), o, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "local HTTP target") {
				t.Errorf("%s: got %v, want a refusal", url, err)
			}
			if len(*dialled) != 0 {
				t.Errorf("%s: dialled %v before refusing", url, *dialled)
			}
		}
	})
	t.Run("gRPC", func(t *testing.T) {
		f := newFake(t, nil)
		dialled := recordDials(t, "")
		o := disposableOptions(f.URL)
		o.AllowInsecure, o.GRPC, o.GRPCAddr = true, true, "192.0.2.10:9090"
		err := Run(context.Background(), o, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "local gRPC target") {
			t.Fatalf("got %v, want a refusal", err)
		}
		if len(*dialled) != 0 || len(f.requests()) != 0 {
			t.Errorf("dialled %v and sent %d request(s) before refusing", *dialled, len(f.requests()))
		}
	})
}

// The run has one deadline for everything. A slow read-only check uses most of
// it, so journeys that got a fresh deadline of any length (a new 4s, or longer)
// would end well after the limit below, and journeys with none would not end.
func TestDisposableTimesOut(t *testing.T) {
	const (
		total      = 4 * time.Second // the run's timeout
		readyDelay = 3 * time.Second // what /readyz takes, so 1s is left
		limit      = 5500 * time.Millisecond
	)
	release := make(chan struct{})
	f := newFake(t, map[string]http.HandlerFunc{
		"GET /readyz": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(readyDelay):
			case <-release:
				return
			}
			writeBody(w, 200, `{"status":"ok","database":"up","version":"v1"}`)
		},
		"POST " + tenantsPath: func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		},
	})
	t.Cleanup(func() { close(release) }) // runs before the server is closed
	o := disposableOptions(f.URL)
	o.Timeout = total

	type result struct {
		err error
		out string
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		var out bytes.Buffer
		err := Run(context.Background(), o, &out)
		done <- result{err, out.String()}
	}()
	select {
	case r := <-done:
		d := time.Since(start)
		if !f.sawKey("POST", tenantsPath) {
			t.Fatal("the server did not receive the key, so nothing was tested")
		}
		if r.err == nil || r.err.Error() != "journey:rest: timed out" {
			t.Fatalf("got %v, want exactly %q", r.err, "journey:rest: timed out")
		}
		if d < readyDelay || d > limit {
			t.Errorf("took %v, want between %v (the slow check) and %v, ending at the run's own deadline of %v", d, readyDelay, limit, total)
		}
		requireNoKey(t, r.out, r.err)
	case <-time.After(25 * time.Second): // far above 3s + 3*total, the longest a mutated run takes
		t.Fatal("the run did not stop at its timeout")
	}
}
