package smoke

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// syncLog is a log destination that is safe to read while net/http writes.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestRunKeepsServerTextOutOfGoLog sends server text after a complete
// response. With keep-alives on, net/http logs that text to the standard
// logger from a background goroutine. The test is not parallel, because it
// replaces the standard logger.
func TestRunKeepsServerTextOutOfGoLog(t *testing.T) {
	captured := &syncLog{}
	oldWriter, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(captured)
	defer log.SetOutput(oldWriter)
	defer log.SetFlags(oldFlags)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 4096)
				var got []byte
				for !bytes.Contains(got, []byte("\r\n\r\n")) {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					got = append(got, buf[:n]...)
				}
				body := `{"status":"ok","version":"other"}`
				// One complete response, then extra bytes in the same write.
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s%s", len(body), body, marker)
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	defer func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()

	err = Run(context.Background(), baseOptions("http://"+ln.Addr().String()), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "readyz: unexpected version") {
		t.Fatalf("got %v, want the version failure", err)
	}
	// net/http logs from a background goroutine, so give it time to do so.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) && !strings.Contains(captured.String(), marker) {
		time.Sleep(25 * time.Millisecond)
	}
	if strings.Contains(captured.String(), marker) {
		t.Fatalf("server text reached Go's standard logger: %q", captured.String())
	}
}

// recordDials replaces the final dial step for the test. The recorded
// addresses are what was really dialled. If real is set, the dial is
// redirected to it, so a test can reach a local server.
func recordDials(t *testing.T, real string) *[]string {
	t.Helper()
	var mu sync.Mutex
	var dialled []string
	old := dialContext
	t.Cleanup(func() { dialContext = old })
	dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		if real == "" {
			return nil, errors.New("refused by the test")
		}
		return old(ctx, network, real)
	}
	return &dialled
}

func TestLocalhostIsDialledAsLoopbackWithoutLookup(t *testing.T) {
	t.Run("both loopback addresses, in order", func(t *testing.T) {
		dialled := recordDials(t, "")
		if _, err := dial(context.Background(), "tcp", "localhost:4321"); err == nil {
			t.Fatal("the test dial should fail")
		}
		if want := []string{"127.0.0.1:4321", "[::1]:4321"}; !slices.Equal(*dialled, want) {
			t.Fatalf("dialled %v, want %v", *dialled, want)
		}
	})
	t.Run("other hosts are untouched", func(t *testing.T) {
		dialled := recordDials(t, "")
		_, _ = dial(context.Background(), "tcp", "id.example.com:443")
		_, _ = dial(context.Background(), "tcp", "10.1.2.3:80")
		if want := []string{"id.example.com:443", "10.1.2.3:80"}; !slices.Equal(*dialled, want) {
			t.Fatalf("dialled %v, want %v", *dialled, want)
		}
	})
	t.Run("a whole run", func(t *testing.T) {
		f := newFake(t, nil)
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(f.URL, "http://"))
		dialled := recordDials(t, f.Listener.Addr().String())
		o := baseOptions("http://localhost:" + port)
		if err := Run(context.Background(), o, io.Discard); err != nil {
			t.Fatalf("a run against localhost failed: %v", err)
		}
		if len(*dialled) == 0 {
			t.Fatal("nothing was dialled")
		}
		for _, addr := range *dialled {
			if host, _, _ := net.SplitHostPort(addr); host != "127.0.0.1" && host != "::1" {
				t.Errorf("dialled %q, want only 127.0.0.1 or ::1", addr)
			}
		}
	})
	t.Run("gRPC", func(t *testing.T) {
		dialled := recordDials(t, "")
		conn, err := DialGRPC("localhost:4322", false)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
		if len(*dialled) == 0 {
			t.Fatal("nothing was dialled")
		}
		for _, addr := range *dialled {
			if addr != "127.0.0.1:4322" && addr != "[::1]:4322" {
				t.Errorf("dialled %q", addr)
			}
		}
	})
}

// selfSigned is a certificate no client trusts.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "untrusted.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv4zero}, DNSNames: []string{"untrusted.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveGRPCOn serves the health service on addr, in TLS when creds is set.
func serveGRPCOn(t *testing.T, listen string, creds credentials.TransportCredentials) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	var opts []grpc.ServerOption
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	srv := grpc.NewServer(opts...)
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(srv, hs)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr()
}

func grpcOptions(t *testing.T, addr string, allowInsecure bool) Options {
	o := baseOptions(newFake(t, nil).URL)
	o.GRPC, o.GRPCAddr, o.AllowInsecure = true, addr, allowInsecure
	return o
}

// TestRunGRPCUsesTLSForRemoteTargets uses 0.0.0.0, which the rules treat as
// remote, but which connects to this machine without any DNS or network.
func TestRunGRPCUsesTLSForRemoteTargets(t *testing.T) {
	_, port, _ := net.SplitHostPort(serveGRPCOn(t, "127.0.0.1:0", nil).String())
	addr := "0.0.0.0:" + port
	t.Run("plain text server is refused", func(t *testing.T) {
		err := Run(context.Background(), grpcOptions(t, addr, false), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "grpc: health check failed") {
			t.Fatalf("got %v, want a gRPC failure", err)
		}
	})
	t.Run("allow-insecure uses plain text", func(t *testing.T) {
		if err := Run(context.Background(), grpcOptions(t, addr, true), io.Discard); err != nil {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("local targets use plain text", func(t *testing.T) {
		if err := Run(context.Background(), grpcOptions(t, "127.0.0.1:"+port, false), io.Discard); err != nil {
			t.Fatalf("got %v", err)
		}
	})
}

func TestRunRefusesUntrustedCertificates(t *testing.T) {
	t.Run("gRPC", func(t *testing.T) {
		cert := selfSigned(t)
		tcp := serveGRPCOn(t, "127.0.0.1:0", credentials.NewServerTLSFromCert(&cert))
		_, port, _ := net.SplitHostPort(tcp.String())
		err := Run(context.Background(), grpcOptions(t, "0.0.0.0:"+port, false), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "grpc: health check failed with code Unavailable") {
			t.Fatalf("got %v, want a refused certificate", err)
		}
	})
	t.Run("HTTPS", func(t *testing.T) {
		f := newTLSFake(t)
		err := Run(context.Background(), baseOptions(f.URL), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "readyz: unreachable") {
			t.Fatalf("got %v, want a refused certificate", err)
		}
		if n := len(f.requests()); n != 0 {
			t.Fatalf("the server received %d requests", n)
		}
	})
}

// TestNoProxy runs in a child process, because net/http reads the proxy
// settings once per process, and a test that sets them in this one could pass
// or fail on that cache. The child has proxy variables that point at a
// listener; the target is a name that no proxy rule skips.
func TestNoProxy(t *testing.T) {
	for _, api := range []string{"http", "grpc"} {
		t.Run(api, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			proxied := 0
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					mu.Lock()
					proxied++
					mu.Unlock()
					c.Close()
				}
			}()
			defer ln.Close()

			cmd := exec.Command(os.Args[0], "-test.run=^TestNoProxyChild$", "-test.count=1")
			for _, kv := range os.Environ() {
				if k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0]); !strings.HasSuffix(k, "_PROXY") && !strings.HasPrefix(k, "SMOKE_PROXY_") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			proxy := "http://" + ln.Addr().String()
			cmd.Env = append(cmd.Env, "SMOKE_PROXY_CHILD="+api, "SMOKE_PROXY_ADDR="+ln.Addr().String(),
				"HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy, "http_proxy="+proxy, "https_proxy="+proxy)
			out, childErr := cmd.CombinedOutput()
			mu.Lock()
			n := proxied
			mu.Unlock()
			if n != 0 {
				t.Fatalf("%d connections went to the proxy", n)
			}
			if childErr != nil {
				t.Fatalf("the child failed: %v\n%s", childErr, out)
			}
		})
	}
}

// TestNoProxyChild is the child of TestNoProxy. It does nothing otherwise.
func TestNoProxyChild(t *testing.T) {
	api, proxyAddr := os.Getenv("SMOKE_PROXY_CHILD"), os.Getenv("SMOKE_PROXY_ADDR")
	if api == "" {
		t.Skip("only runs as the child of TestNoProxy")
	}
	// Every dial fails, so nothing leaves this process; what was dialled is
	// the proof.
	dialled := recordDials(t, "")
	const target = "proxied.invalid:8080"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch api {
	case "http":
		client := NewHTTPClient()
		defer client.CloseIdleConnections()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+"/", nil)
		if res, err := client.Do(req); err == nil {
			res.Body.Close()
		}
	case "grpc":
		conn, err := DialGRPC(target, false)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	}
	if len(*dialled) == 0 {
		t.Fatal("nothing was dialled, so the test proves nothing")
	}
	for _, addr := range *dialled {
		if addr == proxyAddr {
			t.Errorf("the proxy %s was dialled", proxyAddr)
		} else if addr != target {
			t.Errorf("dialled %q, want only %q", addr, target)
		}
	}
}
