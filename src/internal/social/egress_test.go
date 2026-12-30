package social

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counted is a loopback provider stand-in that counts its requests.
func counted(t *testing.T, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	n := new(atomic.Int32)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if h != nil {
			h(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s, n
}

func portOf(t *testing.T, s *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// loopbackOnly allows plain HTTP and exactly 127.0.0.1.
func loopbackOnly() *Client {
	return NewWithEgress(Production, 5*time.Second, Egress{
		AllowHTTP: true,
		Allow:     func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") },
	})
}

func guardedGet(c *Client, url string) *Failure {
	_, f := c.doWith(c.guarded, context.Background(), http.MethodGet, url, nil, nil)
	return f
}

func wantReason(t *testing.T, f *Failure, reason string) {
	t.Helper()
	if f == nil || f.Reason != reason {
		t.Fatalf("failure = %v, want reason %q", f, reason)
	}
}

func TestPublicAddress(t *testing.T) {
	private := []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1",
		"172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "192.0.0.1",
		"192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.1.1.1",
		"240.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd12::1",
		"ff01::1", "ff02::1", "ff0e::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		// Mapped addresses that only the prefix list refuses.
		"::ffff:100.64.0.1", "::ffff:192.0.2.1",
		"64:ff9b::7f00:1", "64:ff9b:1::1", "2001:db8::1", "2002:7f00:1::1",
		// A zone would take an address out of every prefix.
		"2002:7f00:1::1%eth0", "2606:4700:4700::1111%eth0",
	}
	for _, s := range private {
		if PublicAddress(netip.MustParseAddr(s)) {
			t.Errorf("PublicAddress(%s) = true, want false", s)
		}
	}
	if PublicAddress(netip.Addr{}) {
		t.Error("PublicAddress(zero) = true, want false")
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !PublicAddress(netip.MustParseAddr(s)) {
			t.Errorf("PublicAddress(%s) = false, want true", s)
		}
	}
}

func TestIssuerRules(t *testing.T) {
	strict := New(Production, time.Second)
	const base = "https://login.example.com/"
	for _, issuer := range []string{
		"https://login.example.com",
		"https://login.example.com/tenant/v2.0",
		"https://login.example.com:8443/realms/a",
		"https://login.example.com:1",
		"https://login.example.com:65535",
		base + strings.Repeat("a", 255-len(base)),
	} {
		if err := strict.CheckIssuer(issuer); err != nil {
			t.Errorf("CheckIssuer(%q) = %v, want nil", issuer, err)
		}
	}
	for _, issuer := range []string{
		"",
		"http://login.example.com",
		"ftp://x",
		"https://",
		"https://:443",
		"https://login.example.com:0",
		"https://login.example.com:00",
		"https://login.example.com:65536",
		"https://login.example.com:99999999999999999999",
		"https:login.example.com",
		"https://user:pw@login.example.com",
		"https://user@login.example.com",
		"https://login.example.com/#f",
		"https://login.example.com/#",
		"https://login.example.com/?a=b",
		"https://login.example.com/?",
		"login.example.com",
		base + strings.Repeat("a", 256-len(base)),
		base + strings.Repeat("a", 250),
		"mailto:a@b",
		"https://login.example.com/%zz",
	} {
		var f *Failure
		if err := strict.CheckIssuer(issuer); !errors.As(err, &f) || f.Reason != "issuer_invalid" {
			t.Errorf("CheckIssuer(%q) = %v, want issuer_invalid", issuer, err)
		}
	}
	relaxed := NewWithEgress(Production, time.Second, Egress{AllowHTTP: true})
	if err := relaxed.CheckIssuer("http://127.0.0.1:1/oidc"); err != nil {
		t.Errorf("CheckIssuer with AllowHTTP = %v, want nil", err)
	}
	if err := relaxed.CheckIssuer("ftp://127.0.0.1"); err == nil {
		t.Error("CheckIssuer with AllowHTTP accepted ftp")
	}
}

func TestGuardedClientRefusesNonPublicAddresses(t *testing.T) {
	s, n := counted(t, nil)
	port := portOf(t, s)
	strict := New(Production, 5*time.Second)
	for _, host := range []string{"127.0.0.1", "localhost", "[::ffff:127.0.0.1]"} {
		t.Run(host, func(t *testing.T) {
			wantReason(t, guardedGet(strict, "http://"+host+":"+port+"/"), ReasonAddressBlocked)
		})
	}
	if n.Load() != 0 {
		t.Fatalf("the refused server received %d requests", n.Load())
	}

	allowed := loopbackOnly()
	if f := guardedGet(allowed, "http://127.0.0.1:"+port+"/"); f != nil {
		t.Fatal(f)
	}
	if n.Load() != 1 {
		t.Fatalf("requests = %d, want 1", n.Load())
	}
	// IPv6 loopback, asked of the dialer's check so the host needs no IPv6.
	for name, c := range map[string]*Client{"strict": strict, "allowing 127.0.0.1": allowed} {
		if err := c.control("tcp6", "[::1]:80", nil); !errors.Is(err, errAddressBlocked) {
			t.Errorf("%s: control([::1]) = %v, want errAddressBlocked", name, err)
		}
	}

	// An address the dialer cannot read is refused, whatever Allow says.
	open := NewWithEgress(Production, time.Second, Egress{Allow: func(netip.Addr) bool { return true }})
	if err := open.control("tcp", "not-an-address", nil); !errors.Is(err, errAddressBlocked) {
		t.Fatalf("control = %v, want errAddressBlocked", err)
	}
}

func TestGuardedClientFollowsNoRedirect(t *testing.T) {
	target, followed := counted(t, nil)
	s, n := counted(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})
	wantReason(t, guardedGet(loopbackOnly(), s.URL), "provider_redirect")
	if n.Load() != 1 || followed.Load() != 0 {
		t.Fatalf("requests = %d and %d, want 1 and 0", n.Load(), followed.Load())
	}
}

func TestGuardedClientIgnoresProxyEnvironment(t *testing.T) {
	s, n := counted(t, nil)
	proxy, proxied := counted(t, nil)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	c := loopbackOnly()
	if f := guardedGet(c, s.URL); f != nil {
		t.Fatal(f)
	}
	// net/http never proxies loopback, so also ask for a documentation address:
	// through a proxy it would reach the proxy; direct, the dialer refuses it.
	wantReason(t, guardedGet(c, "http://192.0.2.1/"), ReasonAddressBlocked)
	if n.Load() != 1 || proxied.Load() != 0 {
		t.Fatalf("requests = %d and %d through the proxy, want 1 and 0", n.Load(), proxied.Load())
	}
	if c.guarded.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("the guarded transport has a proxy")
	}
}

func TestGuardedClientLimits(t *testing.T) {
	c := New(Production, 7*time.Second)
	tr := c.guarded.Transport.(*http.Transport)
	if c.guarded.Timeout != 7*time.Second || tr.TLSHandshakeTimeout != 5*time.Second ||
		tr.ResponseHeaderTimeout != 10*time.Second || tr.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("limits: timeout %v, handshake %v, header %v, header bytes %d",
			c.guarded.Timeout, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout, tr.MaxResponseHeaderBytes)
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS settings are not strict")
	}
	// No connection is left idle: see TestNothingAfterTheAnswerIsLogged.
	if !tr.DisableKeepAlives {
		t.Fatal("connections are kept alive")
	}
}

// syncBuffer collects what the global logger writes from any goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A provider can send bytes after a complete answer. On a connection that is
// kept, net/http prints them with the global logger, and they may echo a code
// or a client secret.
func TestNothingAfterTheAnswerIsLogged(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		// One write, so that the client has the extra bytes with the answer.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}SECRET-MARKER"))
		<-stop
	}()
	t.Cleanup(func() { close(stop); l.Close(); wg.Wait() })

	logged := &syncBuffer{}
	old := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(old) })

	if f := guardedGet(loopbackOnly(), "http://"+l.Addr().String()+"/"); f != nil {
		t.Fatal(f)
	}
	// The connection's read loop would log just after handing over the body.
	time.Sleep(300 * time.Millisecond)
	if got := logged.String(); got != "" {
		t.Fatalf("logged: %s", got)
	}
}

// Task 4 adds the half that runs a whole exchange.
func TestDefaultClientIsStrict(t *testing.T) {
	for name, c := range map[string]*Client{"Default": Default(), "New": New(Production, time.Second)} {
		if c.egress.AllowHTTP || c.egress.Allow != nil {
			t.Errorf("%s: egress = %+v, want the zero value", name, c.egress)
		}
	}
}

func TestNoConfigurationRelaxesEgress(t *testing.T) {
	for _, dir := range []string{"../config", "../server", "../service", "../../cmd/chabi"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		read := 0
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			read++
			for _, word := range []string{"NewWithEgress", "social.Egress"} {
				if strings.Contains(string(b), word) {
					t.Errorf("%s/%s names %s", dir, name, word)
				}
			}
		}
		if read == 0 {
			t.Errorf("no Go files read in %s", dir)
		}
	}
}

func TestExistingClientIsUnchanged(t *testing.T) {
	s, n := counted(t, nil)
	c := New(Production, time.Second)
	if _, f := c.do(context.Background(), http.MethodGet, s.URL, nil, nil); f != nil {
		t.Fatal(f)
	}
	if n.Load() != 1 {
		t.Fatalf("requests = %d, want 1", n.Load())
	}
}

// After a 101 the body is the raw connection, which neither the context nor
// Client.Timeout interrupts: reading it from a silent server would never end.
func TestSwitchingProtocolsDoesNotHang(t *testing.T) {
	strictAllowed, builtIn := loopbackOnly(), New(Production, 5*time.Second)
	for name, head := range map[string]string{
		"upgrade": "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n",
		"bare":    "HTTP/1.1 101 Switching Protocols\r\n\r\n",
	} {
		for client, get := range map[string]func(string) *Failure{
			"guarded": func(u string) *Failure { return guardedGet(strictAllowed, u) },
			"built-in": func(u string) *Failure {
				_, f := builtIn.do(context.Background(), http.MethodGet, u, nil, nil)
				return f
			},
		} {
			t.Run(client+" "+name, func(t *testing.T) {
				closed, release := make(chan struct{}), make(chan struct{})
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_, _ = conn.Write([]byte(head))
					go func() { <-release; conn.Close() }()
					// Silent until the client hangs up.
					_, _ = conn.Read(make([]byte, 1))
					close(closed)
				}))
				defer s.Close()
				defer close(release)

				done := make(chan *Failure, 1)
				go func() { done <- get(s.URL) }()
				select {
				case f := <-done:
					wantReason(t, f, "provider_status")
				case <-time.After(3 * time.Second):
					t.Fatal("the request hangs")
				}
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatal("the connection is left open")
				}
			})
		}
	}
}
