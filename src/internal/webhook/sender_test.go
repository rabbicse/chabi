package webhook_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/webhook"
	"github.com/rabbicse/chabi/src/internal/webhook/webhooktest"
)

// No test here may reach another host: every address that is allowed is on the
// loopback interface.

func send(s *webhook.HTTPSender, url string) webhook.Result {
	return s.Send(context.Background(), webhook.Request{URL: url, Body: []byte(`{"version":1}`)})
}

func only(addr netip.Addr) func(netip.Addr) bool {
	return func(a netip.Addr) bool { return a == addr }
}

// answer is a Lookup that gives the same addresses every time.
func answer(addrs ...netip.Addr) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) { return addrs, nil }
}

// named returns the receiver's URL with host in place of its IP literal.
func named(t *testing.T, r *webhooktest.Receiver, host string) string {
	t.Helper()
	u, err := url.Parse(r.URL())
	if err != nil {
		t.Fatal(err)
	}
	return "https://" + net.JoinHostPort(host, u.Port()) + "/hook"
}

func wantResult(t *testing.T, got webhook.Result, status int, reason string) {
	t.Helper()
	if got != (webhook.Result{Status: status, Reason: reason}) {
		t.Errorf("got %+v, want status %d reason %q", got, status, reason)
	}
}

func wantUntouched(t *testing.T, r *webhooktest.Receiver) {
	t.Helper()
	if n, c := len(r.Requests()), r.Connections(); n != 0 || c != 0 {
		t.Errorf("the receiver saw %d requests and %d connections, want none", n, c)
	}
}

func TestSenderDelivers(t *testing.T) {
	r := webhooktest.New(t)
	var s webhook.Sender = r.Sender()
	got := s.Send(context.Background(), webhook.Request{
		URL:    r.URL() + "/hook",
		Header: map[string]string{"Content-Type": "application/json", "User-Agent": "Chabi-Webhooks", "Chabi-Event-Id": "e1"},
		Body:   []byte(`{"version":1}`),
	})
	wantResult(t, got, 200, "")
	requests := r.Requests()
	if len(requests) != 1 {
		t.Fatalf("got %d requests", len(requests))
	}
	if string(requests[0].Body) != `{"version":1}` {
		t.Errorf("body %q", requests[0].Body)
	}
	for key, value := range map[string]string{"Content-Type": "application/json", "User-Agent": "Chabi-Webhooks", "Chabi-Event-Id": "e1", "Accept-Encoding": ""} {
		if h := requests[0].Header.Get(key); h != value {
			t.Errorf("header %s = %q, want %q", key, h, value)
		}
	}
}

func TestSenderRefusesNonPublicAddresses(t *testing.T) {
	r := webhooktest.New(t)
	def := webhook.New(webhook.Options{RootCAs: r.Pool()})
	wantResult(t, send(def, r.URL()), 0, webhook.ReasonBlockedAddress)
	wantResult(t, send(def, named(t, r, "localhost")), 0, webhook.ReasonBlockedAddress)
	// A full-width host, which net/http would turn into 127.0.0.1.
	wantResult(t, send(def, named(t, r, "１２７.0.0.1")), 0, webhook.ReasonBlockedAddress)
	wantResult(t, send(r.Sender(), named(t, r, "１２７.0.0.1")), 0, webhook.ReasonBlockedAddress)
	// Spellings that pass registration and that a system resolver reads as loopback.
	resolved := webhook.New(webhook.Options{RootCAs: r.Pool(), Lookup: answer(r.Addr())})
	for _, host := range []string{"127.1", "2130706433", "127.0.0.1."} {
		wantResult(t, send(resolved, named(t, r, host)), 0, webhook.ReasonBlockedAddress)
	}
	wantResult(t, send(def, named(t, r, "::ffff:127.0.0.1")), 0, webhook.ReasonBlockedAddress)
	wantUntouched(t, r)
}

func TestSenderChecksEveryResolvedAddress(t *testing.T) {
	r := webhooktest.New(t)
	blocked := netip.MustParseAddr("10.0.0.1")
	var lookups atomic.Int32
	sender := func(answers ...[]netip.Addr) *webhook.HTTPSender {
		lookups.Store(0)
		return webhook.New(webhook.Options{
			Allow:   only(r.Addr()),
			RootCAs: r.Pool(),
			Lookup: func(context.Context, string) ([]netip.Addr, error) {
				n := int(lookups.Add(1))
				return answers[min(n, len(answers))-1], nil
			},
		})
	}
	target := named(t, r, "hook.example.com")

	// One bad answer refuses the delivery, wherever it stands.
	for _, addrs := range [][]netip.Addr{{r.Addr(), blocked}, {blocked, r.Addr()}} {
		wantResult(t, send(sender(addrs), target), 0, webhook.ReasonBlockedAddress)
		if n := lookups.Load(); n != 1 {
			t.Errorf("%d lookups for %v", n, addrs)
		}
	}
	wantUntouched(t, r)

	wantResult(t, send(sender(nil), target), 0, webhook.ReasonDNS)
	failing := webhook.New(webhook.Options{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}})
	wantResult(t, send(failing, target), 0, webhook.ReasonDNS)

	// The checked address is the one dialled: the name is resolved once, so a
	// second, different answer is never asked for.
	wantResult(t, send(sender([]netip.Addr{r.Addr()}, []netip.Addr{blocked}), target), 200, "")
	if n := lookups.Load(); n != 1 {
		t.Errorf("%d lookups for one delivery", n)
	}
}

func TestDialControlRefusesBlockedAddresses(t *testing.T) {
	s := webhook.New(webhook.Options{})
	for _, address := range []string{"127.0.0.1:443", "10.0.0.1:443", "[::1]:443", "169.254.169.254:80", "[::ffff:127.0.0.1]:443", "[fe80::1%eth0]:443", "localhost:443", ""} {
		if webhook.Control(s, "tcp4", address, nil) == nil {
			t.Errorf("%q was allowed", address)
		}
	}
	if err := webhook.Control(s, "tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("a public address was refused: %v", err)
	}
}

func TestSenderDoesNotFollowRedirects(t *testing.T) {
	r := webhooktest.New(t)
	s := r.Sender()
	for _, status := range []int{301, 302, 303, 307, 308} {
		var followed atomic.Bool
		r.RespondWith(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/second" {
				followed.Store(true)
				return
			}
			http.Redirect(w, req, "/second", status)
		})
		wantResult(t, send(s, r.URL()+"/hook"), status, webhook.ReasonRedirect)
		if followed.Load() {
			t.Errorf("%d was followed", status)
		}
	}
}

// The connection itself must end, whatever reads it: a peer that keeps sending
// a byte now and then is cut off too.
func TestDialSetsADeadline(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for range 150 {
					if _, err := c.Write([]byte("x")); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
		}
	}()
	loopback := only(netip.MustParseAddr("127.0.0.1"))
	read := func(ctx context.Context, timeout time.Duration) {
		t.Helper()
		conn, err := webhook.Dial(webhook.New(webhook.Options{Timeout: timeout, Allow: loopback}), ctx, "tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		start := time.Now()
		_, err = io.Copy(io.Discard, conn)
		var n net.Error
		if !errors.As(err, &n) || !n.Timeout() {
			t.Errorf("reading ended with %v, want a timeout", err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %v", d)
		}
	}
	read(context.Background(), 200*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	read(ctx, 0)
}

// The dialer asks again about the socket it is about to connect.
func TestSenderDialsThroughControl(t *testing.T) {
	r := webhooktest.New(t)
	var asked atomic.Int32
	s := webhook.New(webhook.Options{
		Allow:   func(netip.Addr) bool { return asked.Add(1) == 1 },
		RootCAs: r.Pool(),
		Lookup:  answer(r.Addr()),
	})
	wantResult(t, send(s, named(t, r, "hook.example.com")), 0, webhook.ReasonBlockedAddress)
	wantUntouched(t, r)
}

func TestSenderLeavesTheLookupAnswerAlone(t *testing.T) {
	r := webhooktest.New(t)
	mapped := netip.AddrFrom16(r.Addr().As16())
	addrs := []netip.Addr{mapped}
	s := webhook.New(webhook.Options{Allow: only(r.Addr()), RootCAs: r.Pool(), Lookup: answer(addrs...)})
	wantResult(t, send(s, named(t, r, "hook.example.com")), 200, "")
	if addrs[0] != mapped {
		t.Errorf("the lookup's slice was written to: %v", addrs[0])
	}
}

// A Location that net/http cannot parse, or none at all, is still a redirect.
func TestSenderReportsAnyRedirect(t *testing.T) {
	r := webhooktest.New(t)
	s := r.Sender()
	for _, location := range []string{"https://%zz", "://", ""} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			r.RespondWith(func(w http.ResponseWriter, _ *http.Request) {
				if location != "" {
					w.Header().Set("Location", location)
				}
				w.WriteHeader(status)
			})
			wantResult(t, send(s, r.URL()), status, webhook.ReasonRedirect)
		}
	}
	if err := webhook.CheckRedirect(s); err != http.ErrUseLastResponse {
		t.Errorf("CheckRedirect = %v", err)
	}
}

func TestSenderLimitsTimeAndSize(t *testing.T) {
	r := webhooktest.New(t)
	sender := func(timeout time.Duration) *webhook.HTTPSender {
		return webhook.New(webhook.Options{Timeout: timeout, Allow: only(r.Addr()), RootCAs: r.Pool()})
	}
	stall := func(req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}

	t.Run("slow_answer", func(t *testing.T) {
		r.RespondWith(func(_ http.ResponseWriter, req *http.Request) { stall(req) })
		start := time.Now()
		wantResult(t, send(sender(200*time.Millisecond), r.URL()), 0, webhook.ReasonTimeout)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("headers_then_stall", func(t *testing.T) {
		r.RespondWith(func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			stall(req)
		})
		start := time.Now()
		wantResult(t, send(sender(200*time.Millisecond), r.URL()), 200, webhook.ReasonTimeout)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("101_then_stall", func(t *testing.T) {
		// net/http hands over the raw connection after a 101, out of reach
		// of the context and of Client.Timeout.
		r.RespondWith(func(w http.ResponseWriter, _ *http.Request) {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
			_ = rw.Flush()
			time.Sleep(3 * time.Second)
		})
		start := time.Now()
		wantResult(t, send(sender(2*time.Second), r.URL()), 101, webhook.ReasonStatus)
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("large_answer", func(t *testing.T) {
		done := make(chan int, 1)
		r.RespondWith(func(w http.ResponseWriter, _ *http.Request) {
			chunk := make([]byte, 32<<10)
			written := 0
			for written < 10<<20 {
				n, err := w.Write(chunk)
				written += n
				if err != nil {
					break
				}
			}
			done <- written
		})
		wantResult(t, send(sender(5*time.Second), r.URL()), 200, "")
		t.Logf("the handler wrote %d bytes, socket buffers included", <-done)
	})
	t.Run("reading_stops_at_the_cap", func(t *testing.T) {
		// 128 KiB of a promised 10 MiB, then nothing: a sender that stops at
		// 64 KiB returns at once, one that reads on waits for the timeout.
		r.RespondWith(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Length", "10485760")
			_, _ = w.Write(make([]byte, 128<<10))
			w.(http.Flusher).Flush()
			stall(req)
		})
		start := time.Now()
		wantResult(t, send(sender(2*time.Second), r.URL()), 200, "")
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("large_response_header", func(t *testing.T) {
		r.RespondWith(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("a", 32<<10))
		})
		wantResult(t, send(sender(5*time.Second), r.URL()), 0, webhook.ReasonConnect)
	})
	t.Run("large_request", func(t *testing.T) {
		r := webhooktest.New(t)
		got := r.Sender().Send(context.Background(), webhook.Request{URL: r.URL(), Body: make([]byte, 256<<10+1)})
		wantResult(t, got, 0, webhook.ReasonConnect)
		wantUntouched(t, r)
		got = r.Sender().Send(context.Background(), webhook.Request{URL: r.URL(), Body: make([]byte, 256<<10)})
		wantResult(t, got, 200, "")
	})
}

// endsWithContext answers 200 with a body that lasts as long as the request may
// and then ends without an error, as a receiver's proper end of the answer does
// when it is read just as the time runs out.
type endsWithContext struct{ onRead func() }

func (e endsWithContext) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Request: r, Body: io.NopCloser(readerFunc(func([]byte) (int, error) {
		e.onRead()
		<-r.Context().Done()
		return 0, io.EOF
	}))}, nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestSenderTimeoutNeedsNoReadError(t *testing.T) {
	t.Run("own time is over", func(t *testing.T) {
		s := webhook.New(webhook.Options{Timeout: 20 * time.Millisecond})
		webhook.SetTransport(s, endsWithContext{func() {}})
		wantResult(t, send(s, "https://hooks.example/"), 200, webhook.ReasonTimeout)
	})
	// A shutdown is not a timeout: the answer arrived in full.
	t.Run("caller cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s := webhook.New(webhook.Options{Timeout: time.Minute})
		webhook.SetTransport(s, endsWithContext{cancel})
		wantResult(t, s.Send(ctx, webhook.Request{URL: "https://hooks.example/"}), 200, "")
	})
}

// Go reads the proxy variables once in a process, so the delivery is made in a
// new process that starts with them set.
func TestSenderIgnoresProxyEnvironment(t *testing.T) {
	const child = "CHABI_TEST_PROXY_CHILD"
	if os.Getenv(child) != "" {
		// A name, not the loopback literal: Go never proxies loopback addresses.
		r := webhooktest.New(t)
		s := webhook.New(webhook.Options{Allow: only(r.Addr()), RootCAs: r.Pool(), Lookup: answer(r.Addr())})
		wantResult(t, send(s, named(t, r, "hook.example.com")), 200, "")
		return
	}
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	var proxied atomic.Int32
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			proxied.Add(1)
			c.Close()
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSenderIgnoresProxyEnvironment$", "-test.v")
	address := "http://" + proxy.Addr().String()
	cmd.Env = append(os.Environ(), child+"=1",
		"HTTPS_PROXY="+address, "https_proxy="+address, "HTTP_PROXY="+address, "http_proxy="+address,
		"NO_PROXY=", "no_proxy=")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestSenderIgnoresProxyEnvironment") {
		t.Errorf("delivery with a proxy set: %v\n%s", err, out)
	}
	if n := proxied.Load(); n != 0 {
		t.Errorf("the proxy saw %d connections", n)
	}
}

func TestSenderReasonsCarryNoResponseData(t *testing.T) {
	r := webhooktest.New(t)
	r.RespondWith(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Leak", "SECRET-MARKER")
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "SECRET-MARKER")
	})
	got := send(r.Sender(), r.URL())
	wantResult(t, got, 500, webhook.ReasonStatus)
	if s := fmt.Sprintf("%+v", got); strings.Contains(s, "SECRET-MARKER") {
		t.Errorf("the result carries response data: %s", s)
	}
}

func TestSenderRefusesPlainHTTP(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	addr := netip.MustParseAddr("127.0.0.1")
	s := webhook.New(webhook.Options{Allow: only(addr)})
	wantResult(t, send(s, srv.URL), 0, webhook.ReasonBlockedAddress)
	if s.CheckURL(srv.URL) == nil {
		t.Error("CheckURL accepted http")
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests", n)
	}
	wantResult(t, send(webhook.New(webhook.Options{Allow: only(addr), AllowHTTP: true}), srv.URL), 200, "")
}

func TestSenderRefusesAnUntrustedCertificate(t *testing.T) {
	r := webhooktest.New(t)
	s := webhook.New(webhook.Options{Allow: only(r.Addr())})
	wantResult(t, send(s, r.URL()), 0, webhook.ReasonTLS)
	if n := len(r.Requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

func TestSenderRefusesOldTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	r := webhooktest.New(t) // every httptest server has the same certificate
	s := webhook.New(webhook.Options{Allow: only(r.Addr()), RootCAs: r.Pool()})
	wantResult(t, send(s, srv.URL), 0, webhook.ReasonTLS)
}
