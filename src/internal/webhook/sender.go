package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultTimeout    = 10 * time.Second
	connectTimeout    = 5 * time.Second
	handshakeTimeout  = 5 * time.Second
	maxResponseHeader = 16 << 10
	maxResponseBody   = 64 << 10
	maxRequestBody    = 256 << 10
)

// Options builds an HTTPSender. The zero value is what a server uses. The other
// values are for tests and linked extensions; no configuration sets them.
type Options struct {
	Timeout   time.Duration         // the whole request; 0 means 10 s
	Allow     func(netip.Addr) bool // which addresses may be called; nil means Public
	AllowHTTP bool                  // accept http URLs as well as https
	RootCAs   *x509.CertPool        // nil means the system roots
	// Lookup resolves a host name; nil means the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// HTTPSender calls webhook targets. It resolves a name itself, checks every
// answer and connects to an address it checked. It follows no redirect and uses
// no proxy.
type HTTPSender struct {
	timeout   time.Duration
	allow     func(netip.Addr) bool
	allowHTTP bool
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
	client    *http.Client
}

var _ Sender = (*HTTPSender)(nil)

// New returns a sender.
func New(opt Options) *HTTPSender {
	s := &HTTPSender{timeout: opt.Timeout, allow: opt.Allow, allowHTTP: opt.AllowHTTP, lookup: opt.Lookup}
	if s.timeout == 0 {
		s.timeout = defaultTimeout
	}
	if s.allow == nil {
		s.allow = Public
	}
	if s.lookup == nil {
		s.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	// The client has no Timeout: Send limits the time with a context, whose
	// error tells it later whether the time ran out.
	s.client = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: noLocation{&http.Transport{
			Proxy:                  nil, // a proxy would connect to addresses nobody checked
			DialContext:            s.dial,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opt.RootCAs},
			TLSHandshakeTimeout:    handshakeTimeout,
			ResponseHeaderTimeout:  s.timeout,
			MaxResponseHeaderBytes: maxResponseHeader,
			DisableCompression:     true,
			ForceAttemptHTTP2:      false,
			// Every delivery resolves and checks again, and no idle
			// connection is held for a customer's host.
			DisableKeepAlives: true,
		}},
	}
	return s
}

// Default returns the sender a server uses.
func Default() *HTTPSender { return New(Options{}) }

// CheckURL applies the registration rules with this sender's address rule.
func (s *HTTPSender) CheckURL(raw string) error { return CheckURL(raw, s.allowHTTP, s.allow) }

// noLocation removes Location from every redirect. A redirect is never
// followed, and net/http would turn one it cannot parse into an error that
// loses the status.
type noLocation struct{ next http.RoundTripper }

func (t noLocation) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err == nil && resp.StatusCode/100 == 3 {
		resp.Header.Del("Location")
	}
	return resp, err
}

// failure is an error that already has its reason.
type failure string

func (f failure) Error() string { return "webhook: " + string(f) }

// control is the last check: it sees the address of the socket about to connect.
func (s *HTTPSender) control(_, address string, _ syscall.RawConn) error {
	a, err := netip.ParseAddrPort(address)
	if err != nil || !s.allow(a.Addr().Unmap()) {
		return failure(ReasonBlockedAddress)
	}
	return nil
}

// dial resolves the host once, refuses it if any answer is not allowed, and
// connects to a checked address as a literal, so no second lookup can change
// where the request goes.
//
// The connection is given a deadline of its own: after a 101 net/http hands it
// over raw, where no context or client timeout reaches it. The dial context has
// lost the request's deadline (the transport detaches it), so this is s.timeout
// from the start of the dial.
func (s *HTTPSender) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, failure(ReasonConnect)
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = s.lookup(ctx, host); err != nil || len(ips) == 0 {
		return nil, failure(ReasonDNS)
	}
	checked := make([]netip.Addr, len(ips)) // ips belongs to the resolver
	for i, ip := range ips {
		checked[i] = ip.Unmap()
		if !s.allow(checked[i]) {
			return nil, failure(ReasonBlockedAddress)
		}
	}
	deadline, _ := ctx.Deadline() // set above
	d := net.Dialer{Timeout: connectTimeout, Control: s.control}
	for _, ip := range checked {
		var conn net.Conn
		if conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err != nil {
			continue
		}
		if err = conn.SetDeadline(deadline); err != nil {
			conn.Close()
			continue
		}
		return conn, nil
	}
	return nil, err
}

// Send makes one attempt. Of the response it keeps the status code only.
func (s *HTTPSender) Send(ctx context.Context, r Request) Result {
	if s.CheckURL(r.URL) != nil {
		return Result{Reason: ReasonBlockedAddress}
	}
	if len(r.Body) > maxRequestBody {
		return Result{Reason: ReasonConnect} // never sent
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var handshakeFailed atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				handshakeFailed.Store(true)
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return Result{Reason: ReasonConnect}
	}
	for key, value := range r.Header {
		req.Header.Set(key, value)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var f failure
		switch {
		case errors.As(err, &f):
			return Result{Reason: string(f)}
		case timedOut(err):
			return Result{Reason: ReasonTimeout}
		case handshakeFailed.Load():
			return Result{Reason: ReasonTLS}
		default:
			return Result{Reason: ReasonConnect}
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The body is the raw connection. Nothing in it is wanted.
		return Result{Status: resp.StatusCode, Reason: ReasonStatus}
	}
	// Read a little and throw it away. A receiver that stalls has not
	// answered in time; any other read error leaves the status standing.
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	result := Result{Status: resp.StatusCode}
	switch {
	// The body can end without an error although the time is over: a receiver
	// that sees the request given up ends its answer properly. If the caller
	// gave up first, ctx says cancelled, and that is not a timeout.
	case timedOut(err), timedOut(ctx.Err()):
		result.Reason = ReasonTimeout
	case resp.StatusCode/100 == 2:
	case resp.StatusCode/100 == 3:
		result.Reason = ReasonRedirect
	default:
		result.Reason = ReasonStatus
	}
	return result
}

func timedOut(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout()
}
