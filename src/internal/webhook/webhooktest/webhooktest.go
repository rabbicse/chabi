// Package webhooktest is a webhook receiver for tests: a TLS server on the
// loopback address, and a sender that may call it.
package webhooktest

import (
	"bytes"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"

	"github.com/rabbicse/chabi/src/internal/webhook"
)

// Recorded is one request the receiver got.
type Recorded struct {
	Header http.Header
	Body   []byte
}

// Receiver records every request and answers 200 unless told otherwise.
type Receiver struct {
	srv *httptest.Server

	mu          sync.Mutex
	requests    []Recorded
	connections int
	respond     http.HandlerFunc
}

// New starts a receiver that is closed when the test ends.
func New(t testing.TB) *Receiver {
	t.Helper()
	r := &Receiver{}
	r.Respond(http.StatusOK)
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	// Refused handshakes are what some tests are about; do not print them.
	r.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	r.srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.connections++
		}
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *Receiver) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.requests = append(r.requests, Recorded{Header: req.Header.Clone(), Body: body})
	respond := r.respond
	r.mu.Unlock()
	req.Body = io.NopCloser(bytes.NewReader(body))
	respond(w, req)
}

// URL is the receiver's address, an https URL with an IP literal.
func (r *Receiver) URL() string { return r.srv.URL }

// Addr is the address the receiver listens on.
func (r *Receiver) Addr() netip.Addr {
	return netip.MustParseAddrPort(r.srv.Listener.Addr().String()).Addr()
}

// Pool trusts the receiver's certificate, which is also valid for example.com
// and its subdomains.
func (r *Receiver) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(r.srv.Certificate())
	return pool
}

// Sender may call the receiver's address only, and trusts its certificate.
func (r *Receiver) Sender() *webhook.HTTPSender {
	own := r.Addr()
	return webhook.New(webhook.Options{
		Allow:   func(a netip.Addr) bool { return a == own },
		RootCAs: r.Pool(),
	})
}

// Requests returns what has arrived, oldest first.
func (r *Receiver) Requests() []Recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Recorded(nil), r.requests...)
}

// Connections counts the TCP connections accepted, with or without a request.
func (r *Receiver) Connections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connections
}

// Respond makes every later request be answered with status.
func (r *Receiver) Respond(status int) {
	r.RespondWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
}

// RespondWith makes h answer every later request.
func (r *Receiver) RespondWith(h http.HandlerFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.respond = h
}
