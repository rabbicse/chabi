package smoke

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// This file is the one place that decides how a connection is made: which
// addresses are local, how they are reached without DNS, that no proxy is
// used, and whether a connection is TLS or plain text.

// isLocalHost reports whether host is the exact name localhost or a literal
// loopback IP address. Nothing else is local: not localhost.example.com, not
// the unspecified address 0.0.0.0, and not a name that only looks local.
func isLocalHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// dialContext is the final dial step of every connection. Tests replace it to
// see which addresses are really dialled.
var dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// dial connects to addr. The name localhost is dialled as 127.0.0.1 and then
// ::1 without asking DNS, so a resolver can never point it elsewhere.
func dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "localhost" {
		return dialContext(ctx, network, addr)
	}
	var last error
	for _, ip := range []string{"127.0.0.1", "::1"} {
		conn, err := dialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// NewHTTPClient returns a client that uses no proxy, never follows a redirect
// (the 3xx response is returned as it is, so nothing is sent to another
// host), keeps no connection alive, and connects with dial. It has no timeout
// of its own: the caller's context carries the deadline.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: dial,
			// With keep-alives off, bytes a server sends after a response
			// have no idle connection to be logged from. Bytes sent before
			// the request can still be logged by net/http, so the smoke
			// command also silences the library loggers.
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// grpcTarget is how every gRPC connection is made: the target, with a
// "passthrough:///" prefix so the name is never resolved, and the options for
// no proxy, plain text to a local address or verified TLS to a remote one
// (unless allowInsecure is set), and dialling with dial. DialGRPC and the
// disposable journeys both use it, so the rules exist once.
func grpcTarget(addr string, allowInsecure bool) (string, []grpc.DialOption, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, errors.New("the gRPC address must be host:port")
	}
	creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	if isLocalHost(host) || allowInsecure {
		creds = insecure.NewCredentials()
	}
	return "passthrough:///" + addr, []grpc.DialOption{
		grpc.WithTransportCredentials(creds), grpc.WithNoProxy(), grpc.WithContextDialer(
			func(ctx context.Context, a string) (net.Conn, error) { return dial(ctx, "tcp", a) }),
	}, nil
}

// DialGRPC opens a gRPC connection to addr (host:port) with the same rules:
// no proxy, no DNS for local names, plain text to a local address, verified
// TLS to a remote one unless allowInsecure is set. The connection is made on
// the first call, which carries the caller's deadline.
func DialGRPC(addr string, allowInsecure bool) (*grpc.ClientConn, error) {
	target, opts, err := grpcTarget(addr, allowInsecure)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(target, opts...)
}
