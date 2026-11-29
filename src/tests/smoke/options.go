// Package smoke checks a running CHABI from the outside, with only its
// network APIs. A read-only run sends no credentials and changes nothing. A
// disposable run also runs the journeys against a throwaway local server, with
// its admin key.
package smoke

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

// Options says what to check and how.
type Options struct {
	// HTTPURL is the server's base URL. GRPCAddr is its gRPC host:port.
	HTTPURL, GRPCAddr string
	// Version and Issuer are what the server must report.
	Version, Issuer string
	// GraphQL and GRPC turn on the checks of those APIs.
	GraphQL, GRPC bool
	// AllowInsecure permits plain HTTP and plain-text gRPC to a remote host.
	AllowInsecure bool
	// Disposable is for a throwaway server the run may change. It needs the
	// admin key and a local target.
	Disposable bool
	AdminKey   string
	// Timeout covers the whole run: connecting, reading and every check.
	Timeout time.Duration
}

// Validate refuses options that are incomplete or unsafe. Its errors are fixed
// texts: they never repeat a URL, an address or the admin key.
func (o Options) Validate() error {
	if o.HTTPURL == "" {
		return errors.New("the HTTP URL is required")
	}
	if o.Version == "" {
		return errors.New("the expected version is required")
	}
	if o.Issuer == "" {
		return errors.New("the expected issuer is required")
	}
	if o.Timeout <= 0 {
		return errors.New("the timeout must be positive")
	}
	u, err := url.Parse(o.HTTPURL)
	if err != nil || u.Hostname() == "" {
		return errors.New("the HTTP URL is not a valid URL with a host")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("the HTTP URL must use http or https")
	}
	if u.User != nil {
		return errors.New("the HTTP URL must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.Contains(o.HTTPURL, "?") || strings.Contains(o.HTTPURL, "#") {
		return errors.New("the HTTP URL must not have a query or a fragment")
	}
	if u.Scheme == "http" && !isLocalHost(u.Hostname()) && !o.AllowInsecure {
		return errors.New("plain HTTP to a remote host needs the allow-insecure option")
	}
	if o.GRPC {
		if o.GRPCAddr == "" {
			return errors.New("the gRPC address is required")
		}
		if _, _, err := net.SplitHostPort(o.GRPCAddr); err != nil {
			return errors.New("the gRPC address must be host:port")
		}
	}
	if o.Disposable {
		if o.AdminKey == "" {
			return errors.New("disposable mode needs the admin key")
		}
		if !isLocalHost(u.Hostname()) {
			return errors.New("disposable mode only accepts a local HTTP target")
		}
		if o.GRPC {
			if host, _, _ := net.SplitHostPort(o.GRPCAddr); !isLocalHost(host) {
				return errors.New("disposable mode only accepts a local gRPC target")
			}
		}
	}
	return nil
}
