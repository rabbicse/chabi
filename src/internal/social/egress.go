// What a URL named by a tenant may be, and where the client may connect for it.
//
// A URL must be https, with a host and without user info or a fragment. The
// address is checked when connecting, on the address the socket is about to
// use, so it holds after DNS, however the name is written and when a name
// changes between two lookups. Only public addresses pass; no proxy is used and
// no redirect is followed. Only code linked into a binary can relax these rules
// (NewWithEgress); no configuration does.

package social

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Egress relaxes the rules for tenant-named URLs, for tests. The zero value is
// strict.
type Egress struct {
	// AllowHTTP accepts http URLs besides https ones.
	AllowHTTP bool
	// Allow, when not nil, decides which addresses may be connected to instead
	// of PublicAddress.
	Allow func(netip.Addr) bool
}

// ReasonAddressBlocked is the Failure reason for a refused address.
const ReasonAddressBlocked = "provider_address_blocked"

const maxIssuerLen = 255

var errAddressBlocked = errors.New("social: address not allowed")

// nonPublic are the ranges PublicAddress refuses on top of the ones netip
// names.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// PublicAddress reports whether a is an address on the public internet.
func PublicAddress(a netip.Addr) bool {
	a = a.Unmap()
	// A prefix never contains a zoned address, so a zone would pass the list.
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// checkURL reports whether raw is a URL the guarded client may be asked for.
func (c *Client) checkURL(raw string, max int) bool {
	if len(raw) > max || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !c.egress.AllowHTTP) {
		return false
	}
	return u.Opaque == "" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// CheckIssuer returns a *Failure unless issuer may be used as a provider's
// issuer URL. The string is used as written.
func (c *Client) CheckIssuer(issuer string) error {
	// A "?" anywhere starts a query, an empty one included.
	if !c.checkURL(issuer, maxIssuerLen) || strings.Contains(issuer, "?") {
		return fail("issuer_invalid")
	}
	return nil
}

// control runs after DNS, for every address the dialer is about to connect to.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errAddressBlocked
	}
	allow := c.egress.Allow
	if allow == nil {
		allow = PublicAddress
	}
	if !allow(ap.Addr().Unmap()) {
		return errAddressBlocked
	}
	return nil
}

// newGuarded is the client for tenant-named URLs.
func (c *Client) newGuarded(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			// Through a proxy the dialer would check the proxy's address, not
			// the provider's.
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second, Control: c.control}).DialContext,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  10 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:      true,
		},
	}
}
