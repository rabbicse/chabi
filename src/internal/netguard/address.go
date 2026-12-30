// Package netguard says which addresses a server may connect to when someone
// else chose the destination.
package netguard

import "net/netip"

// ipv6GlobalUnicast is the only IPv6 space that is public. Loopback, unique
// local, link-local, multicast and the NAT64 prefixes are all outside it.
var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// blocked lists the ranges that are refused although they are, by form, unicast
// addresses, together with the private and local ones.
var blocked = prefixes(
	"0.0.0.0/8",        // "this network"
	"10.0.0.0/8",       // private
	"100.64.0.0/10",    // carrier-grade NAT
	"127.0.0.0/8",      // loopback
	"169.254.0.0/16",   // link-local, including cloud metadata
	"172.16.0.0/12",    // private
	"168.63.129.16/32", // Azure platform address
	"192.0.0.0/24",     // IETF protocol assignments
	"192.0.2.0/24",     // documentation
	"192.88.99.0/24",   // 6to4 relay (deprecated)
	"192.168.0.0/16",   // private
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // documentation
	"203.0.113.0/24",   // documentation
	"240.0.0.0/4",      // reserved, including broadcast
	"2001::/23",        // IETF protocol assignments, including Teredo
	"2001:db8::/32",    // documentation
	"2002::/16",        // 6to4
	"3fff::/20",        // documentation
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Public reports whether the server may call a. An IPv4 address mapped into
// IPv6 is judged as the IPv4 address. An address with a zone is refused.
func Public(a netip.Addr) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	// False for the zero Addr, unspecified, loopback, link-local and multicast.
	if !a.IsGlobalUnicast() {
		return false
	}
	if a.Is6() && !ipv6GlobalUnicast.Contains(a) {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
