package netguard

import (
	"net/netip"
	"testing"
)

func TestPublicAddressTable(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "100.127.255.255", "0.0.0.0", "0.1.2.3", "192.0.0.1", "192.0.2.1",
		"198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"::ffff:169.254.169.254", "64:ff9b::7f00:1", "64:ff9b:1::1", "2001::1", "2001:db8::1", "2002:7f00:1::1",
		"fe80::1%eth0", "2606:4700:4700::1111%eth0",
		// Outside 2000::/3, so not IPv6 global unicast, or a newer documentation range.
		"::7f00:1", "fec0::1", "100::1", "5f00::1", "4000::1", "3fff::1",
		"168.63.129.16", "::ffff:168.63.129.16", "192.88.99.0",
		// The far end of each refused range, to pin its width.
		"0.255.255.255", "10.255.255.255", "127.255.255.255", "169.254.255.255", "192.0.0.255",
		"192.0.2.255", "192.88.99.255", "192.168.255.255", "198.51.100.255", "203.0.113.255",
		"239.255.255.255", "248.0.0.1", "2001:20::1", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:fff::1",
	}
	for _, s := range refused {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("Public(%s) = true, want false", s)
		}
	}
	allowed := []string{
		"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.1",
		"2606:4700:4700::1111", "2a00:1450:4001::1", "::ffff:8.8.8.8",
		// Next to a refused range.
		"168.63.129.15", "168.63.129.17", "192.88.98.255", "192.88.100.0", "2001:200::1", "3fff:1000::1",
	}
	for _, s := range allowed {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("Public(%s) = false, want true", s)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("Public(zero address) = true, want false")
	}
}
