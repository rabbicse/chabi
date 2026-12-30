package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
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

func TestCheckURL(t *testing.T) {
	const (
		notHTTPS = "must be an https URL"
		userInfo = "must not contain a user name or password"
		fragment = "must not contain a fragment"
		tooLong  = "is too long"
		noHost   = "must name a host"
		private  = "must not be a private, loopback or link-local address"
	)
	long := func(n int) string {
		const prefix = "https://hooks.example/"
		return prefix + strings.Repeat("a", n-len(prefix))
	}
	refused := []struct{ url, message string }{
		{"", notHTTPS},
		{"http://a.example/", notHTTPS},
		{"ftp://a.example/", notHTTPS},
		{"//a.example/x", notHTTPS},
		{"https:a.example", noHost},
		{"https://", noHost},
		{"https://:443/", noHost},
		{"https://%ff.example/", noHost},
		{"https://\uff11\uff12\uff17.0.0.1/", noHost},
		{"https://b\u00fccher.example/", noHost},
		{"https://user:pw@a.example/", userInfo},
		{"https://user@a.example/", userInfo},
		{"https://@a.example/", userInfo},
		{"https://a.example/#x", fragment},
		{"https://a.example/#", fragment},
		{"https://127.0.0.1/", private},
		{"https://[::1]/", private},
		{"https://[::ffff:127.0.0.1]/", private},
		{"https://[fe80::1%25eth0]/", private},
		{"https://10.1.2.3:8443/x", private},
		{"https://169.254.169.254/latest", private},
		{long(2049), tooLong},
		{"https://a.example:99999/", notHTTPS},
		{"https://a.example:0/", notHTTPS},
		{"https://a.example/\n", notHTTPS},
		{"https://a.exa\x00mple/", notHTTPS},
	}
	check := func(raw, message string, allowHTTP bool) {
		t.Helper()
		err := CheckURL(raw, allowHTTP, Public)
		var de *domain.Error
		if !errors.As(err, &de) {
			t.Errorf("CheckURL(%q) = %v, want %q", raw, err, message)
			return
		}
		if de.Code != "validation_failed" || de.Details["url"] != message {
			t.Errorf("CheckURL(%q) = %s %v, want validation_failed url %q", raw, de.Code, de.Details, message)
		}
	}
	for _, c := range refused {
		check(c.url, c.message, false)
	}
	for _, raw := range []string{
		"https://hooks.example/x?y=1", "https://hooks.example:8443/", "https://1.1.1.1/",
		"https://[2606:4700:4700::1111]/", long(2048),
		"https://xn--bcher-kva.example/", "https://hooks.example/b\u00fccher",
	} {
		if err := CheckURL(raw, false, Public); err != nil {
			t.Errorf("CheckURL(%q) = %v, want nil", raw, err)
		}
	}
	if err := CheckURL("http://hooks.example/", true, Public); err != nil {
		t.Errorf("CheckURL with allowHTTP = %v, want nil", err)
	}
	check("ftp://a.example/", notHTTPS, true)
	check("http://127.0.0.1/", private, true)

	// The address rule is the caller's.
	loopback := func(a netip.Addr) bool { return a.IsLoopback() }
	if err := CheckURL("https://127.0.0.1/", false, loopback); err != nil {
		t.Errorf("CheckURL with a wider rule = %v, want nil", err)
	}
}

func TestSignature(t *testing.T) {
	secret, other := []byte("whsec_first"), []byte("whsec_second")
	body := []byte(`{"version":1}`)
	at := time.Unix(1893499200, 0)
	const tolerance = 5 * time.Minute

	mac := func(key []byte, ts int64, b []byte) string {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(strconv.FormatInt(ts, 10) + "." + string(b)))
		return hex.EncodeToString(h.Sum(nil))
	}
	header := Signature([][]byte{secret}, at, body)
	if want := "t=1893499200,v1=" + mac(secret, at.Unix(), body); header != want {
		t.Fatalf("Signature = %q, want %q", header, want)
	}
	for name, now := range map[string]time.Time{
		"same time": at, "oldest": at.Add(tolerance), "newest": at.Add(-tolerance),
	} {
		if !Verify(secret, header, body, now, tolerance) {
			t.Errorf("%s: Verify = false, want true", name)
		}
	}

	v1 := "v1=" + mac(secret, at.Unix(), body)
	refused := []struct {
		name, header string
		secret, body []byte
		now          time.Time
	}{
		{"changed body", header, secret, []byte(`{"version":2}`), at},
		{"changed t", "t=1893499201," + v1, secret, body, at},
		{"another secret", header, other, body, at},
		{"too old", header, secret, body, at.Add(tolerance + time.Second)},
		{"too new", header, secret, body, at.Add(-tolerance - time.Second)},
		{"empty", "", secret, body, at},
		{"no t", v1, secret, body, at},
		{"no v1", "t=1893499200", secret, body, at},
		{"t not a number", "t=x," + v1, secret, body, at},
		{"two t", "t=1893499200," + header, secret, body, at},
		{"v1 not hex", "t=1893499200,v1=zz", secret, body, at},
		{"short v1", header[:len(header)-2], secret, body, at},
		{"unknown part", header + ",x=1", secret, body, at},
		{"part without =", header + ",junk", secret, body, at},
	}
	for _, c := range refused {
		if Verify(c.secret, c.header, c.body, c.now, tolerance) {
			t.Errorf("%s: Verify = true, want false", c.name)
		}
	}

	both := Signature([][]byte{other, secret}, at, body)
	if want := "t=1893499200,v1=" + mac(other, at.Unix(), body) + "," + v1; both != want {
		t.Fatalf("Signature with two secrets = %q, want %q", both, want)
	}
	for _, key := range [][]byte{secret, other} {
		if !Verify(key, both, body, at, tolerance) {
			t.Errorf("Verify with %s = false, want true", key)
		}
	}
}

func TestResultOK(t *testing.T) {
	if !(Result{Status: 204}).OK() {
		t.Error("a result with no reason is a success")
	}
	if (Result{Status: 500, Reason: ReasonStatus}).OK() {
		t.Error("a result with a reason is a failure")
	}
}
