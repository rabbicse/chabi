// Package webhook sends audit events to endpoints that a tenant or the root
// administrator registered: the rules a target URL and address must pass, and
// the signature on each request. It uses only the standard library.
//
// Every target is untrusted. A URL that fails a rule is refused, and a failed
// delivery is reported as a short fixed reason with at most the status code:
// never a response body, header or network error text.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// Why a delivery failed. These are all that is kept besides the status code.
const (
	ReasonBlockedAddress    = "blocked_address"
	ReasonDNS               = "dns"
	ReasonConnect           = "connect"
	ReasonTLS               = "tls"
	ReasonTimeout           = "timeout"
	ReasonRedirect          = "redirect"
	ReasonStatus            = "status"
	ReasonEndpointNotActive = "endpoint_not_active"
	ReasonSecretUnreadable  = "secret_unreadable"
)

const maxURL = 2048

// Request is one delivery attempt.
type Request struct {
	URL    string
	Header map[string]string
	Body   []byte
}

// Result is what is kept of an attempt. It has no field for response data.
type Result struct {
	Status int
	Reason string // empty on success, else one of the Reason constants
}

// OK reports whether the receiver accepted the request.
func (r Result) OK() bool { return r.Reason == "" }

// Sender checks and calls webhook targets.
type Sender interface {
	CheckURL(raw string) error
	Send(ctx context.Context, r Request) Result
}

// CheckURL applies the rules for registering a target. allow is the address
// rule for an IP literal and must not be nil. A host must be plain ASCII (an
// internationalised name is given as punycode). A host name is not resolved
// here: what it resolves to is checked when it is called.
func CheckURL(raw string, allowHTTP bool, allow func(netip.Addr) bool) error {
	refuse := func(message string) error { return domain.Invalid("url", message) }
	const notHTTPS = "must be an https URL"
	if len(raw) > maxURL {
		return refuse("is too long")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return refuse(notHTTPS)
	}
	if u.User != nil {
		return refuse("must not contain a user name or password")
	}
	// url.Parse drops an empty fragment, so look at the text.
	if strings.Contains(raw, "#") {
		return refuse("must not contain a fragment")
	}
	if u.Hostname() == "" || !plainASCII(u.Hostname()) {
		return refuse("must name a host")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return refuse(notHTTPS)
		}
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !allow(a) {
		return refuse("must not be a private, loopback or link-local address")
	}
	return nil
}

// plainASCII reports whether s holds printable ASCII only.
func plainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// Signature returns the Chabi-Signature header: the time of the attempt and,
// for each secret in order, HMAC-SHA256 over "<unix time>.<body>".
func Signature(secrets [][]byte, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	header := "t=" + ts
	for _, secret := range secrets {
		header += ",v1=" + hex.EncodeToString(sign(secret, ts, body))
	}
	return header
}

// Verify is the receiver's check: a well-formed header, a time within tolerance
// of now, and a v1 value made with secret.
func Verify(secret []byte, header string, body []byte, now time.Time, tolerance time.Duration) bool {
	var ts string
	var values []string
	for _, part := range strings.Split(header, ",") {
		switch key, value, _ := strings.Cut(part, "="); {
		case key == "t" && ts == "" && value != "":
			ts = value
		case key == "v1":
			values = append(values, value)
		default:
			return false
		}
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if age := now.Sub(time.Unix(unix, 0)); age > tolerance || age < -tolerance {
		return false
	}
	want := sign(secret, ts, body)
	ok := false
	for _, value := range values {
		if got, err := hex.DecodeString(value); err == nil && hmac.Equal(got, want) {
			ok = true
		}
	}
	return ok
}

func sign(secret []byte, ts string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return mac.Sum(nil)
}
