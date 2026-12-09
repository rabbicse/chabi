package service

import (
	"net"
	"net/url"
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
)

const (
	maxWebAuthnOrigins = 20
	androidOriginPre   = "android:apk-key-hash:"
)

// WebAuthnEnabled reports whether security keys are on (a verifier is wired).
// While it is off, every WebAuthn method answers ErrNotFound.
func (s *Service) WebAuthnEnabled() bool { return s.webauthn != nil }

// PasskeysEnabled reports whether CHABI_PASSKEYS is on.
func (s *Service) PasskeysEnabled() bool { return s.passkeys }

// validateWebAuthnRP checks an application's relying party. Both values empty
// means WebAuthn is off for it; exactly one set is an error.
func validateWebAuthnRP(rpID string, origins []string) error {
	_, err := canonicalWebAuthnOrigins(rpID, origins)
	return err
}

// canonicalWebAuthnOrigins validates the pair and returns the origins in
// canonical form scheme://host[:port].
func canonicalWebAuthnOrigins(rpID string, origins []string) ([]string, error) {
	if err := validateWebAuthnPair(rpID, origins); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(origins))
	for _, o := range origins {
		c, ok := canonicalWebAuthnOrigin(rpID, o)
		if !ok {
			return nil, domain.Invalid("webauthn_origins", "each origin must be https://<host>[:port] with the host the RP ID or a subdomain of it, http://localhost for localhost, or android:apk-key-hash:<hash>")
		}
		out = append(out, c)
	}
	return out, nil
}

func validateWebAuthnPair(rpID string, origins []string) error {
	if len(origins) > maxWebAuthnOrigins {
		return domain.Invalid("webauthn_origins", "at most 20 origins")
	}
	if rpID == "" && len(origins) == 0 {
		return nil
	}
	if rpID == "" {
		return domain.Invalid("webauthn_rp_id", "is required when webauthn_origins is set")
	}
	if !validRPID(rpID) {
		return domain.Invalid("webauthn_rp_id", "must be a lowercase host name with at least two labels (or localhost), with no scheme, port or path")
	}
	if len(origins) == 0 {
		return domain.Invalid("webauthn_origins", "is required when webauthn_rp_id is set")
	}
	return nil
}

func validRPID(id string) bool {
	if len(id) > 253 || net.ParseIP(id) != nil {
		return false
	}
	labels := strings.Split(id, ".")
	if len(labels) < 2 && id != "localhost" {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func canonicalWebAuthnOrigin(rpID, o string) (string, bool) {
	if hash, ok := strings.CutPrefix(o, androidOriginPre); ok {
		if len(hash) != 43 {
			return "", false
		}
		for _, c := range hash {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
		return o, true
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" || strings.HasSuffix(o, "/") {
		return "", false
	}
	host, port := u.Hostname(), u.Port()
	if host != strings.ToLower(host) || !validRPID(host) {
		return "", false
	}
	if port != "" {
		n := 0
		for _, c := range port {
			if c < '0' || c > '9' || len(port) > 5 {
				return "", false
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 65535 || port[0] == '0' {
			return "", false
		}
	}
	switch u.Scheme {
	case "https":
		if host != rpID && !strings.HasSuffix(host, "."+rpID) {
			return "", false
		}
	case "http":
		if rpID != "localhost" || host != "localhost" {
			return "", false
		}
	default:
		return "", false
	}
	if port != "" {
		return u.Scheme + "://" + host + ":" + port, true
	}
	return u.Scheme + "://" + host, true
}
