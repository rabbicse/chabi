package pake

import (
	"encoding/base64"
	"strings"
)

// The text form of the protocol's messages and records, for transports that
// carry them in text: base64url (RFC 4648 section 5) without padding. OPAQUE
// sign-in is experimental, off by default, not independently reviewed.

// EncodeText encodes b as base64url without padding.
func EncodeText(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeText decodes base64url, padding optional but correct when present.
// Line breaks, which Go's decoder would skip, are refused like any other
// character outside the alphabet. It returns false for anything else.
func DecodeText(value string) ([]byte, bool) {
	data := strings.TrimRight(value, "=")
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	enc := base64.RawURLEncoding.Strict()
	if len(data) != len(value) {
		enc = base64.URLEncoding.Strict()
	}
	b, err := enc.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return b, true
}
