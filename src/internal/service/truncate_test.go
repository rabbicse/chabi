package service

import (
	"strings"
	"testing"
)

// What truncate returns is stored in text columns, which refuse anything that
// is not UTF-8, whatever the caller sent.
func TestTruncateKeepsValidUTF8(t *testing.T) {
	long := strings.Repeat("a", 255)
	for in, want := range map[string]string{
		"agent":             "agent",
		"agent \xff\xfe":    "agent \uFFFD",
		long + "é":          long,           // the cut would split "é"
		long + "a" + "é":    long + "a",     // the cut falls between characters
		long[1:] + "é":      long[1:] + "é", // exactly the limit
		long[:253] + "\xff": long[:253] + "\uFFFD",
		long + "\xff":       long, // the replacement is three bytes: no room
	} {
		if got := truncate(in, 256); got != want {
			t.Errorf("truncate(%q) = %q, want %q", in, got, want)
		}
	}
}
