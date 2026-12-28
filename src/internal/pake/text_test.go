package pake_test

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/pake"
)

func TestTextEncoding(t *testing.T) {
	for n := 0; n <= 70; n++ {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(255 - 3*i)
		}
		text := pake.EncodeText(b)
		if strings.ContainsAny(text, "=+/") {
			t.Fatalf("length %d: %q is not unpadded base64url", n, text)
		}
		if got, ok := pake.DecodeText(text); !ok || !bytes.Equal(got, b) {
			t.Fatalf("length %d: decoded %x, %v; want %x", n, got, ok, b)
		}
	}

	// b needs padding, and its text has "_" ("/" in the standard alphabet).
	b := []byte{'k', 'e', '1', ':', 0xfb, 0xff, 0xbf}
	text, padded := pake.EncodeText(b), base64.URLEncoding.EncodeToString(b)
	if !strings.HasSuffix(padded, "==") || !strings.Contains(text, "_") {
		t.Fatalf("%q does not exercise padding and the URL alphabet", padded)
	}
	for _, good := range []string{text, padded} {
		if got, ok := pake.DecodeText(good); !ok || !bytes.Equal(got, b) {
			t.Errorf("DecodeText(%q) = %x, %v; want %x", good, got, ok, b)
		}
	}
	std := base64.StdEncoding.EncodeToString(b)
	for name, bad := range map[string]string{
		"the standard alphabet, padded":   std,
		"the standard alphabet, unpadded": strings.TrimRight(std, "="),
		"padding cut short":               padded[:len(padded)-1],
		"too much padding":                padded + "=",
		"a line break":                    text[:2] + "\n" + text[2:],
		"padding in the middle":           text[:2] + "=" + text[2:],
		"a space":                         text[:2] + " " + text[2:],
		"a trailing newline":              text + "\n",
	} {
		if got, ok := pake.DecodeText(bad); ok {
			t.Errorf("%s: DecodeText(%q) = %x, want refused", name, bad, got)
		}
	}
	// "-" too, which the standard alphabet writes as "+".
	if got, ok := pake.DecodeText("-_8"); !ok || !bytes.Equal(got, []byte{0xfb, 0xff}) {
		t.Errorf(`DecodeText("-_8") = %x, %v`, got, ok)
	}
	// The unused trailing bits of "-_9" are not zero: with "-_8" it would be a
	// second text for the same bytes.
	for _, bad := range []string{"+_8", "+/8", "+/8=", "-_9", "-_9="} {
		if got, ok := pake.DecodeText(bad); ok {
			t.Errorf("DecodeText(%q) = %x, want refused", bad, got)
		}
	}
	if got, ok := pake.DecodeText(""); !ok || len(got) != 0 {
		t.Errorf(`DecodeText("") = %x, %v; want empty, true`, got, ok)
	}
}
