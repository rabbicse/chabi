package security

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The SHA-1 vectors of RFC 6238 appendix B. The RFC prints eight digits; a
// six-digit code is the last six of them.
func TestTOTPMatchesRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		if got := TOTPCode(secret, TOTPStep(time.Unix(unix, 0))); got != want[2:] {
			t.Errorf("at %d: got %s, want %s", unix, got, want[2:])
		}
	}
}

func TestMatchTOTPAcceptsOneStepEitherSide(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	current := TOTPStep(now)
	for offset := int64(-3); offset <= 3; offset++ {
		step, ok := MatchTOTP(secret, TOTPCode(secret, current+offset), now)
		if want := offset >= -1 && offset <= 1; ok != want {
			t.Errorf("offset %d: accepted=%v, want %v", offset, ok, want)
		} else if ok && step != current+offset {
			t.Errorf("offset %d: matched step %d, want %d", offset, step, current+offset)
		}
	}
}

func TestMatchTOTPRejectsMalformedCodes(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	good := TOTPCode(secret, TOTPStep(now))
	for _, code := range []string{"", good[:5], good + "0", " " + good, "-" + good[1:], "٠٠٥٩٢٤", strings.Repeat("0", 4096)} {
		if _, ok := MatchTOTP(secret, code, now); ok {
			t.Errorf("accepted %.20q", code)
		}
	}
	// With no secret, anyone could work out the code.
	for _, short := range [][]byte{nil, {}, []byte("short")} {
		if _, ok := MatchTOTP(short, TOTPCode(short, TOTPStep(now)), now); ok {
			t.Errorf("accepted a code for a %d-byte secret", len(short))
		}
	}
}

func TestTOTPSecretAndURI(t *testing.T) {
	a, b := NewTOTPSecret(), NewTOTPSecret()
	if len(a) != 20 || string(a) == string(b) {
		t.Fatalf("secrets must be 20 random bytes")
	}
	u, err := url.Parse(TOTPURI(a, "Acme: R&D", "user+tag@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	// A colon separates the issuer from the account, so the issuer cannot hold one.
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Acme R&D:user+tag@example.com" {
		t.Errorf("unexpected label in %s://%s%s", u.Scheme, u.Host, u.Path)
	}
	if q.Get("issuer") != "Acme R&D" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("unexpected parameters: issuer=%q algorithm=%q digits=%q period=%q",
			q.Get("issuer"), q.Get("algorithm"), q.Get("digits"), q.Get("period"))
	}
	if strings.Contains(u.RawQuery, "+") {
		t.Error("spaces must be %20: authenticator apps show a + as it is")
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(q.Get("secret"))
	if err != nil || string(raw) != string(a) || EncodeTOTPSecret(a) != q.Get("secret") {
		t.Error("the URI does not carry the secret")
	}
}

func TestRecoveryCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		code := NewRecoveryCode()
		if len(code) != 19 || strings.Count(code, "-") != 3 || seen[code] {
			t.Fatalf("a code must be unique and look like XXXX-XXXX-XXXX-XXXX")
		}
		seen[code] = true
		norm, ok := NormalizeRecoveryCode(code)
		if !ok || len(norm) != 16 {
			t.Fatal("a generated code was not recognised")
		}
		typed, ok := NormalizeRecoveryCode("  " + strings.ToLower(strings.ReplaceAll(code, "-", " ")) + " ")
		if !ok || typed != norm {
			t.Fatal("case, spaces and dashes must not matter")
		}
	}
	for _, bad := range []string{"", "123456", "AAAA-AAAA-AAAA-AAA", "AAAA-AAAA-AAAA-AAAAA", "AAAA-AAAA-AAAA-AAA1", strings.Repeat("A", 4096)} {
		if _, ok := NormalizeRecoveryCode(bad); ok {
			t.Errorf("accepted %.24q", bad)
		}
	}
}

func TestVaultBindsValuesToTheirContext(t *testing.T) {
	v, err := NewVault(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("a secret value")
	sealed := v.Seal("totp", "tenant/user/1", plain)
	if strings.Contains(sealed, string(plain)) || sealed == v.Seal("totp", "tenant/user/1", plain) {
		t.Error("values must be encrypted with a fresh nonce")
	}
	if got, err := v.Open("totp", "tenant/user/1", sealed); err != nil || string(got) != string(plain) {
		t.Errorf("got %q, %v", got, err)
	}

	other, _ := NewVault(strings.Repeat("x", 32))
	flip := "A"
	if strings.HasSuffix(sealed[:10], "A") {
		flip = "B"
	}
	for name, open := range map[string]func() ([]byte, error){
		"another user":    func() ([]byte, error) { return v.Open("totp", "tenant/user/2", sealed) },
		"another purpose": func() ([]byte, error) { return v.Open("challenge", "tenant/user/1", sealed) },
		"another key":     func() ([]byte, error) { return other.Open("totp", "tenant/user/1", sealed) },
		"changed":         func() ([]byte, error) { return v.Open("totp", "tenant/user/1", sealed[:9]+flip+sealed[10:]) },
		"cut short":       func() ([]byte, error) { return v.Open("totp", "tenant/user/1", sealed[:8]) },
		"empty":           func() ([]byte, error) { return v.Open("totp", "tenant/user/1", "") },
		"not base64":      func() ([]byte, error) { return v.Open("totp", "tenant/user/1", "!!!") },
	} {
		if got, err := open(); err == nil || got != nil {
			t.Errorf("%s: the value was opened", name)
		}
	}
}

func TestVaultMACDependsOnEveryInput(t *testing.T) {
	v, _ := NewVault(strings.Repeat("k", 32))
	other, _ := NewVault(strings.Repeat("x", 32))
	base := v.MAC("recovery", "user", "code")
	if base != v.MAC("recovery", "user", "code") {
		t.Error("the same input must give the same value")
	}
	for name, got := range map[string]string{
		"key": other.MAC("recovery", "user", "code"), "purpose": v.MAC("password", "user", "code"),
		"user": v.MAC("recovery", "user2", "code"), "value": v.MAC("recovery", "user", "code2"),
		"boundary": v.MAC("recovery", "userc", "ode"), "nul boundary": v.MAC("recovery", "user\x00code"),
	} {
		if got == base {
			t.Errorf("changing the %s did not change the value", name)
		}
	}
}

func TestVaultNeedsAStrongKey(t *testing.T) {
	for _, secret := range []string{"", "short", strings.Repeat("k", 31)} {
		if v, err := NewVault(secret); err == nil || v != nil {
			t.Errorf("accepted a %d-character key", len(secret))
		}
	}
}
