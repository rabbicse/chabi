package fidotest_test

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
)

func TestVerifier(t *testing.T) {
	var v fido.Verifier = fidotest.Verifier{}
	rp := fido.RP{ID: "example.com", Origins: []string{"https://example.com"}}
	challenge := []byte("0123456789abcdef0123456789abcdef")
	enc := base64.RawURLEncoding.EncodeToString(challenge)
	var co fido.CreationOptions
	co.Challenge = enc
	ro := fido.RequestOptions{Challenge: enc}
	id := []byte("cred-1")

	cred, err := v.VerifyRegistration(rp, challenge, []byte("u"), fidotest.Registration("https://example.com", co, id))
	if err != nil || string(cred.ID) != "cred-1" {
		t.Fatalf("registration: %v, %v", cred, err)
	}
	n, uv, err := v.VerifyAssertion(rp, challenge, *cred, fidotest.Assertion("https://example.com", ro, id, 7))
	if err != nil || n != 7 || !uv {
		t.Fatalf("assertion: %d %v %v", n, uv, err)
	}

	other := []byte("ffffffffffffffffffffffffffffffff")
	for name, f := range map[string]func() error{
		"registration, wrong challenge": func() error {
			_, err := v.VerifyRegistration(rp, other, nil, fidotest.Registration("https://example.com", co, id))
			return err
		},
		"registration, wrong origin": func() error {
			_, err := v.VerifyRegistration(rp, challenge, nil, fidotest.Registration("https://evil.com", co, id))
			return err
		},
		"assertion, wrong challenge": func() error {
			_, _, err := v.VerifyAssertion(rp, other, *cred, fidotest.Assertion("https://example.com", ro, id, 1))
			return err
		},
		"assertion, wrong origin": func() error {
			_, _, err := v.VerifyAssertion(rp, challenge, *cred, fidotest.Assertion("https://evil.com", ro, id, 1))
			return err
		},
		"assertion, wrong id": func() error {
			_, _, err := v.VerifyAssertion(rp, challenge, *cred, fidotest.Assertion("https://example.com", ro, []byte("cred-2"), 1))
			return err
		},
		"garbage": func() error {
			_, _, err := v.VerifyAssertion(rp, challenge, *cred, []byte("{"))
			return err
		},
	} {
		if err := f(); !errors.Is(err, fido.ErrBadResponse) {
			t.Errorf("%s: got %v", name, err)
		}
	}

	called := 0
	fidotest.Verifier{OnVerify: func() { called++ }}.VerifyAssertion(rp, challenge, *cred, []byte("{"))
	if called != 1 {
		t.Errorf("OnVerify called %d times", called)
	}
}

func TestResponseID(t *testing.T) {
	id, err := fido.ResponseID([]byte(`{"id":"Y3JlZA","type":"public-key"}`))
	if err != nil || string(id) != "cred" {
		t.Fatalf("%q, %v", id, err)
	}
	for _, bad := range []string{`{}`, `{"id":"!!"}`, `x`, `{"id":""}`} {
		if _, err := fido.ResponseID([]byte(bad)); !errors.Is(err, fido.ErrBadResponse) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestFakePasskey(t *testing.T) {
	var v fido.Verifier = fidotest.Verifier{}
	rp := fido.RP{ID: "example.com", Origins: []string{"https://example.com"}}
	challenge := []byte("0123456789abcdef0123456789abcdef")
	no := false
	p := fidotest.Passkey{Origin: "https://example.com", Challenge: base64.RawURLEncoding.EncodeToString(challenge),
		CredID: []byte("cred-1"), UserHandle: []byte("handle-1"), SignCount: 7,
		BackupEligible: true, BackupState: true, CredProps: &no}

	cred, err := v.VerifyRegistration(rp, challenge, p.UserHandle, p.Registration())
	if err != nil || string(cred.ID) != "cred-1" || cred.SignCount != 7 ||
		!cred.UserVerified || !cred.BackupEligible || !cred.BackupState {
		t.Fatalf("registration: %+v, %v", cred, err)
	}
	if rk, reported := fido.ReportedDiscoverable(p.Registration()); rk || !reported {
		t.Errorf("credProps: %v, %v", rk, reported)
	}
	a, err := v.VerifyPasskey(rp, challenge, *cred, p.Assertion())
	if err != nil || a.SignCount != 7 || !a.UserVerified || !a.BackupEligible || !a.BackupState ||
		string(a.UserHandle) != "handle-1" {
		t.Fatalf("assertion: %+v, %v", a, err)
	}

	plain := p
	plain.NoUV, plain.BackupEligible, plain.BackupState, plain.UserHandle, plain.CredProps = true, false, false, nil, nil
	cred2, err := v.VerifyRegistration(rp, challenge, nil, plain.Registration())
	if err != nil || cred2.UserVerified || cred2.BackupEligible || cred2.BackupState {
		t.Fatalf("plain registration: %+v, %v", cred2, err)
	}
	if _, reported := fido.ReportedDiscoverable(plain.Registration()); reported {
		t.Error("credProps reported though not set")
	}
	a, err = v.VerifyPasskey(rp, challenge, *cred, plain.Assertion())
	if err != nil || a.UserVerified || a.BackupEligible || a.BackupState || a.UserHandle != nil {
		t.Fatalf("plain assertion: %+v, %v", a, err)
	}

	for name, edit := range map[string]func(*fidotest.Passkey){
		"wrong challenge": func(p *fidotest.Passkey) { p.Challenge = "other" },
		"wrong origin":    func(p *fidotest.Passkey) { p.Origin = "https://evil.com" },
		"wrong id":        func(p *fidotest.Passkey) { p.CredID = []byte("cred-2") },
	} {
		bad := p
		edit(&bad)
		if a, err := v.VerifyPasskey(rp, challenge, *cred, bad.Assertion()); a != nil || !errors.Is(err, fido.ErrBadResponse) {
			t.Errorf("%s: got %+v, %v", name, a, err)
		}
	}
}
