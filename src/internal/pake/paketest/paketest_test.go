package paketest_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
)

var _ pake.Server = paketest.Server{}

func TestServerRoundTrip(t *testing.T) {
	s, id := paketest.Server{}, []byte("credential-1")

	response, err := s.RegistrationResponse(id, paketest.RegistrationRequest())
	if err != nil {
		t.Fatal(err)
	}
	upload, ok := paketest.Upload(response)
	if !ok {
		t.Fatalf("Upload(%q) failed", response)
	}
	record, err := s.CheckRecord(upload)
	if err != nil {
		t.Fatal(err)
	}

	ke1 := paketest.KE1()
	ke2, mac, err := s.StartLogin(id, record, ke1)
	if err != nil {
		t.Fatal(err)
	}
	ke3, ok := paketest.KE3(ke2, ke1)
	if !ok {
		t.Fatalf("KE3(%q) failed", ke2)
	}
	if err := s.FinishLogin(ke3, mac); err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		err  error
		want error
	}{
		"a wrong proof":                 {s.FinishLogin(make([]byte, 32), mac), pake.ErrAuthentication},
		"a short proof":                 {s.FinishLogin(ke3[:31], mac), pake.ErrBadMessage},
		"a request without the prefix":  {second(s.RegistrationResponse(id, []byte("x"))), pake.ErrBadMessage},
		"an upload without the prefix":  {second(s.CheckRecord([]byte("x"))), pake.ErrBadMessage},
		"a ke1 without the prefix":      {third(s.StartLogin(id, record, []byte("x"))), pake.ErrBadMessage},
		"a fake ke1 without the prefix": {third(s.StartFakeLogin(id, []byte("x"))), pake.ErrBadMessage},
	} {
		if !errors.Is(c.err, c.want) {
			t.Errorf("%s: got %v, want %v", name, c.err, c.want)
		}
	}
	if _, ok := paketest.Upload([]byte("x")); ok {
		t.Error("Upload took a response without the prefix")
	}
	if _, ok := paketest.KE3([]byte("x"), ke1); ok {
		t.Error("KE3 took a ke2 without the prefix")
	}

	fake, fakeMAC, err := s.StartFakeLogin([]byte("nobody"), ke1)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := s.StartFakeLogin([]byte("nobody"), ke1)
	if err != nil || !bytes.Equal(fake, again) {
		t.Fatalf("one fake ID gave two answers: %x, %x, %v", fake, again, err)
	}
	proof, ok := paketest.KE3(fake, ke1)
	if !ok {
		t.Fatalf("KE3(%q) failed", fake)
	}
	if err := s.FinishLogin(proof, fakeMAC); err != nil {
		t.Fatal(err)
	}

	// Every call returns a copy of its own, so a test may change one.
	paketest.KE1()[0], paketest.RegistrationRequest()[0] = 0, 0
	if !bytes.HasPrefix(paketest.KE1(), []byte("ke1:")) || !bytes.HasPrefix(paketest.RegistrationRequest(), []byte("reg1:")) {
		t.Fatal("KE1 or RegistrationRequest is shared between calls")
	}
}

func second(_ []byte, err error) error   { return err }
func third(_, _ []byte, err error) error { return err }
