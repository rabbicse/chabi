package service_test

import (
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

func TestServiceRefusesPasskeysWithoutWebAuthn(t *testing.T) {
	_, err := service.New(memory.New(), testutil.KeyRing(t), nil, service.Options{Issuer: "https://id.test", Passkeys: true}, nil)
	if err == nil {
		t.Fatal("Passkeys without WebAuthn was accepted")
	}
	svc, err := service.New(memory.New(), testutil.KeyRing(t), nil, service.Options{Issuer: "https://id.test", Passkeys: true, WebAuthn: fidotest.Verifier{}}, nil)
	if err != nil || !svc.PasskeysEnabled() {
		t.Fatalf("with a verifier: %v", err)
	}
	svc, err = service.New(memory.New(), testutil.KeyRing(t), nil, service.Options{Issuer: "https://id.test", WebAuthn: fidotest.Verifier{}}, nil)
	if err != nil || svc.PasskeysEnabled() {
		t.Fatalf("switch off: %v", err)
	}
}
