package server

import (
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
)

func TestPasskeysNeedWebAuthn(t *testing.T) {
	err := passkeysCheck(&config.Config{Passkeys: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "CHABI_PASSKEYS") {
		t.Errorf("on without a verifier: %v", err)
	}
	if err := passkeysCheck(&config.Config{Passkeys: true}, fidotest.Verifier{}); err != nil {
		t.Errorf("on with a verifier: %v", err)
	}
	if err := passkeysCheck(&config.Config{}, nil); err != nil {
		t.Errorf("off: %v", err)
	}
}
