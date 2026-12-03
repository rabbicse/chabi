package server

import (
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
)

func TestWebAuthnFromAnExtension(t *testing.T) {
	plain := Extension{Name: "grpc"}
	one := Extension{Name: "webauthn", WebAuthn: fidotest.Verifier{}}
	two := Extension{Name: "other", WebAuthn: fidotest.Verifier{}}

	v, err := webauthnVerifier([]Extension{plain, one})
	if err != nil || v == nil {
		t.Fatalf("one provider: %v, %v", v, err)
	}
	var _ fido.Verifier = v
	if v, err := webauthnVerifier([]Extension{plain}); v != nil || err != nil {
		t.Errorf("none: %v, %v", v, err)
	}
	_, err = webauthnVerifier([]Extension{one, two})
	if err == nil || !strings.Contains(err.Error(), `"webauthn"`) || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("two providers: %v", err)
	}
}
