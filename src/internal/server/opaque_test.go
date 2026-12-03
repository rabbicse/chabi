package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/pake"
)

type fakePake struct{ pake.Server }

func TestOPAQUEFromAnExtension(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	cfg := &config.Config{OPAQUEKey: key}
	var got []byte
	provider := func(p pake.Server, err error) Extension {
		return Extension{Name: "opaque", OPAQUE: func(k []byte) (pake.Server, error) { got = k; return p, err }}
	}
	plain := Extension{Name: "grpc"}

	p := fakePake{}
	s, err := opaqueServer(cfg, []Extension{plain, provider(p, nil)})
	if err != nil || s != p || string(got) != string(key) {
		t.Fatalf("one provider: %v, %v, key passed %q", s, err, got)
	}

	if _, err := opaqueServer(cfg, []Extension{plain}); err == nil || !strings.Contains(err.Error(), "CHABI_OPAQUE_KEY") {
		t.Errorf("no provider: got %v", err)
	}
	if _, err := opaqueServer(cfg, []Extension{provider(p, nil), provider(p, nil)}); err == nil || !strings.Contains(err.Error(), "CHABI_OPAQUE_KEY") {
		t.Errorf("two providers: got %v", err)
	}
	if _, err := opaqueServer(cfg, []Extension{provider(nil, errors.New("boom"))}); err == nil || !strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), string(key)) {
		t.Errorf("factory error: got %v", err)
	}

	// Key unset: nothing is called, even by providers.
	got = nil
	s, err = opaqueServer(&config.Config{}, []Extension{provider(p, errors.New("must not run")), provider(p, nil)})
	if s != nil || err != nil || got != nil {
		t.Errorf("key unset: %v, %v, called with %q", s, err, got)
	}
}
