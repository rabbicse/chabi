package service

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

type fakePake struct{ pake.Server }

func newWithOPAQUE(t *testing.T, p pake.Server, key []byte) (*Service, error) {
	t.Helper()
	keys, _, err := security.KeyDir{Path: t.TempDir()}.LoadOrCreate(2048)
	if err != nil {
		t.Fatal(err)
	}
	return New(memory.New(), keys, nil, Options{Issuer: "https://id.test", OPAQUE: p, OPAQUEKey: key}, nil)
}

func TestOPAQUEWiring(t *testing.T) {
	s, err := newWithOPAQUE(t, nil, nil)
	if err != nil || s.opaque != nil || s.opaqueVault != nil {
		t.Fatalf("off: %v", err)
	}

	key := bytes.Repeat([]byte{7}, 32)
	p := fakePake{}
	s, err = newWithOPAQUE(t, p, key)
	if err != nil || s.opaque != p || s.opaqueVault == nil {
		t.Fatalf("on: %v", err)
	}
	// The vault is keyed by hex(HKDF-SHA-256(key, "chabi opaque vault v1", 32)).
	derived, err := hkdf.Key(sha256.New, key, nil, "chabi opaque vault v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	want, err := security.NewVault(hex.EncodeToString(derived))
	if err != nil {
		t.Fatal(err)
	}
	sealed := want.Seal("opaque-test", "owner", []byte("state"))
	if got, err := s.opaqueVault.Open("opaque-test", "owner", sealed); err != nil || string(got) != "state" {
		t.Fatalf("vault is not keyed by the derived secret: %q %v", got, err)
	}

	for name, c := range map[string]struct {
		p   pake.Server
		key []byte
	}{"server without key": {p, nil}, "key without server": {nil, key}} {
		if _, err := newWithOPAQUE(t, c.p, c.key); err == nil || strings.Contains(err.Error(), string(key)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
