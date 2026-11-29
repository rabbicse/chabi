package e2e

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/tests/smoke"
)

// TestSmokeReadOnly runs the read-only smoke test against real servers. The
// binary is built with version "e2e", and its issuer defaults to its own URL.
func TestSmokeReadOnly(t *testing.T) {
	p := startProcess(t, nil)
	options := func(p *process, mod func(*smoke.Options)) smoke.Options {
		o := smoke.Options{
			HTTPURL: p.HTTPURL, GRPCAddr: p.GRPCAddr, Version: "e2e", Issuer: p.HTTPURL,
			GraphQL: true, GRPC: true, AdminKey: p.AdminKey, Timeout: 30 * time.Second,
		}
		if mod != nil {
			mod(&o)
		}
		return o
	}
	// The admin key must not be needed, sent or shown, so it stays set.
	check := func(t *testing.T, o smoke.Options, want string) {
		t.Helper()
		var out strings.Builder
		err := smoke.Run(context.Background(), o, &out)
		if want == "" {
			if err != nil {
				t.Fatalf("the smoke test failed: %v", err)
			}
			for _, name := range []string{"readyz", "discovery", "jwks", "rest", "graphql", "grpc"} {
				if !strings.Contains(out.String(), "ok "+name) {
					t.Errorf("no ok line for %s:\n%s", name, out.String())
				}
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want an error containing %q", err, want)
		}
		if strings.Contains(out.String(), o.AdminKey) || (err != nil && strings.Contains(err.Error(), o.AdminKey)) {
			t.Fatal("the admin key reached the output")
		}
	}

	t.Run("passes", func(t *testing.T) { check(t, options(p, nil), "") })
	t.Run("wrong version", func(t *testing.T) {
		check(t, options(p, func(o *smoke.Options) { o.Version = "wrong" }), "readyz: unexpected version")
	})
	t.Run("wrong issuer", func(t *testing.T) {
		check(t, options(p, func(o *smoke.Options) { o.Issuer = "https://wrong.example" }), "discovery: unexpected issuer")
	})
	t.Run("GraphQL disabled", func(t *testing.T) {
		off := startProcess(t, map[string]string{"CHABI_GRAPHQL_ENABLED": "false"})
		check(t, options(off, nil), "graphql: status 404")
		if err := smoke.Run(context.Background(), options(off, func(o *smoke.Options) { o.GraphQL = false }), io.Discard); err != nil {
			t.Fatalf("with GraphQL not expected, the smoke test failed: %v", err)
		}
	})
	t.Run("gRPC at an unused port", func(t *testing.T) {
		check(t, options(p, func(o *smoke.Options) { o.GRPCAddr = freeAddr(t) }), "grpc: health check failed")
	})
}

// TestSmokeDisposable runs the journeys through the smoke test against a real
// server, using its root admin key.
func TestSmokeDisposable(t *testing.T) {
	p := startProcess(t, nil)
	options := func(key string) smoke.Options {
		return smoke.Options{
			HTTPURL: p.HTTPURL, GRPCAddr: p.GRPCAddr, Version: "e2e", Issuer: p.HTTPURL,
			GraphQL: true, GRPC: true, Disposable: true, AdminKey: key, Timeout: 60 * time.Second,
		}
	}
	// leaks reports whether text shows a key. It never prints the text.
	leaks := func(out string, err error, keys ...string) bool {
		all := out
		if err != nil {
			all += err.Error()
		}
		for _, k := range keys {
			if strings.Contains(all, k) {
				return true
			}
		}
		return false
	}

	t.Run("passes", func(t *testing.T) {
		var out strings.Builder
		err := smoke.Run(context.Background(), options(p.AdminKey), &out)
		if err != nil {
			t.Fatalf("the disposable smoke test failed: %v", err)
		}
		for _, name := range []string{"readyz", "grpc", "journey:rest", "journey:graphql", "journey:grpc"} {
			if !strings.Contains(out.String(), "ok "+name+"\n") {
				t.Errorf("no ok line for %s:\n%s", name, out.String())
			}
		}
		if leaks(out.String(), err, p.AdminKey) {
			t.Fatal("the admin key reached the output")
		}
	})
	t.Run("wrong admin key", func(t *testing.T) {
		const wrong = "dummy-wrong-admin-key"
		var out strings.Builder
		err := smoke.Run(context.Background(), options(wrong), &out)
		if err == nil || err.Error() != "journey:rest: failed at: admin creates tenant" {
			t.Fatalf("got %v, want the REST journey to fail at its first step", err)
		}
		if leaks(out.String(), err, wrong, p.AdminKey) {
			t.Fatal("a key reached the output")
		}
	})
}
