package chabi

import (
	"strings"
	"testing"
)

func TestNewPicksTheTransport(t *testing.T) {
	cfg := Config{URL: "http://127.0.0.1:8080", ClientID: "app-id", ClientSecret: "app-secret",
		GRPCTarget: "127.0.0.1:9090", Stack: "vite-go"}
	for _, name := range []string{"rest", "graphql", "grpc"} {
		cfg.Transport = name
		c, err := New(cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Name() != name {
			t.Errorf("New(%s) is %s", name, c.Name())
		}
		if g, ok := c.(*GRPC); ok {
			g.Close()
		}
	}
}

func TestNewRefusesAnUnknownTransport(t *testing.T) {
	for _, name := range []string{"", "REST", "gRPC", "soap", "grpc "} {
		c, err := New(Config{Transport: name, URL: "http://127.0.0.1:8080", ClientID: "a", ClientSecret: "app-secret",
			GRPCTarget: "127.0.0.1:9090", Stack: "vite-go"})
		if err == nil || c != nil {
			t.Errorf("New(%q) = %v, %v; want an error", name, c, err)
			continue
		}
		if strings.Contains(err.Error(), "app-secret") {
			t.Errorf("the error names the secret: %v", err)
		}
	}
}
