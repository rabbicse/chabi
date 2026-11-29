package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/tests/journey"
)

func TestJourneys(t *testing.T) {
	p := startProcess(t, nil)
	target := journey.Target{
		HTTPURL: p.HTTPURL, GRPCAddr: p.GRPCAddr, AdminKey: p.AdminKey,
		HTTP: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil}},
	}
	defer target.HTTP.CloseIdleConnections()
	for _, j := range []struct {
		name string
		run  func(context.Context, journey.Target) error
	}{
		{"REST", journey.REST},
		{"GraphQL", journey.GraphQL},
		{"gRPC", journey.GRPC},
	} {
		t.Run(j.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := j.run(ctx, target); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestNormalRateLimit runs the server with its default limits (60 a minute,
// burst 20), unlike the journeys, which lift them.
func TestNormalRateLimit(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_RATE_LIMIT_PER_MINUTE": "60", "CHABI_RATE_LIMIT_BURST": "20"})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()

	limited := 0
	for i := 1; i <= 100 && limited == 0; i++ {
		res, err := client.Post(p.HTTPURL+"/api/v1/auth/login", "application/json",
			strings.NewReader(`{"client_id":"app_unknown","client_secret":"not-a-real-secret","email":"nobody@example.test","password":"not-a-real-password"}`))
		if err != nil {
			t.Fatalf("login request %d failed: %v", i, err)
		}
		var env struct {
			Error struct{ Code string } `json:"error"`
		}
		decodeErr := json.NewDecoder(res.Body).Decode(&env)
		res.Body.Close()
		switch res.StatusCode {
		case http.StatusUnauthorized:
			if decodeErr != nil || env.Error.Code != "invalid_client" {
				t.Fatalf("login request %d: status 401 without the code invalid_client", i)
			}
		case http.StatusTooManyRequests:
			if env.Error.Code != "rate_limited" {
				t.Fatalf("login request %d: status 429 without the code rate_limited", i)
			}
			if secs, err := strconv.Atoi(res.Header.Get("Retry-After")); err != nil || secs < 1 {
				t.Fatalf("login request %d: status 429 without a usable Retry-After header", i)
			}
			limited = i
		default:
			t.Fatalf("login request %d: status %d, want 401 until the limit", i, res.StatusCode)
		}
	}
	if limited == 0 {
		t.Fatal("100 invalid logins were never rate limited")
	}

	res, err := client.Get(p.HTTPURL + "/livez")
	if err != nil {
		t.Fatalf("livez request failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/livez status %d after rate limiting, want 200", res.StatusCode)
	}
}
