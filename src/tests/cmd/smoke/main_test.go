package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, readyStatus int, extra string) string {
	t.Helper()
	const issuer = "https://issuer.test"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/readyz":
			w.WriteHeader(readyStatus)
			_, _ = io.WriteString(w, `{"status":"ok","version":"v1"}`+extra)
		case "/.well-known/openid-configuration":
			_, _ = io.WriteString(w, `{"issuer":"`+issuer+`","jwks_uri":"`+issuer+`/.well-known/jwks.json"}`)
		case "/.well-known/jwks.json":
			_, _ = io.WriteString(w, `{"keys":[{"kty":"RSA","kid":"k","n":"AQAB","e":"AQAB"}]}`)
		case "/api/v1/users/me":
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"code":"unauthenticated","message":"m"},"meta":{}}`)
		case "/graphql":
			_, _ = io.WriteString(w, `{"data":{"__typename":"Query"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestRunExitCodes(t *testing.T) {
	good := serve(t, 200, "")
	bad := serve(t, 503, "")
	env := func(k string) string {
		if k == "CHABI_SMOKE_ADMIN_KEY" {
			return "dummy-admin-key"
		}
		return ""
	}
	base := func(url string, more ...string) []string {
		return append([]string{"-url", url, "-version", "v1", "-issuer", "https://issuer.test", "-grpc=false"}, more...)
	}
	tests := []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"success", base(good), 0, "ok graphql"},
		{"failed check", base(bad), 1, "readyz: status 503"},
		{"no flags", nil, 2, "HTTP URL is required"},
		{"unknown flag", []string{"-nope"}, 2, ""},
		{"stray argument", append(base(good), "extra"), 2, ""},
		{"bad timeout", base(good, "-timeout", "0s"), 2, "timeout"},
		{"userinfo", base("https://user:pass@id.example.com"), 2, ""},
		{"grpc needs an address", []string{"-url", good, "-version", "v1", "-issuer", "https://issuer.test"}, 2, "gRPC address is required"},
		{"disposable", base(good, "-disposable"), 2, "disposable mode is not available"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(tc.args, env, &out, &errOut)
			if code != tc.code {
				t.Fatalf("exit code %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, out.String(), errOut.String())
			}
			all := out.String() + errOut.String()
			if !strings.Contains(all, tc.out) {
				t.Errorf("output lacks %q:\n%s", tc.out, all)
			}
			for _, secret := range []string{"dummy-admin-key", "pass@"} {
				if strings.Contains(all, secret) {
					t.Errorf("output shows %q", secret)
				}
			}
		})
	}
}

func TestRunReadsNothingSecretFromFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-admin-key", "x"}, func(string) string { return "" }, &out, &errOut); code != 2 {
		t.Fatalf("exit code %d, want 2: the admin key must not be a flag", code)
	}
}
