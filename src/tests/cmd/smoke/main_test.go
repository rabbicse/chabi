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
		{"disposable runs the journeys", base(good, "-disposable"), 1, "journey:rest: failed at: admin creates tenant"},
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

// The admin key comes only from the environment: without it, -disposable is
// invalid input, and nothing is checked.
func TestRunDisposableNeedsTheAdminKey(t *testing.T) {
	good := serve(t, 200, "")
	var out, errOut bytes.Buffer
	args := []string{"-url", good, "-version", "v1", "-issuer", "https://issuer.test", "-grpc=false", "-disposable"}
	if code := run(args, func(string) string { return "" }, &out, &errOut); code != 2 {
		t.Fatalf("exit code %d, want 2\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "disposable mode needs the admin key") || out.Len() != 0 {
		t.Errorf("unexpected output\nstdout: %s\nstderr: %s", out.String(), errOut.String())
	}
}

func TestRunReadsNothingSecretFromFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-admin-key", "x"}, func(string) string { return "" }, &out, &errOut); code != 2 {
		t.Fatalf("exit code %d, want 2: the admin key must not be a flag", code)
	}
}

// The flag package echoes a rejected argument, which can be a URL with a
// password or an admin key. No parsing error may show any argument.
func TestRunPrintsNoArgumentValue(t *testing.T) {
	const m = "SECRET-MARKER"
	env := func(k string) string {
		if k == "CHABI_SMOKE_ADMIN_KEY" {
			return m + "-ENV"
		}
		return ""
	}
	tests := []struct {
		name string
		args []string
	}{
		{"invalid boolean", []string{"-grpc=" + m}},
		{"address given to a switch", []string{"-grpc=id.example.com:9090" + m}},
		{"invalid boolean for graphql", []string{"-graphql=" + m}},
		{"value given to disposable", []string{"-disposable=" + m}},
		{"invalid duration", []string{"-timeout=" + m}},
		{"invalid duration in the next argument", []string{"-timeout", "https://user:" + m + "@id.example.com"}},
		{"missing value", []string{"-url"}},
		{"malformed argument", []string{"---" + m}},
		{"unknown flag", []string{"-" + m}},
		{"unknown flag with value", []string{"-" + m + "=" + m}},
		{"positional argument", []string{m}},
		{"positional argument hides later flags", []string{m, "-url", "http://127.0.0.1:1"}},
		{"admin key as flag", []string{"-admin-key", m}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tc.args, env, &out, &errOut); code != 2 {
				t.Fatalf("exit code %d, want 2", code)
			}
			if errOut.Len() == 0 {
				t.Error("no message for the operator")
			}
			if strings.Contains(out.String()+errOut.String(), m) {
				t.Fatalf("an argument or secret was printed:\nstdout: %s\nstderr: %s", out.String(), errOut.String())
			}
		})
	}
}

func TestRunHelpPrintsOnlyFixedText(t *testing.T) {
	const m = "SECRET-MARKER"
	env := func(string) string { return m }
	for _, flagName := range []string{"-h", "-help", "--help"} {
		t.Run(flagName, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run([]string{flagName}, env, &out, &errOut); code != 0 {
				t.Fatalf("exit code %d, want 0", code)
			}
			if !strings.Contains(out.String(), "-url") || !strings.Contains(out.String(), "CHABI_SMOKE_ADMIN_KEY") {
				t.Errorf("the usage lacks the flags:\n%s", out.String())
			}
			if strings.Contains(out.String()+errOut.String(), m) {
				t.Fatal("the help shows an environment value")
			}
		})
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-h", "-url=" + m}, env, &out, &errOut); strings.Contains(out.String()+errOut.String(), m) {
		t.Fatalf("exit %d: the help shows an argument", code)
	}
}
