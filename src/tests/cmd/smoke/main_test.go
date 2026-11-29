package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// seen records everything the server receives, as text: the request line, the
// headers and the body of each request.
type seen struct {
	mu   sync.Mutex
	reqs []string
}

func (s *seen) add(r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	var h strings.Builder
	for k, v := range r.Header {
		h.WriteString(k + ": " + strings.Join(v, ",") + "\n")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r.Method+" "+r.URL.String()+"\n"+h.String()+string(body))
}

func (s *seen) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func serve(t *testing.T, readyStatus int, extra string) string {
	t.Helper()
	url, _ := serveSeen(t, readyStatus, extra)
	return url
}

func serveSeen(t *testing.T, readyStatus int, extra string) (string, *seen) {
	t.Helper()
	const issuer = "https://issuer.test"
	rec := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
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
	return srv.URL, rec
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
		{"disposable runs the journeys", base(good, "-disposable", "-timeout", "10s"), 1, "journey:rest: failed at: admin creates tenant"},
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

// The admin key comes only from CHABI_SMOKE_ADMIN_KEY. Any other variable, in
// particular CHABI_ADMIN_KEY, is never a source for it: without the smoke key,
// -disposable is invalid input, and no request is made.
func TestRunDisposableNeedsTheSmokeAdminKey(t *testing.T) {
	const other = "dummy-other-admin-key"
	good, rec := serveSeen(t, 200, "")
	env := func(k string) string {
		if k == "CHABI_SMOKE_ADMIN_KEY" {
			return ""
		}
		return other
	}
	var out, errOut bytes.Buffer
	args := []string{"-url", good, "-version", "v1", "-issuer", "https://issuer.test", "-grpc=false", "-disposable", "-timeout", "10s"}
	if code := run(args, env, &out, &errOut); code != 2 {
		t.Fatalf("exit code %d, want 2\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "disposable mode needs the admin key") || out.Len() != 0 {
		t.Errorf("unexpected output\nstdout: %s\nstderr: %s", out.String(), errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), other) {
		t.Error("the output shows a dummy key")
	}
	if got := rec.all(); len(got) != 0 {
		t.Errorf("the server received %d request(s) without an admin key", len(got))
	}
}

func TestRunDisposableUsesOnlyTheSmokeAdminKey(t *testing.T) {
	const smokeKey, other = "dummy-smoke-admin-key", "dummy-other-admin-key"
	good, rec := serveSeen(t, 200, "")
	env := func(k string) string {
		if k == "CHABI_SMOKE_ADMIN_KEY" {
			return smokeKey
		}
		return other
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	args := []string{"-url", good, "-version", "v1", "-issuer", "https://issuer.test", "-grpc=false", "-disposable", "-timeout", "10s"}
	code := runContext(ctx, args, env, &out, &errOut)
	// The fake is not CHABI, so the journey fails at its first step.
	if code != 1 || !strings.Contains(errOut.String(), "journey:rest: failed at: admin creates tenant") {
		t.Fatalf("exit code %d\nstdout: %s\nstderr: %s", code, out.String(), errOut.String())
	}
	reqs := rec.all()
	gotSmoke := false
	for _, r := range reqs {
		if strings.Contains(r, other) {
			t.Fatal("the server received the other variable's value")
		}
		if strings.HasPrefix(r, "POST /api/v1/tenants") && strings.Contains(r, "Authorization: Bearer "+smokeKey) {
			gotSmoke = true
		}
	}
	if !gotSmoke {
		t.Fatalf("the create-tenant request did not carry the smoke key (%d requests), so nothing was tested", len(reqs))
	}
	if all := out.String() + errOut.String(); strings.Contains(all, smokeKey) || strings.Contains(all, other) {
		t.Error("the output shows a dummy key")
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
