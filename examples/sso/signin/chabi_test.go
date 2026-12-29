package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestChabiAuthorizeSendsJSONWithBasicAuth(t *testing.T) {
	var got map[string]any
	var r0 *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r0 = r
		b, _ := io.ReadAll(r.Body)
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&got); err != nil {
			t.Errorf("body is not JSON: %s", b)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"data":{"code":"chc_1","state":"s","redirect_uri":"https://a.example/cb","redirect_to":"https://a.example/cb?code=chc_1","expires_in":60,"sso_token":"chso_x","sso_expires_at":"2026-12-09T10:00:00Z"},"meta":{}}`)
	}))
	defer srv.Close()
	c := newChabi(srv.URL, "app_signin", "s3cret", srv.Client())
	params := url.Values{"client_id": {"app_a"}, "redirect_uri": {"https://a.example/cb"}, "max_age": {"30"}}
	a, err := c.Authorize(context.Background(), params, Credentials{Email: "u@example.com", Password: "pw"}, "chso_old")
	if err != nil {
		t.Fatal(err)
	}
	if r0.URL.Path != "/api/v1/sso/authorize" || r0.Method != "POST" {
		t.Fatalf("called %s %s", r0.Method, r0.URL.Path)
	}
	if ct := r0.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	if u, p, ok := r0.BasicAuth(); !ok || u != "app_signin" || p != "s3cret" {
		t.Fatal("no Basic auth")
	}
	if r0.Header.Get("Origin") != "" {
		t.Fatal("Origin header sent")
	}
	if got["max_age"] != json.Number("30") || got["client_id"] != "app_a" || got["sso_token"] != "chso_old" ||
		got["email"] != "u@example.com" || got["password"] != "pw" {
		t.Fatalf("body %v", got)
	}
	if _, ok := got["mfa_token"]; ok {
		t.Fatal("empty field sent")
	}
	if a.RedirectTo != "https://a.example/cb?code=chc_1" || a.SSOToken != "chso_x" || a.SSOExpiresAt.IsZero() {
		t.Fatalf("answer %+v", a)
	}
}

func TestChabiErrors(t *testing.T) {
	status, body := 0, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	c := newChabi(srv.URL, "id", "secret", srv.Client())

	status, body = 401, `{"error":{"code":"mfa_required","message":"m","details":{"mfa_token":"mt_1","expires_in":"300"}},"meta":{}}`
	_, err := c.Authorize(context.Background(), url.Values{}, Credentials{}, "")
	var ce *ChabiError
	if !errors.As(err, &ce) || ce.Status != 401 || ce.Code != "mfa_required" || ce.MFAToken != "mt_1" {
		t.Fatalf("got %#v", err)
	}

	if ce.RedirectTo != "" {
		t.Fatalf("a redirect_to nobody sent: %#v", err)
	}

	status, body = 400, `{"error":{"code":"login_required","message":"m","details":{"redirect_to":"https://a.example/cb?error=login_required"}},"meta":{}}`
	_, err = c.Authorize(context.Background(), url.Values{}, Credentials{}, "")
	if !errors.As(err, &ce) || ce.Status != 400 || ce.Code != "login_required" ||
		ce.RedirectTo != "https://a.example/cb?error=login_required" {
		t.Fatalf("got %#v", err)
	}

	status, body = 503, "upstream down"
	err = c.Logout(context.Background(), "chso_x")
	if !errors.As(err, &ce) || ce.Status != 503 || ce.Code == "" {
		t.Fatalf("got %#v", err)
	}

	status, body = 204, ""
	if err := c.Logout(context.Background(), "chso_x"); err != nil {
		t.Fatal(err)
	}

	srv.Close()
	err = c.Logout(context.Background(), "chso_x")
	if !errors.As(err, &ce) || ce.Code != "chabi_unreachable" {
		t.Fatalf("got %#v", err)
	}
}
