package chabi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

func mustTransport(t *testing.T, baseURL string, opts httpOptions) *transport {
	t.Helper()
	tr, err := newTransport(baseURL, opts)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func passwordOf(c *fakechabi.Chabi, password string) map[string]any {
	return map[string]any{"client_id": c.ClientID, "email": c.User.Email, "password": password}
}

func loginAs(c *fakechabi.Chabi) request {
	return request{method: "POST", path: fakechabi.Login, json: passwordOf(c, c.User.Password)}
}

// roundTrip is an http.RoundTripper without a network.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// canned answers every request with one answer.
func canned(status int, header map[string]string, body string) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		for name, value := range header {
			h.Set(name, value)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1, Request: r}, nil
	})}
}

// failed checks that a call failed with an *Error of the kind and code.
func failed(t *testing.T, err, kind error, code string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got %T (%v), want an *Error", err, err)
	}
	if !errors.Is(err, kind) || e.Code != code {
		t.Fatalf("got %v, want %q of the kind %q", err, code, kind)
	}
	return e
}

// noMarkerIn checks every printed form of an error and of what it wraps.
func noMarkerIn(t *testing.T, err error, markers ...string) {
	t.Helper()
	for ; err != nil; err = errors.Unwrap(err) {
		forms := printedWith(err, usualVerbs)
		encoded, _ := json.Marshal(err)
		forms["json.Marshal"] = string(encoded)
		for form, text := range forms {
			noMarker(t, form, text, markers...)
		}
	}
}

func TestTheEnvelopeIsRead(t *testing.T) {
	c := fakechabi.New(t)
	tr := mustTransport(t, c.URL+"/", httpOptions{})
	if tr.origin != c.URL {
		t.Errorf("origin = %q, want %q", tr.origin, c.URL)
	}
	raw, err := tr.call(t.Context(), loginAs(c))
	if err != nil {
		t.Fatal(err)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		User         struct{ Email string }
		Meta         any
	}
	if err := json.Unmarshal(raw, &tokens); err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" || tokens.User.Email != c.User.Email || tokens.Meta != nil {
		t.Errorf("the data is %s", raw)
	}

	seen := c.Requests()[0]
	for name, want := range map[string]string{"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "chabi-sdk-go/" + Version} {
		if got := seen.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if !reflect.DeepEqual(seen.Body, passwordOf(c, c.User.Password)) {
		t.Errorf("the body arrived as %v", seen.Body)
	}

	// The token endpoint has no envelope: its whole answer is returned.
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ClientID}, "refresh_token": {tokens.RefreshToken}}
	raw, err = tr.call(t.Context(), request{method: "POST", path: fakechabi.Token, form: form})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"access_token"`) || !strings.HasPrefix(string(raw), "{") {
		t.Errorf("a form call gave %s", raw)
	}
	seen = c.RequestsTo(fakechabi.Token)[0]
	if got := seen.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" || seen.Body["client_id"] != c.ClientID {
		t.Errorf("a form arrived as %q %v", got, seen.Body)
	}

	// JSON text goes out as the caller checked it, and an answer with no body is nothing.
	if err := json.Unmarshal(raw, &tokens); err != nil {
		t.Fatal(err)
	}
	body := json.RawMessage(`{"client_id":"` + c.ClientID + `","refresh_token":"` + tokens.RefreshToken + `"}`)
	raw, err = tr.call(t.Context(), request{method: "POST", path: fakechabi.Logout, json: body})
	if err != nil || raw != nil {
		t.Errorf("a 204 gave %q, %v", raw, err)
	}

	// The extra headers of a call, and its Authorization header, which they cannot replace.
	_, err = tr.call(t.Context(), request{
		method: "GET", path: fakechabi.Me, authorization: "Bearer " + tokens.AccessToken,
		header: map[string]string{"X-Forwarded-For": "203.0.113.7", "User-Agent": "Browser/1", "authorization": "Bearer other", "ACCEPT": "text/html"},
	})
	failed(t, err, ErrAPI, CodeInvalidToken) // signed out above
	seen = c.RequestsTo(fakechabi.Me)[0]
	for name, want := range map[string]string{
		"X-Forwarded-For": "203.0.113.7", "User-Agent": "Browser/1", "Authorization": "Bearer " + tokens.AccessToken, "Accept": "application/json",
	} {
		if got := seen.Header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if seen.Header.Get("Content-Type") != "" {
		t.Error("a call without a body has a Content-Type")
	}
}

func TestBothErrorShapesAreRead(t *testing.T) {
	c := fakechabi.New(t)
	tr := mustTransport(t, c.URL, httpOptions{})

	_, err := tr.call(t.Context(), request{method: "POST", path: fakechabi.Login, json: passwordOf(c, "wrong")})
	e := failed(t, err, ErrAPI, CodeInvalidCredentials)
	if e.Status != 401 || e.Message != "invalid email or password" || !strings.HasPrefix(e.RequestID, "req_") || e.RetryAfter != 0 {
		t.Errorf("got %+v", *e)
	}
	_, err = tr.call(t.Context(), request{method: "POST", path: fakechabi.Register, json: map[string]any{"client_id": c.ClientID, "email": "new@example.com", "password": "short"}})
	if e = failed(t, err, ErrAPI, CodeValidationFailed); e.Status != 400 || e.Details()["password"] != "must be at least 8 characters" {
		t.Errorf("got %v with %v", e, e.Details())
	}
	_, err = tr.call(t.Context(), request{method: "POST", path: fakechabi.Login, json: map[string]any{"client_id": c.ClientID, "email": c.MFAUser.Email, "password": c.MFAUser.Password}})
	if token, expiresIn, ok := failed(t, err, ErrMFARequired, CodeMFARequired).MFA(); !ok || token.Reveal() == "" || expiresIn != 300*time.Second {
		t.Errorf("the MFA step is %v, %v", expiresIn, ok)
	}

	// The token endpoint's shape (RFC 6749 section 5.2).
	_, err = tr.call(t.Context(), request{method: "POST", path: fakechabi.Token, form: url.Values{"grant_type": {"authorization_code"}, "client_id": {c.ClientID}, "code": {"none"}}})
	e = failed(t, err, ErrAPI, CodeInvalidGrant)
	if e.Status != 400 || e.Message != "the authorization code or refresh token is invalid, expired or already used" || !strings.HasPrefix(e.RequestID, "req_") {
		t.Errorf("got %+v", *e)
	}

	get := func(status int, header map[string]string, body string) error {
		t.Helper()
		tr := mustTransport(t, "https://id.example.com", httpOptions{client: canned(status, header, body)})
		_, err := tr.call(t.Context(), request{method: "GET", path: "/x?q=1"})
		return err
	}
	both := map[string]string{"X-Request-ID": "from-header"}
	if e := failed(t, get(404, both, `{"error":{"code":"not_found"},"meta":{"request_id":"from-envelope"}}`), ErrAPI, CodeNotFound); e.RequestID != "from-envelope" || e.Message != "not_found" {
		t.Errorf("got %+v", *e)
	}
	if e := failed(t, get(401, both, `{"error":"invalid_client"}`), ErrAPI, CodeInvalidClient); e.RequestID != "from-header" || e.Message != "invalid_client" {
		t.Errorf("got %+v", *e)
	}
	// A detail that is a number is kept as its digits, and one that is neither is left out.
	e = failed(t, get(401, nil, `{"error":{"code":"mfa_required","details":{"mfa_token":"t","expires_in":300,"other":[1],"none":null}}}`), ErrMFARequired, CodeMFARequired)
	if want := map[string]string{"mfa_token": "t", "expires_in": "300"}; !reflect.DeepEqual(e.Details(), want) {
		t.Errorf("the details are %v", e.Details())
	}
	// An error is one whatever the status says.
	failed(t, get(200, nil, `{"error":{"code":"internal_error"},"data":{}}`), ErrAPI, CodeInternalError)

	// An error answer with no code in it.
	for _, body := range []string{"", `{"message":"teapot"}`, `{"error":{"message":"no code"}}`, `{"error":{"code":""}}`, `{"error":{"code":7}}`, `{"error":null}`, `{"error":""}`} {
		e := failed(t, get(503, map[string]string{"X-Request-ID": "req-9", "Retry-After": "3"}, body), ErrAPI, CodeUnexpected)
		if e.Status != 503 || e.RequestID != "req-9" || e.RetryAfter != 3*time.Second || strings.Contains(e.Message, "?q=1") {
			t.Errorf("%s: got %+v", body, *e)
		}
	}

	// Only whole seconds are read; a date is not guessed at.
	for value, want := range map[string]time.Duration{
		"7": 7 * time.Second, " 7 ": 7 * time.Second, "0": 0, "-7": 0, "+7": 0, "7.5": 0, "soon": 0, "": 0,
		"Wed, 21 Oct 2026 07:28:00 GMT": 0, "9999999999999999999": 0,
	} {
		if e := failed(t, get(429, map[string]string{"Retry-After": value}, `{"error":{"code":"rate_limited"}}`), ErrAPI, CodeRateLimited); e.RetryAfter != want {
			t.Errorf("Retry-After %q is read as %v", value, e.RetryAfter)
		}
	}
}

func TestAnAnswerThatIsNotChabisIsInvalidResponse(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"text", 200, "not json MARKER"},
		{"an error page", 502, "<html>MARKER</html>"},
		{"a list", 200, `["MARKER"]`},
		{"null", 200, "null"},
		{"a string", 200, `"MARKER"`},
		{"an object without data", 200, `{"access_token":"MARKER"}`},
		{"data in other letters", 200, `{"Data":"MARKER"}`},
		{"two values", 200, `{"data":1}{"data":"MARKER"}`},
		{"an answer that is too large", 200, `{"data":"` + strings.Repeat("x", maxAnswerBytes) + `"}`},
	} {
		tr := mustTransport(t, "https://id.example.com", httpOptions{client: canned(c.status, nil, c.body)})
		raw, err := tr.call(t.Context(), request{method: "GET", path: "/x"})
		if raw != nil {
			t.Errorf("%s: got an answer too", c.name)
		}
		noMarkerIn(t, failed(t, err, ErrUnavailable, CodeInvalidResponse), "MARKER")
	}
	if maxAnswerBytes != 1<<20 {
		t.Errorf("the limit is %d", maxAnswerBytes)
	}
	// The largest answer that is read.
	body := `{"data":"` + strings.Repeat("x", maxAnswerBytes-len(`{"data":""}`)) + `"}`
	tr := mustTransport(t, "https://id.example.com", httpOptions{client: canned(200, nil, body)})
	if raw, err := tr.call(t.Context(), request{method: "GET", path: "/x"}); err != nil || len(raw) != len(body)-len(`{"data":}`) {
		t.Errorf("an answer of the limit gave %d bytes, %v", len(raw), err)
	}

	// A body cut short is not taken for the answer, not even when it happens to be whole JSON.
	for _, length := range []string{"100", ""} { // with a Content-Length, and in chunks
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if length != "" {
				w.Header().Set("Content-Length", length)
			}
			io.WriteString(w, `{"data":{}}`)
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}))
		tr := mustTransport(t, server.URL, httpOptions{})
		raw, err := tr.call(t.Context(), request{method: "GET", path: "/x"})
		server.Close()
		if raw != nil {
			t.Errorf("half an answer was returned: %s", raw)
		}
		if e := failed(t, err, ErrUnavailable, CodeUnavailable); errors.Unwrap(e) != errConnectionClosed {
			t.Errorf("the cause is %v", errors.Unwrap(e))
		}
	}
}

func TestARedirectIsAnErrorNotFollowed(t *testing.T) {
	// A client of the application's own, which follows every redirect.
	followed := 0
	injected := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { followed++; return nil }}
	before := *injected

	for _, client := range []*http.Client{nil, injected} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			c := fakechabi.New(t)
			tr := mustTransport(t, c.URL, httpOptions{client: client})
			c.RedirectNext(fakechabi.Login, status, c.URL+"/elsewhere?LOCATION-MARKER")
			_, err := tr.call(t.Context(), request{
				method: "POST", path: fakechabi.Login + "?hint=QUERY-MARKER", json: passwordOf(c, "PW-MARKER"), authorization: "Bearer AT-MARKER",
			})
			e := failed(t, err, ErrUnavailable, CodeUnavailable)
			if want := "POST /api/v1/auth/login: the answer was a redirect, which is not followed"; e.Message != want {
				t.Errorf("%d: the message is %q", status, e.Message)
			}
			noMarkerIn(t, e, "PW-MARKER", "AT-MARKER", "QUERY-MARKER", "LOCATION-MARKER")
			if seen := c.Requests(); len(seen) != 1 {
				t.Errorf("%d: %d requests were made", status, len(seen))
			}
		}
	}
	if followed != 0 || reflect.ValueOf(injected.CheckRedirect).Pointer() != reflect.ValueOf(before.CheckRedirect).Pointer() ||
		injected.Transport != before.Transport || injected.Jar != before.Jar || injected.Timeout != before.Timeout {
		t.Error("the application's client was changed")
	}
	// It still follows redirects for the application.
	c := fakechabi.New(t)
	if res, err := injected.Get(c.URL + fakechabi.Redirect); err != nil {
		t.Error(err)
	} else {
		res.Body.Close()
	}
	if followed != 1 || len(c.Requests()) != 2 {
		t.Error("the application's client no longer follows redirects")
	}

	// Chabi sends no 3xx at all, so any other is refused too, also one with no Location or
	// one that is not a URL (which http.Client quotes in its error).
	for _, status := range []int{300, 302, 304, 305, 306, 307, 399} {
		for _, header := range []map[string]string{nil, {"Location": "http://[MARKER"}} {
			tr := mustTransport(t, "https://id.example.com", httpOptions{client: canned(status, header, `{"data":{}}`)})
			_, err := tr.call(t.Context(), request{method: "GET", path: "/x"})
			noMarkerIn(t, failed(t, err, ErrUnavailable, CodeUnavailable), "MARKER")
		}
	}
}

func TestCredentialsAreNotSentOverPlainHTTP(t *testing.T) {
	sent := 0
	counting := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { sent++; return nil, errors.New("sent") })}
	for _, c := range []struct {
		baseURL  string
		insecure bool
		ok       bool
	}{
		{"https://id.example.com", false, true},
		{"HTTPS://id.example.com:8443/base/", false, true},
		{"http://localhost:8080", false, true},
		{"http://LOCALHOST", false, true},
		{"http://127.0.0.1:1", false, true},
		{"http://[::1]:1", false, true},
		{"http://app.localhost", false, true},
		{"http://id.example.com", true, true},

		{"http://id.example.com", false, false},
		{"HTTP://id.example.com", false, false},
		{"http://localhost.example.com", false, false},
		{"http://127.0.0.1.example.com", false, false},
		{"http://notlocalhost", false, false},
		{"http://127.0.0.2", false, false},
		{"http://[::2]", false, false},
		{"http://0.0.0.0", false, false},
		{"ftp://id.example.com", false, false},
		{"ftp://id.example.com", true, false},
		{"ftp://localhost", true, false},
		{"//id.example.com", true, false},
		{"id.example.com", true, false},
		{"/path", true, false},
		{"", true, false},
		{"https://", false, false},
		{"https:///path", false, false},
		{"https://:443", false, false},
		{"https:id.example.com", false, false},
	} {
		tr, err := newTransport(c.baseURL, httpOptions{client: counting, allowInsecureHTTP: c.insecure})
		if (err == nil) != c.ok || (tr != nil) != c.ok {
			t.Errorf("newTransport(%q, insecure %v) = %v, %v", c.baseURL, c.insecure, tr != nil, err)
		}
	}
	if sent != 0 {
		t.Error("a request was sent")
	}

	// The same check for the other URLs the SDK is given, which it names.
	if _, err := secureURL("http://id.example.com/.well-known/jwks.json", false, "the JWKS URL"); err == nil || !strings.Contains(err.Error(), "the JWKS URL") {
		t.Errorf("got %v", err)
	}
	if u, err := secureURL("https://id.example.com/keys?v=1", false, "the JWKS URL"); err != nil || u.RawQuery != "v=1" {
		t.Errorf("got %v, %v", u, err)
	}
}

func TestTheBaseURLIsNotQuotedAndHasNothingAfterThePath(t *testing.T) {
	for _, baseURL := range []string{
		"https://app:MARKER@id.example.com", "https://MARKER@id.example.com", "https://@id.example.com/MARKER",
		"https://id.example.com?MARKER", "https://id.example.com/MARKER?", "https://id.example.com/id?x=MARKER",
		"https://id.example.com/id#MARKER", "https://id.example.com/MARKER#", "https://id.example.com#",
		"https://id.example.com/MARKER/../x", "https://id.example.com/MARKER/..", "https://id.example.com/MARKER/%2e%2E/x", "https://id.example.com/./MARKER",
		`https://id.example.com/MARKER\..\x`, "https://id.example.com/MARKER x", "https://id.example.com/MARKER\t", "https://id.example.com/MARKER\n",
		"https://id.example.com//MARKER", "https://id.example.com/MARKER%zz", "https://id.example.com:MARKER/", "https://[MARKER", " https://id.example.com/MARKER",
		"http://MARKER.example.com", "MARKER://id.example.com",
	} {
		tr, err := newTransport(baseURL, httpOptions{})
		if err == nil {
			t.Errorf("%q was accepted, with the prefix %q", baseURL, tr.prefix)
			continue
		}
		noMarkerIn(t, err, "MARKER")
	}
	for baseURL, want := range map[string]string{
		"https://id.example.com":           "https://id.example.com",
		"https://ID.example.com:443/":      "https://id.example.com",
		"http://localhost:80//":            "http://localhost",
		"https://id.example.com:8443/id/":  "https://id.example.com:8443/id",
		"https://id.example.com/a%20b/id/": "https://id.example.com/a%20b/id",
		"http://[::1]:8080/id":             "http://[::1]:8080/id",
	} {
		tr := mustTransport(t, baseURL, httpOptions{})
		if tr.prefix != want || !strings.HasPrefix(want, tr.origin) || strings.Count(tr.origin, "/") != 2 {
			t.Errorf("%q has the origin %q and the prefix %q", baseURL, tr.origin, tr.prefix)
		}
	}
	if _, err := newTransport("https://id.example.com", httpOptions{timeout: -time.Second}); err == nil {
		t.Error("a negative time limit was accepted")
	}
}

func TestAPathCannotLeaveTheBaseURL(t *testing.T) {
	c := fakechabi.New(t)
	tr := mustTransport(t, c.URL+"/id", httpOptions{})
	for _, path := range []string{
		// ".." and "." as a segment, as they are and percent-encoded.
		"/../x", "/..", "/a/..", "/a/../../x", "/./x", "/a/.", "/..?x", "/a/..?b=c",
		"/%2e%2e/x", "/%2E%2e/x", "/.%2e/x", "/%2e/x", "/%2e%2e", "/a%2f..%2fb", "/a%2F%2e%2E", "/%2e%2e?x",
		// A backslash, which some servers read as a slash.
		`\x`, `/\x`, `/a\..\b`, "/a%5c..%5cb",
		// A fragment, which url.Parse cuts off: what is before it must not pass for harmless.
		"/..#", "/%2e%2e#", "/..#?x", "/a#", "/a#b", "/#", "#", "/a?b#c", "/x#/../y",
		// Another host, and what is not a path.
		"//evil.example", "//evil.example/x", "///x", "", "x", "?x", "@evil.example", ".evil.example", ":80/x", "https://evil.example/",
		// White space, control characters and what is not ASCII.
		"/a b", " /a", "/a ", "/a\tb", "/a\nb", "/a\rb", "/a\r\nX: y", "/a\x00b", "/a\x1fb", "/a\x7fb", "/\u00e9", "/a\u00a0b", "/a\u2028b", "/a?b=c d", "/a?b=\n",
		// A percent sign that is no escape.
		"/%zz", "/%", "/%2", "/a%", "/a?b=%zz", "/a?b=%",
	} {
		_, err := tr.call(t.Context(), request{method: "GET", path: path})
		if err == nil || errors.As(err, new(*Error)) {
			t.Errorf("the path %q gave %v", path, err)
		}
	}
	if err := checkPath("/MARKER/../x"); err == nil || strings.Contains(err.Error(), "MARKER") {
		t.Errorf("the refusal is %v", err)
	}
	if seen := c.Requests(); len(seen) != 0 {
		t.Fatalf("%d requests were sent, the first for %q", len(seen), seen[0].URI)
	}

	// Everything else is sent as it is, under the base URL.
	for _, path := range []string{"/a?b=..", "/a?next=/../x", "/a?b=%2e%2e", "/a..b", "/..a", "/...", "/a.", "/a%20b", "/a%2Fb", "/a//b", "/a/", "/", "/a?b=c&d=%23", "/a%23b", "/a:b@c;d=e,f"} {
		_, err := tr.call(t.Context(), request{method: "GET", path: path})
		failed(t, err, ErrAPI, "route_not_found")
		seen := c.Requests()
		if got := seen[len(seen)-1].URI; got != "/id"+path {
			t.Errorf("the path %q was sent as %q", path, got)
		}
	}
}

func TestACallIsRefusedWhenItIsMalformed(t *testing.T) {
	c := fakechabi.New(t)
	tr := mustTransport(t, c.URL, httpOptions{})
	for name, r := range map[string]request{
		"two bodies":            {method: "POST", path: "/x", json: map[string]any{}, form: url.Values{}},
		"a GET with a body":     {method: "GET", path: "/x", json: map[string]any{}},
		"a HEAD with a form":    {method: "HEAD", path: "/x", form: url.Values{}},
		"no method":             {path: "/x"},
		"a method with a space": {method: "GET /MARKER", path: "/x"},
		"a body that is not JSON": {
			method: "POST", path: "/x", json: json.RawMessage(`{"password":"MARKER"`),
		},
		"a body that quotes itself": {method: "POST", path: "/x", json: quotingBody{}},
	} {
		_, err := tr.call(t.Context(), r)
		if err == nil || errors.As(err, new(*Error)) {
			t.Errorf("%s: got %v", name, err)
			continue
		}
		noMarkerIn(t, err, "MARKER")
	}
	if len(c.Requests()) != 0 {
		t.Error("a request was sent")
	}
}

// quotingBody cannot be written as JSON, and its error says what it held.
type quotingBody struct{}

func (quotingBody) MarshalJSON() ([]byte, error) { return nil, errors.New("MARKER") }

func TestNoAnswerIsUnavailable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String()
	listener.Close()
	body := map[string]any{"password": "PW-MARKER"}
	_, err = mustTransport(t, closed, httpOptions{}).call(t.Context(), request{method: "POST", path: "/x?q=QUERY-MARKER", json: body})
	e := failed(t, err, ErrUnavailable, CodeUnavailable)
	if !errors.Is(err, syscall.ECONNREFUSED) || e.Message != "POST /x: no answer" {
		t.Errorf("a closed port gave %v, because of %v", err, errors.Unwrap(e))
	}
	noMarkerIn(t, err, "PW-MARKER", "QUERY-MARKER", "127.0.0.1")

	c := fakechabi.New(t)
	c.Delay(fakechabi.Login, time.Minute)
	_, err = mustTransport(t, c.URL, httpOptions{timeout: 50 * time.Millisecond}).call(t.Context(), loginAs(c))
	failed(t, err, ErrUnavailable, CodeUnavailable)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("a slow route gave %v, because of %v", err, errors.Unwrap(err))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = mustTransport(t, c.URL, httpOptions{}).call(ctx, loginAs(c))
	failed(t, err, ErrUnavailable, CodeUnavailable)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled caller got %v, because of %v", err, errors.Unwrap(err))
	}
	if seen := c.Requests(); len(seen) > 1 {
		t.Error("a request was sent for a caller that had gone")
	}

	// The transport's own error can quote what was sent or where to, so it is never kept.
	quoting := errors.New("MARKER")
	for name, c := range map[string]struct{ err, cause error }{
		"a name":          {&net.DNSError{Err: "MARKER", Name: "MARKER"}, errDNS},
		"a certificate":   {&tls.CertificateVerificationError{Err: quoting}, errTLS},
		"a host name":     {x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{"MARKER"}}, Host: "MARKER"}, errTLS},
		"an authority":    {x509.UnknownAuthorityError{}, errTLS},
		"not TLS":         {tls.RecordHeaderError{Msg: "MARKER"}, errTLS},
		"a TLS alert":     {&net.OpError{Op: "remote error", Err: tls.AlertError(40)}, errTLS},
		"a reset":         {&net.OpError{Op: "read", Err: fmt.Errorf("MARKER: %w", syscall.ECONNRESET)}, syscall.ECONNRESET},
		"an end":          {fmt.Errorf("MARKER: %w", io.EOF), errConnectionClosed},
		"a half answer":   {fmt.Errorf("MARKER: %w", io.ErrUnexpectedEOF), errConnectionClosed},
		"a closed socket": {fmt.Errorf("MARKER: %w", net.ErrClosed), errConnectionClosed},
		"a time limit":    {&net.OpError{Op: "MARKER", Err: timeoutError{}}, context.DeadlineExceeded},
		"anything else":   {quoting, errNetwork},
	} {
		client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, c.err })}
		_, err := mustTransport(t, "https://id.example.com", httpOptions{client: client}).call(t.Context(), request{method: "GET", path: "/x?MARKER"})
		e := failed(t, err, ErrUnavailable, CodeUnavailable)
		if errors.Unwrap(e) != c.cause {
			t.Errorf("%s: the cause is %#v, want %#v", name, errors.Unwrap(e), c.cause)
		}
		noMarkerIn(t, err, "MARKER")
	}
}

type timeoutError struct{}

func (timeoutError) Error() string { return "MARKER" }
func (timeoutError) Timeout() bool { return true }

// slowBody is a body that never comes: it ends with the request's context.
type slowBody struct{ ctx context.Context }

func (b slowBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b slowBody) Close() error             { return nil }

func TestACallEndsByItsTimeLimit(t *testing.T) {
	noHeader := roundTrip(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })
	noBody := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: slowBody{r.Context()}, Request: r}, nil
	})
	for name, rt := range map[string]roundTrip{"no header": noHeader, "no body": noBody} {
		for _, c := range []struct {
			timeout, cancelAfter, want time.Duration
			cause                      error
		}{
			{0, 0, 10 * time.Second, context.DeadlineExceeded}, // the default
			{3 * time.Second, 0, 3 * time.Second, context.DeadlineExceeded},
			{3 * time.Second, time.Second, time.Second, context.Canceled},
		} {
			synctest.Test(t, func(t *testing.T) {
				// The SDK's limit holds whatever the client's own Timeout is: here, none.
				tr := mustTransport(t, "https://id.example.com", httpOptions{timeout: c.timeout, client: &http.Client{Transport: rt}})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if c.cancelAfter > 0 {
					time.AfterFunc(c.cancelAfter, cancel)
				}
				start := time.Now()
				_, err := tr.call(ctx, request{method: "GET", path: "/x"})
				failed(t, err, ErrUnavailable, CodeUnavailable)
				if took := time.Since(start); took != c.want || !errors.Is(err, c.cause) {
					t.Errorf("%s, limit %v: ended after %v because of %v", name, c.timeout, took, errors.Unwrap(err))
				}
			})
		}
	}
}

// An application's own transport may not look at the context of the request. The call ends
// all the same: every other call of a Session waits for a refresh.
func TestACallEndsAlsoWhenTheTransportDoesNot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		stuck := roundTrip(func(r *http.Request) (*http.Response, error) {
			<-release
			return answerWith(200, `{"data":{}}`)(r)
		})
		client := newPublic(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: stuck}})
		takes(t, 10*time.Second, func() {
			_, err := client.Refresh(t.Context(), NewSecret("r"))
			failed(t, err, ErrUnavailable, CodeUnavailable)
			returned(t, "the time limit", err, context.DeadlineExceeded)
		})
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		takes(t, time.Second, func() {
			_, err := client.Refresh(ctx, NewSecret("r"))
			failed(t, err, ErrUnavailable, CodeUnavailable)
			returned(t, "a caller that goes", err, context.Canceled)
		})

		// A session is not stuck behind it, and is signed out here.
		store := &testStore{kept: "refresh-a-1"}
		s := must(client.Session(SessionConfig{Store: store}))(t)
		go s.AccessToken(t.Context())
		synctest.Wait()
		takes(t, 20*time.Second, func() { returned(t, "SignOut", s.SignOut(t.Context()), ErrUnavailable) })
		store.has(t, "SignOut", "")
	})
}

func TestPlainHTTPNeverUsesAProxy(t *testing.T) {
	// What the default client is made from, with a proxy for everything and no network.
	var dialed []string
	standard := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = standard })
	http.DefaultTransport = &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.example:3128") },
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, syscall.ECONNREFUSED
		},
	}
	for baseURL, want := range map[string]string{
		"http://app.localhost":   "app.localhost:80",
		"http://localhost:8080":  "localhost:8080",
		"http://id.example.com":  "id.example.com:80",
		"https://id.example.com": "proxy.example:3128",
	} {
		dialed = nil
		tr := mustTransport(t, baseURL, httpOptions{allowInsecureHTTP: true})
		_, err := tr.call(t.Context(), request{method: "GET", path: "/x"})
		failed(t, err, ErrUnavailable, CodeUnavailable)
		if len(dialed) != 1 || dialed[0] != want {
			t.Errorf("%s: dialed %q, want %q", baseURL, dialed, want)
		}
	}
	if http.DefaultTransport.(*http.Transport).DialContext == nil || standard.(*http.Transport).Proxy == nil {
		t.Error("the standard transport was changed")
	}

	// The standard transport may have been replaced by one that cannot be copied.
	http.DefaultTransport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("not used") })
	replaced := newHTTPClient(nil).Transport.(*http.Transport)
	if to, err := replaced.Proxy(&http.Request{URL: &url.URL{Scheme: "http", Host: "id.example.com"}}); to != nil || err != nil {
		t.Errorf("the proxy for http: is %v, %v", to, err)
	}
}

func TestAHeaderValueIsRefusedWithoutBeingQuoted(t *testing.T) {
	c := fakechabi.New(t)
	tr := mustTransport(t, c.URL, httpOptions{})
	for _, r := range []request{
		{authorization: "Bearer AT\nMARKER"},
		{authorization: "Bearer AT\rMARKER"},
		{authorization: "Bearer AT\x00MARKER"},
		{authorization: "Basic x\r\nMARKER"},
		{authorization: "Basic MARKER\n"},
		{authorization: "Basic MARKER\x7f"},
		{header: map[string]string{"X-Forwarded-For": "203.0.113.7\r\nX-MARKER: 1"}},
		{header: map[string]string{"User-Agent": "MARKER\x01"}},
		{header: map[string]string{"X-MARKER\r\nX-Other": "1"}},
		{header: map[string]string{"X MARKER": "1"}},
		{header: map[string]string{"X-MARKER:": "1"}},
		{header: map[string]string{"": "MARKER"}},
	} {
		r.method, r.path = "GET", fakechabi.Me
		_, err := tr.call(t.Context(), r)
		if err == nil || errors.As(err, new(*Error)) {
			t.Errorf("%q %q gave %v", r.authorization, r.header, err)
			continue
		}
		noMarkerIn(t, err, "MARKER")
	}
	if len(c.Requests()) != 0 {
		t.Error("a request was sent")
	}

	// What can be sent still is: a tab, and bytes above ASCII.
	r := loginAs(c)
	r.header = map[string]string{"X-Note": "a\tb \u00e9"}
	if _, err := tr.call(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if got := c.Requests()[0].Header.Get("X-Note"); got != "a\tb \u00e9" {
		t.Errorf("the header arrived as %q", got)
	}
}

func TestFailedCallsDoNotCarrySecrets(t *testing.T) {
	// An answer that repeats what was sent.
	echo := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		sent, _ := io.ReadAll(r.Body)
		return &http.Response{StatusCode: 500, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<html>" + r.Header.Get("Authorization") + string(sent))), Request: r}, nil
	})}
	r := request{method: "POST", path: "/x?q=QUERY-MARKER", json: map[string]any{"password": "PW-MARKER"}, authorization: "Basic SECRET-MARKER"}
	_, err := mustTransport(t, "https://id.example.com", httpOptions{client: echo}).call(t.Context(), r)
	noMarkerIn(t, failed(t, err, ErrUnavailable, CodeInvalidResponse), "PW-MARKER", "SECRET-MARKER", "QUERY-MARKER")

	// Chabi's own answer about a password: the details can be read and are not printed.
	refused := canned(400, nil, `{"error":{"code":"validation_failed","message":"request validation failed","details":{"password":"PW-MARKER is too common"}}}`)
	_, err = mustTransport(t, "https://id.example.com", httpOptions{client: refused}).call(t.Context(), r)
	e := failed(t, err, ErrAPI, CodeValidationFailed)
	noMarkerIn(t, e, "PW-MARKER", "SECRET-MARKER", "QUERY-MARKER")
	if e.Details()["password"] != "PW-MARKER is too common" {
		t.Errorf("the details are %v", e.Details())
	}
}

func TestAPathKeepsItsEscapes(t *testing.T) {
	c := fakechabi.New(t)
	sentAs := func(baseURL, path, want string) {
		t.Helper()
		_, err := mustTransport(t, baseURL, httpOptions{}).call(t.Context(), request{method: "GET", path: path})
		failed(t, err, ErrAPI, "route_not_found")
		seen := c.Requests()
		if got := seen[len(seen)-1].URI; got != want {
			t.Errorf("%q under %q was sent as %q, want %q", path, baseURL, got, want)
		}
	}
	sentAs(c.URL, "/a%2Fb|c", "/a%2Fb%7Cc")
	sentAs(c.URL+"/x%2Fy|z", "/a%2Fb", "/x%2Fy%7Cz/a%2Fb")
	sentAs(c.URL+"/x%2Fy", "/a|b", "/x%2Fy/a%7Cb")
	// Every character that a path may hold, next to an encoded slash.
	for char := '!'; char < 0x7f; char++ {
		if strings.ContainsRune(`#%?\`, char) {
			continue
		}
		want := string(char)
		if strings.ContainsRune("\"<>^`{|}", char) {
			want = fmt.Sprintf("%%%02X", char)
		}
		sentAs(c.URL, "/a%2Fb"+string(char)+"%2f", "/a%2Fb"+want+"%2f")
		sentAs(c.URL, "/a"+string(char)+"?b="+string(char), "/a"+want+"?b="+string(char))
	}
}

func TestAnErrorTextIsBounded(t *testing.T) {
	call := func(status int, header map[string]string, answer any, r request) *Error {
		t.Helper()
		text, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = mustTransport(t, "https://id.example.com", httpOptions{client: canned(status, header, string(text))}).call(t.Context(), r)
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("got %v", err)
		}
		return e
	}
	object := func(code, message string) any {
		return map[string]any{"error": map[string]any{"code": code, "message": message}}
	}
	get := request{method: "GET", path: "/x"}

	long := strings.Repeat("\u00e9", 5000) + "MARKER"
	for name, answer := range map[string]any{
		"an envelope": object("internal_error", long), "the token endpoint": map[string]any{"error": "internal_error", "error_description": long},
	} {
		e := call(500, nil, answer, get)
		if e.Code != CodeInternalError || len(e.Error()) > maxMessageBytes+100 || !strings.HasSuffix(e.Message, "\u00e9...") {
			t.Errorf("%s: %d bytes, ending in %q", name, len(e.Error()), e.Message[max(0, len(e.Message)-10):])
		}
		noMarkerIn(t, e, "MARKER")
	}
	// A message of a usual length stays as it is, and one cannot start a new line in a log.
	if e := call(400, nil, object("invalid_input", strings.Repeat("x", maxMessageBytes)), get); e.Message != strings.Repeat("x", maxMessageBytes) {
		t.Error("a message of the limit was changed")
	}
	if e := call(400, nil, object("invalid_input", "a\r\nb\x1b[31m\u2028c \u00e9"), get); e.Message != "a  b [31m c \u00e9" {
		t.Errorf("control characters came out as %q", e.Message)
	}
	// What is no error code is not kept as one, whatever it says.
	for _, code := range []string{strings.Repeat("x", 65), "MARKER is wrong", "MARKER\n", `{"password":"MARKER"}`} {
		for _, answer := range []any{object(code, "m"), map[string]any{"error": code}} {
			e := call(400, nil, answer, get)
			if e.Code != CodeUnexpected || e.Status != 400 {
				t.Errorf("the code %.20q gave %v", code, e.Code)
			}
			noMarkerIn(t, e, "MARKER")
		}
	}
	if e := call(500, map[string]string{"X-Request-ID": long}, object("internal_error", "m"), get); len(e.RequestID) > maxMessageBytes+3 {
		t.Errorf("a request ID of %d bytes was kept", len(e.RequestID))
	}

	// An answer that repeats a short request inside a well-formed error.
	const password = "PW-MARKER"
	body := map[string]any{"email": "a@example.com", "password": password}
	sent, _ := json.Marshal(body)
	form := url.Values{"client_id": {"app"}, "refresh_token": {password}}
	for name, c := range map[string]struct {
		r    request
		echo string
	}{
		"JSON":              {request{method: "POST", path: "/x", json: body}, string(sent)},
		"JSON, cut short":   {request{method: "POST", path: "/x", json: body}, string(sent[:len(sent)-2])},
		"a form":            {request{method: "POST", path: "/x", form: form}, form.Encode()},
		"the Authorization": {request{method: "GET", path: "/x", authorization: "Bearer " + password}, "Bearer " + password},
	} {
		for _, answer := range []any{object("invalid_input", "cannot read "+c.echo), map[string]any{"error": "invalid_input", "error_description": c.echo}} {
			e := call(400, nil, answer, c.r)
			if e.Code != CodeInvalidInput || e.Message == "" {
				t.Errorf("%s: got %q", name, e.Code)
			}
			noMarkerIn(t, e, password)
		}
	}
}

func TestAnErrorTextNeverQuotesASecretOfTheRequest(t *testing.T) {
	const token, secret = "eyJhbGci.TOKEN-MARKER.c2ln", `p "w"/é&MARKER+1` // MARKER is in both
	basic := base64.StdEncoding.EncodeToString([]byte("app:CLIENT-MARKER"))
	post := func(body any) request { return request{method: "POST", path: "/x", json: body} }
	form := func(name, value string) request {
		return request{method: "POST", path: "/x", form: url.Values{"client_id": {"app"}, name: {value}}}
	}
	jsonOf := func(html bool) string {
		var b strings.Builder
		encoder := json.NewEncoder(&b)
		encoder.SetEscapeHTML(html)
		if err := encoder.Encode(secret); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(b.String())
	}
	answers := func(r request, status int, code, message, id string) (errs []*Error) {
		t.Helper()
		for _, answer := range []any{
			map[string]any{"error": map[string]any{"code": code, "message": message}, "meta": map[string]any{"request_id": id}},
			map[string]any{"error": code, "error_description": message},
		} {
			text, err := json.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = mustTransport(t, "https://id.example.com", httpOptions{client: canned(status, map[string]string{"X-Request-ID": id}, string(text))}).call(t.Context(), r)
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("got %v", err)
			}
			errs = append(errs, e)
		}
		return errs
	}

	for name, c := range map[string]struct {
		r    request
		echo string
	}{
		"a bearer token without its scheme": {request{method: "GET", path: "/x", authorization: "Bearer " + token}, token},
		"a bearer token in lower case":      {request{method: "GET", path: "/x", authorization: "Bearer " + token}, strings.ToLower(token)},
		"the Basic value alone":             {request{method: "POST", path: "/x", authorization: "Basic " + basic}, basic},
		"the client secret alone":           {request{method: "POST", path: "/x", authorization: "Basic " + basic}, "CLIENT-MARKER"},
		"a client secret in the form":       {form("client_secret", "MARKER"), "MARKER"},
		"a refresh token alone, JSON":       {post(map[string]any{"client_id": "app", "refresh_token": token}), token},
		"a refresh token alone, a form":     {form("refresh_token", token), token},
		"a code":                            {form("code", token), token},
		"a verifier":                        {form("code_verifier", token), token},
		"a password":                        {post(map[string]any{"password": secret}), secret},
		"an MFA code":                       {post(map[string]any{"mfa_code": "493817"}), "493817"},
		"a code that is a number":           {post(map[string]any{"code": 493817}), "493817"},
		"a member this SDK does not know":   {post(map[string]any{"new_thing": "MARKER"}), "MARKER"},
		"a member further in":               {post(map[string]any{"a": []any{map[string]any{"password": "MARKER"}}, "email": "a@example.com"}), "MARKER"},
		"JSON text of the caller":           {post(json.RawMessage(`{"password":"MARKER"}`)), "MARKER"},
		"a value of the query":              {request{method: "GET", path: "/x?token=MARKER%2B1&q=1"}, "MARKER+1"},
		"a value with a semicolon":          {request{method: "GET", path: "/x?q=1&token=ab;MARKER"}, "ab;MARKER"},
		"a value after a semicolon":         {request{method: "GET", path: "/x?scope=ab;token=MARKER"}, "MARKER"},
		"a query that is only a value":      {request{method: "GET", path: "/x?MARKER%2B1"}, "MARKER+1"},
		"the same as it was sent":           {request{method: "GET", path: "/x?q=1&MARKER%2B1="}, "MARKER%2B1"},
		"JSON with other spaces and order":  {post(map[string]any{"email": "a@example.com", "password": secret}), `{ "password": ` + jsonOf(true) + `, "email": "a@example.com" }`},
		"JSON that escapes less":            {post(map[string]any{"password": secret}), jsonOf(false)},
		"JSON in ASCII":                     {post(map[string]any{"password": secret}), strings.ReplaceAll(jsonOf(false), "é", `\u00E9`)},
		"escaped as in a form":              {post(map[string]any{"password": secret}), url.QueryEscape(secret)},
		"escaped as in a path":              {post(map[string]any{"password": secret}), strings.ToLower(url.PathEscape(secret))},
		"after the part that is kept":       {form("refresh_token", token), strings.Repeat("x", maxMessageBytes-12-len("read : ")) + token},
		"a secret beside a limit":           {request{method: "GET", path: "/x?limit=1&token=MARKER&offset=2"}, "MARKER"},
		"after a limit and a semicolon":     {request{method: "GET", path: "/x?limit=1;token=MARKER"}, "MARKER"},
		"a password beside a description":   {post(map[string]any{"description": "d", "limit": 1, "password": "MARKER"}), "MARKER"},
	} {
		for _, e := range answers(c.r, 400, "invalid_input", "read "+c.echo+": no", c.echo) {
			if e.Code != CodeInvalidInput || e.Message != "status 400; the message repeats a secret of the request and is not shown" || e.RequestID != "" {
				t.Errorf("%s: got %q, %q, %q", name, e.Code, e.Message, e.RequestID)
			}
			noMarkerIn(t, e, "MARKER", "marker", "493817", basic)
		}
	}
	// A token in place of the code.
	for _, e := range answers(form("refresh_token", "rt_MARKER"), 400, "rt_MARKER", "m", "") {
		if e.Code != CodeUnexpected {
			t.Errorf("a token was taken for the code: %v", e)
		}
		noMarkerIn(t, e, "MARKER")
	}

	// One inside the code, in any letter case. A short one may well be a part of a good code.
	const long = "rt_0123456789-MARKER"
	for _, code := range []string{"unknown_token." + long, strings.ToLower(long) + "_is_wrong"} {
		for _, e := range answers(form("refresh_token", long), 400, code, "m", "") {
			if e.Code != CodeUnexpected || e.Status != 400 {
				t.Errorf("%s: got the code %s", code, e.Code)
			}
			noMarkerIn(t, e, long, strings.ToLower(long))
		}
	}
	for _, password := range []string{"invalid", "input", "Invalid_Input"} {
		for _, e := range answers(post(map[string]any{"password": password}), 400, "invalid_input", "m", "") {
			if e.Code != CodeInvalidInput {
				t.Errorf("with the password %s the code became %s", password, e.Code)
			}
		}
	}

	// What is no secret can be named, or the messages would be of no use.
	public := map[string]any{
		"client_id": "app_1", "email": "a@example.com", "name": "Ada", "redirect_uri": "https://app.example.com/cb", "scope": "openid", "grant_type": "password",
		"password": "", "token": nil, "remember_device": true,
	}
	const message = "no app_1, a@example.com, Ada, https://app.example.com/cb, openid or password; true or null"
	for _, e := range answers(request{method: "GET", path: "/x?email=&scope&client_id=app_1"}, 400, "invalid_input", "the email, scope or app_1 is wrong", "") {
		if e.Message != "the email, scope or app_1 is wrong" {
			t.Errorf("names of the query are taken for secrets: %q", e.Message)
		}
	}
	for _, e := range answers(post(public), 400, "invalid_input", message, message) {
		if e.Message != message || e.RequestID != message {
			t.Errorf("got %q, %q", e.Message, e.RequestID)
		}
	}
}
