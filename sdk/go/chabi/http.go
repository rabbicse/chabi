package chabi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// This file is the one place where the SDK talks to Chabi. It sends a request, reads the
// envelope ({"data", "meta"} or {"error", "meta"}) or the token endpoint's RFC 6749
// shapes, and makes the errors. Both clients sit on it.

const (
	// maxAnswerBytes is the largest answer that is read. Chabi's own are far smaller.
	maxAnswerBytes = 1 << 20
	defaultTimeout = 10 * time.Second
	userAgent      = "chabi-sdk-go/" + Version
)

type httpOptions struct {
	// timeout is for a whole call, from the connection to the end of the body. 0 is 10 s.
	timeout           time.Duration
	allowInsecureHTTP bool
	// client is the application's own, or nil. It is copied and never changed.
	client *http.Client
}

// transport makes calls under one base URL.
type transport struct {
	// origin is the scheme, host and port of the base URL; prefix is that and its path,
	// without a slash at the end.
	origin, prefix string
	timeout        time.Duration
	client         *http.Client
}

// request is one call. At most one of json and form is set.
type request struct {
	method string
	// path starts with a slash and may have a query. See checkPath.
	path string
	// json is written with json.Marshal. A json.RawMessage is JSON text that the caller
	// has made, and checked, already.
	json any
	// form is for the token endpoint.
	form url.Values
	// authorization is the Authorization header.
	authorization string
	// header are extra headers. They cannot replace Accept, Content-Type or Authorization.
	// Never add Idempotency-Key: net/http sends a POST that has one again when the
	// connection breaks, and a refresh token must not be sent twice.
	header map[string]string
}

func newTransport(baseURL string, opts httpOptions) (*transport, error) {
	const what = "the base URL"
	u, err := secureURL(baseURL, opts.allowInsecureHTTP, what)
	if err != nil {
		return nil, err
	}
	// Looked for in the text: url.Parse does not say that there was an empty one.
	if strings.ContainsAny(baseURL, "?#") {
		return nil, errors.New("chabi: the base URL must not have a query or a fragment")
	}
	_, path, _ := strings.Cut(baseURL, "://")
	_, path, _ = strings.Cut(path, "/")
	if path = strings.TrimRight(path, "/"); path != "" {
		path = "/" + path
		if err := checkPath(path); err != nil {
			return nil, fmt.Errorf("chabi: the base URL: %w", err)
		}
	}
	if opts.timeout < 0 {
		return nil, errors.New("chabi: the time limit must not be negative")
	}
	if opts.timeout == 0 {
		opts.timeout = defaultTimeout
	}
	origin := originOf(u)
	return &transport{origin: origin, prefix: origin + path, timeout: opts.timeout, client: newHTTPClient(opts.client)}, nil
}

// newHTTPClient is a client that follows no redirect: a copy of the application's own, or
// a new one.
func newHTTPClient(own *http.Client) *http.Client {
	var client http.Client
	if own != nil {
		client = *own
	} else {
		client.Transport = newDefaultTransport()
	}
	// Chabi never redirects, so a redirect is somebody else answering, and following a 307
	// or 308 would send the password or the secret again, to them.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

// newDefaultTransport is a copy of the standard transport that uses no proxy for http:.
// The SDK allows http: for a loopback host, or one the application vouches for. Through a
// proxy the request would leave that path in clear text, and Go's own rule spares only
// "localhost" and loopback addresses, not "app.localhost".
func newDefaultTransport() *http.Transport {
	var t *http.Transport
	if standard, ok := http.DefaultTransport.(*http.Transport); ok {
		t = standard.Clone()
	} else { // the application has replaced it
		t = &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}
	}
	if proxy := t.Proxy; proxy != nil {
		t.Proxy = func(r *http.Request) (*url.URL, error) {
			if r.URL.Scheme != "https" {
				return nil, nil
			}
			return proxy(r)
		}
	}
	return t
}

func isLoopback(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

// secureURL refuses a URL that would carry credentials or keys in clear text: https:
// always passes, http: only for a loopback host or when the application allowed it. It
// refuses a user name or password in the URL too. The errors say what the URL is for and
// never quote it.
func secureURL(raw string, allowInsecure bool, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" { // err quotes the URL
		return nil, fmt.Errorf("chabi: %s is not an absolute URL", what)
	}
	if u.User != nil {
		return nil, fmt.Errorf("chabi: %s must not hold a user name or a password", what)
	}
	if u.Scheme == "https" || u.Scheme == "http" && (allowInsecure || isLoopback(u.Hostname())) {
		return u, nil
	}
	return nil, fmt.Errorf("chabi: %s must use https; http is accepted only for a loopback host or with AllowInsecureHTTP", what)
}

// originOf is the scheme, host and port of a URL in one spelling: lower case, and without
// the port when it is the scheme's own.
func originOf(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && port != map[string]string{"https": "443", "http": "80"}[u.Scheme] {
		host += ":" + port
	}
	return (&url.URL{Scheme: u.Scheme, Host: host}).String()
}

// checkPath refuses a path that could lead out from under the base URL, or that is not one
// that can be sent as it is. A base URL with a path shares its host with something else,
// which must not get the call. A query is allowed, and its text may be anything.
//
// It looks at the text and must run before url.Parse, which cuts a fragment off and would
// hide what is around it. The errors never quote the path.
func checkPath(path string) error {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return errors.New("chabi: a path must start with one slash")
	}
	for i := 0; i < len(path); i++ {
		if c := path[i]; c <= ' ' || c >= 0x7f || c == '#' || c == '\\' {
			return errors.New(`chabi: a path must not hold "#", a backslash, white space, a control character or one outside ASCII; percent-encode it`)
		}
	}
	if _, err := url.PathUnescape(path); err != nil {
		return errors.New("chabi: a path must not hold a percent sign that is not part of an escape")
	}
	path, _, _ = strings.Cut(path, "?")
	path, _ = url.PathUnescape(path)
	for segment := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == "." || segment == ".." {
			return errors.New(`chabi: a path must not have "." or ".." as a segment`)
		}
	}
	return nil
}

func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return s != ""
}

// checkHeader refuses a header that cannot be sent, before net/http sees it. The errors
// name the header at most, never the value.
func checkHeader(name, value string) error {
	if !isToken(name) {
		return errors.New("chabi: a header name is not one that can be sent")
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c < ' ' && c != '\t' || c == 0x7f {
			return fmt.Errorf("chabi: the %s header holds a line break or another control character", name)
		}
	}
	return nil
}

// body is the request's body and its media type; both are empty when it has none.
func (r request) body() (body []byte, mediaType string, err error) {
	if r.json != nil && r.form != nil {
		return nil, "", errors.New("chabi: a call takes JSON or a form, not both")
	}
	if (r.json != nil || r.form != nil) && (r.method == http.MethodGet || r.method == http.MethodHead) {
		return nil, "", errors.New("chabi: a GET or HEAD call takes no body")
	}
	switch {
	case r.json != nil:
		if body, err = json.Marshal(r.json); err != nil { // err can quote the body
			return nil, "", errors.New("chabi: the body cannot be written as JSON")
		}
		return body, "application/json", nil
	case r.form != nil:
		return []byte(r.form.Encode()), "application/x-www-form-urlencoded", nil
	}
	return nil, "", nil
}

// build makes the HTTP request, or says why the call cannot be sent.
func (t *transport) build(ctx context.Context, r request) (*http.Request, error) {
	if !isToken(r.method) {
		return nil, errors.New("chabi: the method is not one that can be sent")
	}
	if err := checkPath(r.path); err != nil {
		return nil, err
	}
	body, mediaType, err := r.body()
	if err != nil {
		return nil, err
	}
	header := http.Header{"User-Agent": {userAgent}}
	for name, value := range r.header {
		if err := checkHeader(name, value); err != nil {
			return nil, err
		}
		header.Set(name, value)
	}
	header.Set("Accept", "application/json")
	header.Del("Content-Type")
	if mediaType != "" {
		header.Set("Content-Type", mediaType)
	}
	header.Del("Authorization")
	if r.authorization != "" {
		if err := checkHeader("Authorization", r.authorization); err != nil {
			return nil, err
		}
		header.Set("Authorization", r.authorization)
	}
	var reader io.Reader
	if mediaType != "" {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, t.prefix+r.path, reader)
	if err != nil { // err can quote the URL
		return nil, errors.New("chabi: the request cannot be made")
	}
	req.Header = header
	return req, nil
}

// call sends a request and reads the answer. For a form it returns the whole answer,
// otherwise the envelope's data; nil when the answer has no body. What Chabi answers, and
// no answer, is an *Error. A call that was not sent because it is malformed is another
// error, and a mistake in the program.
func (t *transport) call(ctx context.Context, r request) (json.RawMessage, error) {
	limited, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	req, err := t.build(limited, r)
	if err != nil {
		return nil, err
	}
	// What an error says about the call: not the query, a header or the body.
	path, _, _ := strings.Cut(r.path, "?")
	label := r.method + " " + path

	res, err := t.client.Do(req)
	if err != nil {
		return nil, unavailable(CodeUnavailable, label+": no answer", causeOf(ctx, err))
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		// Where it leads is not said: that is for whoever answered to choose.
		return nil, unavailable(CodeUnavailable, label+": the answer was a redirect, which is not followed", nil)
	}
	text, err := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes+1))
	if err != nil {
		return nil, unavailable(CodeUnavailable, label+": the answer did not arrive in full", causeOf(ctx, err))
	}
	return readAnswer(label, res, text, r.form != nil)
}

// readAnswer reads the text of an answer that is not a redirect. With whole, a good answer
// is returned as it is and not taken out of the envelope.
func readAnswer(label string, res *http.Response, text []byte, whole bool) (json.RawMessage, error) {
	status := res.StatusCode
	ok := status >= 200 && status < 300
	// What the answer said is not repeated: it is not known to be Chabi's.
	invalid := func(why string) error {
		return unavailable(CodeInvalidResponse, fmt.Sprintf("%s: the answer (status %d) %s", label, status, why), nil)
	}
	failure := func(code, message string, details map[string]string) *Error {
		e := apiError(status, code, message, details)
		e.RequestID = res.Header.Get("X-Request-ID")
		e.RetryAfter = retryAfter(res.Header.Get("Retry-After"))
		return e
	}

	if len(text) > maxAnswerBytes {
		return nil, invalid("is too large")
	}
	if len(text) == 0 {
		if ok {
			return nil, nil
		}
		return nil, failure(CodeUnexpected, fmt.Sprintf("%s: status %d with no error", label, status), nil)
	}
	// A map and not a struct: encoding/json matches a struct's members in any letter case.
	var answer map[string]json.RawMessage
	if !json.Valid(text) {
		return nil, invalid("is not JSON")
	}
	if json.Unmarshal(text, &answer) != nil || answer == nil {
		return nil, invalid("is not a JSON object")
	}

	switch e := decodeAny(answer["error"]).(type) {
	case map[string]any:
		code, _ := e["code"].(string)
		if code == "" {
			break
		}
		message, isText := e["message"].(string)
		if !isText {
			message = code
		}
		err := failure(code, message, detailsOf(e["details"]))
		if meta, _ := decodeAny(answer["meta"]).(map[string]any); meta != nil {
			if id, isText := meta["request_id"].(string); isText {
				err.RequestID = id
			}
		}
		return nil, err
	case string:
		// The token endpoint's shape (RFC 6749 section 5.2).
		if e == "" {
			break
		}
		description, _ := decodeAny(answer["error_description"]).(string)
		if description == "" {
			description = e
		}
		return nil, failure(e, description, nil)
	}
	if !ok {
		return nil, failure(CodeUnexpected, fmt.Sprintf("%s: status %d with no error code", label, status), nil)
	}
	if whole {
		return text, nil
	}
	data, found := answer["data"]
	if !found {
		return nil, invalid("is not the documented shape")
	}
	return data, nil
}

// decodeAny decodes a member that may be missing or of any type. A number keeps its digits.
func decodeAny(raw json.RawMessage) any {
	if raw == nil {
		return nil
	}
	var v any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&v) != nil {
		return nil
	}
	return v
}

// detailsOf are an error's details: what is not a string or a number is left out.
func detailsOf(v any) map[string]string {
	members, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	details := make(map[string]string, len(members))
	for name, value := range members {
		switch value := value.(type) {
		case string:
			details[name] = value
		case json.Number:
			details[name] = value.String()
		}
	}
	return details
}

// retryAfter reads whole seconds. The date form, and anything else, is not guessed at.
func retryAfter(header string) time.Duration {
	seconds, err := strconv.ParseUint(strings.TrimSpace(header), 10, 32)
	if err != nil {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// The causes of a failed call that have no error of the standard library to stand for them.
var (
	errDNS              = errors.New("dns")
	errTLS              = errors.New("tls")
	errConnectionClosed = errors.New("connection closed")
	errNetwork          = errors.New("network")
)

// causeOf is what an error of http.Client is reported as. The error itself is not kept: it
// quotes the URL, and may quote a header or part of an answer. ctx is the caller's.
func causeOf(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	switch {
	case has[*net.DNSError](err):
		return errDNS
	case has[*tls.CertificateVerificationError](err), has[tls.RecordHeaderError](err), has[tls.AlertError](err),
		has[x509.HostnameError](err), has[x509.UnknownAuthorityError](err), has[x509.CertificateInvalidError](err):
		return errTLS
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		return errConnectionClosed
	}
	return errNetwork
}

func has[T error](err error) bool {
	var target T
	return errors.As(err, &target)
}
