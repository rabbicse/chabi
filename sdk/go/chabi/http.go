package chabi

import (
	"bytes"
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
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
)

// This file is the one place where the SDK talks to Chabi. It sends a request, reads the
// envelope ({"data", "meta"} or {"error", "meta"}) or the token endpoint's RFC 6749
// shapes, and makes the errors. Both clients sit on it.

const (
	// maxAnswerBytes is the largest answer that is read. Chabi's own are far smaller.
	maxAnswerBytes = 1 << 20
	// maxMessageBytes is how much of a message is kept. Chabi's own are shorter.
	maxMessageBytes = 256
	// minLongSecretBytes is the length from which a secret is looked for inside a code or a path too.
	minLongSecretBytes = 16
	defaultTimeout     = 10 * time.Second
	userAgent          = "chabi-sdk-go/" + Version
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
	// givenUp, when set, is called when the call is given up while its answer may still come,
	// with where that will be sent.
	givenUp func(ended <-chan outcome[json.RawMessage])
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
	return &transport{origin: origin, prefix: origin + escapePath(path), timeout: opts.timeout, client: newHTTPClient(opts.client)}, nil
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

// checkPath refuses a path that could lead out from under the base URL, or that cannot be
// sent. escapePath makes the rest ready. A base URL with a path shares its host with
// something else, which must not get the call. A "." or ".." as a part of the path (see
// hasDots) is refused as it is, and decoded up to four times: one more than in an ID, which is
// encoded once in its path. A query is allowed, and may have dots.
//
// The rule is the same in the Python and the TypeScript SDK (testdata/cases.json).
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
	if path, _, _ = strings.Cut(path, "?"); hasDots(path, 4) {
		return errors.New(`chabi: a path must not have "." or ".." as a segment, also percent-encoded`)
	}
	return nil
}

// partOfDots finds a "." or ".." between slashes or backslashes, also when something follows
// that some servers drop, or blanks come before it. escapeOfASCII is what decodes to one
// ASCII character.
var (
	partOfDots    = regexp.MustCompile(`(?:^|[/\\])[\x00-\x20\x7f]*\.\.?(?:[/\\;?#\x00-\x20\x7f]|$)`)
	escapeOfASCII = regexp.MustCompile(`%[0-7][0-9A-Fa-f]`)
)

// hasDots reports whether a text has a "." or ".." as a part of a path (see partOfDots), as it
// is or percent-decoded up to so many times.
func hasDots(text string, decodings int) bool {
	for range decodings {
		if partOfDots.MatchString(text) {
			return true
		}
		text = escapeOfASCII.ReplaceAllStringFunc(text, unescape)
	}
	return partOfDots.MatchString(text)
}

// unescape is the byte that a percent-escape stands for.
func unescape(escape string) string {
	c, _ := strconv.ParseUint(escape[1:], 16, 8)
	return string([]byte{byte(c)})
}

// escapePath percent-encodes the characters of a path that net/url would not send as they
// are, and leaves the query. Without it, one of them makes net/url write the whole path
// anew from its decoded form, and an encoded slash becomes a real one: another resource.
func escapePath(path string) string {
	path, query, found := strings.Cut(path, "?")
	path = pathEscaper.Replace(path)
	if found {
		path += "?" + query
	}
	return path
}

var pathEscaper = strings.NewReplacer(`"`, "%22", "<", "%3C", ">", "%3E", "^", "%5E", "`", "%60", "{", "%7B", "|", "%7C", "}", "%7D")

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

// build makes the HTTP request and gives its body, or says why the call cannot be sent.
func (t *transport) build(ctx context.Context, r request) (*http.Request, []byte, error) {
	if !isToken(r.method) {
		return nil, nil, errors.New("chabi: the method is not one that can be sent")
	}
	if err := checkPath(r.path); err != nil {
		return nil, nil, err
	}
	body, mediaType, err := r.body()
	if err != nil {
		return nil, nil, err
	}
	header := http.Header{"User-Agent": {userAgent}}
	for name, value := range r.header {
		if err := checkHeader(name, value); err != nil {
			return nil, nil, err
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
			return nil, nil, err
		}
		header.Set("Authorization", r.authorization)
	}
	var reader io.Reader
	if mediaType != "" {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, t.prefix+escapePath(r.path), reader)
	if err != nil { // err can quote the URL
		return nil, nil, errors.New("chabi: the request cannot be made")
	}
	req.Header = header
	return req, body, nil
}

// call sends a request and reads the answer. For a form it returns the whole answer,
// otherwise the envelope's data; nil when the answer has no body. What Chabi answers, and
// no answer, is an *Error. A call that was not sent because it is malformed is another
// error, and a mistake in the program.
func (t *transport) call(ctx context.Context, r request) (json.RawMessage, error) {
	limited, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	req, body, err := t.build(limited, r)
	if err != nil {
		return nil, err
	}

	whole, sent := r.form != nil, secretsIn(r, body)
	label := labelOf(r, sent.all())

	// An application's own transport may not look at the context, and must not hold the caller:
	// a Session would be stuck. What it brings after that is dropped, unless givenUp takes it.
	broken := unavailable(CodeUnavailable, label+": the HTTP client panicked", errPanicked)
	ended := apart(broken, func() (json.RawMessage, error) { return t.send(ctx, req, label, whole, sent) })
	select {
	case o := <-ended:
		return o.value, o.err
	case <-limited.Done():
		select {
		case o := <-ended: // both were ready, and an answer may hold the next refresh token
			return o.value, o.err
		default:
		}
		if r.givenUp != nil {
			r.givenUp(ended)
		}
		return nil, unavailable(CodeUnavailable, label+": no answer", causeOf(ctx, limited.Err()))
	}
}

// labelOf is what an error says about the call: the method and the path. Not the query, a
// header or the body, and not a path that has one of the secrets in it, such as a token that
// was given in place of an ID.
func labelOf(r request, secrets []string) string {
	path, _, _ := strings.Cut(r.path, "?")
	if quotes(path, longOnes(secrets)) || slices.ContainsFunc(strings.Split(path, "/"), func(segment string) bool {
		decoded, _ := url.PathUnescape(segment)
		return slices.Contains(secrets, decoded)
	}) {
		return r.method + " (the path repeats a secret of the request and is not shown)"
	}
	return r.method + " " + path
}

// longOnes are the secrets that are looked for inside another text too. A short one, such as
// a password, may well be a part of a good code or path, and is compared with the whole of it.
func longOnes(secrets []string) []string {
	var long []string
	for _, secret := range secrets {
		if len(secret) >= minLongSecretBytes {
			long = append(long, secret)
		}
	}
	return long
}

// outcome is what a function returned.
type outcome[T any] struct {
	value T
	err   error
}

// apart runs do on a goroutine of its own, and sends what it returned. In do an application's
// own transport is called. When that panics, or ends its goroutine (runtime.Goexit), the error
// is broken: the application could not recover there, and its program would end.
func apart[T any](broken error, do func() (T, error)) <-chan outcome[T] {
	ended := make(chan outcome[T], 1)
	go func() {
		o := outcome[T]{err: broken}
		defer func() {
			// What it panicked with is not kept: it can quote what was sent.
			_ = recover()
			ended <- o
		}()
		o.value, o.err = do()
	}()
	return ended
}

// send sends the request of a call and reads the answer. ctx is the caller's, without the
// time limit of the call, which req has.
func (t *transport) send(ctx context.Context, req *http.Request, label string, whole bool, sent secrets) (json.RawMessage, error) {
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
	return readAnswer(label, res, text, whole, sent)
}

// readAnswer reads the text of an answer that is not a redirect. With whole, a good answer
// is returned as it is and not taken out of the envelope. No error quotes one of the
// secrets, which are what the request sent.
func readAnswer(label string, res *http.Response, text []byte, whole bool, sent secrets) (json.RawMessage, error) {
	secrets := sent.all()
	long := longOnes(secrets)
	status := res.StatusCode
	ok := status >= 200 && status < 300
	// What the answer said is not repeated: it is not known to be Chabi's.
	invalid := func(why string) error {
		return unavailable(CodeInvalidResponse, fmt.Sprintf("%s: the answer (status %d) %s", label, status, why), nil)
	}
	// What a server says is looked at before it is cut: half a secret is not noticed.
	message := func(said string) string {
		if quotes(said, secrets) {
			return fmt.Sprintf("status %d; the message repeats a secret of the request and is not shown", status)
		}
		return shorten(said)
	}
	// A short value of the body, such as a small number, is in many an ID by chance.
	requestID := func(said string) string {
		if quotes(said, sent.kept) || quotes(said, long) || isOneOf(said, sent.inBody) {
			return ""
		}
		return shorten(said)
	}
	isCode := func(code string) bool { return isCode(code) && !slices.Contains(secrets, code) && !quotes(code, long) }
	failure := func(code, message string, details map[string]string) *Error {
		e := apiError(status, code, message, details)
		e.RequestID = requestID(res.Header.Get("X-Request-ID"))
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
		return nil, failure(CodeUnexpected, shorten(fmt.Sprintf("%s: status %d with no error", label, status)), nil)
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
		if !isCode(code) {
			break
		}
		said, isText := e["message"].(string)
		if !isText {
			said = code
		}
		err := failure(code, message(said), detailsOf(e["details"]))
		if meta, _ := decodeAny(answer["meta"]).(map[string]any); meta != nil {
			if id, isText := meta["request_id"].(string); isText {
				err.RequestID = requestID(id)
			}
		}
		return nil, err
	case string:
		// The token endpoint's shape (RFC 6749 section 5.2).
		if !isCode(e) {
			break
		}
		description, _ := decodeAny(answer["error_description"]).(string)
		if description == "" {
			description = e
		}
		return nil, failure(e, message(description), nil)
	}
	if !ok {
		return nil, failure(CodeUnexpected, shorten(fmt.Sprintf("%s: status %d with no error code", label, status)), nil)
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

// isCode reports whether an error code of an answer can be one. Codes are printed, so text
// that is none, such as a request that came back, is not kept as one.
func isCode(code string) bool {
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return code != "" && len(code) <= 64
}

// shorten cuts text of an answer that errors print to maxMessageBytes, and puts a space
// for what cannot be printed, line breaks among them.
func shorten(text string) string {
	cut := len(text) > maxMessageBytes
	if cut {
		text = text[:maxMessageBytes]
	}
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	if cut {
		text += "..."
	}
	return text
}

// publicMembers are the members of a request that an error may show. The value of every
// other one counts as a secret, also of one that this SDK does not know. Inside "fields" none is public.
var publicMembers = map[string]bool{
	"client_id": true, "email": true, "name": true, "redirect_uri": true, "scope": true, "grant_type": true, "response_type": true,
	"code_challenge": true, "code_challenge_method": true,
	"description": true, "limit": true, "offset": true, "status": true, "expires_in_seconds": true,
}

// secrets are the values a request sent that no error may show. kept are those that the application
// or the user is known by, and those of the query; inBody are the others of the body.
type secrets struct{ kept, inBody []string }

func (s secrets) all() []string { return slices.Concat(s.kept, s.inBody) }

// secretsIn finds the secrets of a request: the credentials of its Authorization header, together
// and the password of Basic alone, and what its body and its query have in members that are not
// public.
func secretsIn(r request, body []byte) secrets {
	var sent secrets
	addTo := func(list *[]string, value string) {
		if value != "" {
			*list = append(*list, value)
		}
	}
	add := func(value string) { addTo(&sent.kept, value) }
	scheme, credentials, found := strings.Cut(r.authorization, " ")
	if !found {
		credentials = scheme
	}
	credentials = strings.Trim(credentials, " \t") // net/http sends none at the end
	add(credentials)
	if strings.EqualFold(scheme, "Basic") {
		if pair, err := base64.StdEncoding.DecodeString(credentials); err == nil {
			_, password, _ := strings.Cut(string(pair), ":")
			add(password)
		}
	}
	// listFor says where the value of a member goes that is in a body, or in a member of one, whose
	// values go to list: a client secret can be there too.
	listFor := func(name string, list *[]string) *[]string {
		if isClientSecret(name) {
			return &sent.kept
		}
		return list
	}
	for name, list := range r.form {
		if !publicMembers[name] {
			for _, value := range list {
				addTo(listFor(name, &sent.inBody), value)
			}
		}
	}
	// The query is the application's own text. url.ParseQuery leaves out what it does not
	// like, so it is taken apart here: what comes after a semicolon counts as a pair too, and
	// a name without a value is taken for a value.
	addPair := func(pair string) {
		name, value, _ := strings.Cut(pair, "=")
		if decoded, _ := url.QueryUnescape(name); publicMembers[decoded] {
			return
		}
		if value == "" {
			value = name
		}
		add(value)
		if decoded, err := url.QueryUnescape(value); err == nil && decoded != value {
			add(decoded)
		}
	}
	_, query, _ := strings.Cut(r.path, "?")
	for pair := range strings.SplitSeq(query, "&") {
		addPair(pair)
		if strings.Contains(pair, ";") {
			for part := range strings.SplitSeq(pair, ";") {
				addPair(part)
			}
		}
	}
	// all is set inside "fields": there the names are the tenant's own, also when one is that of a
	// public member, and a boolean is a value too.
	var walk func(v any, all bool, list *[]string)
	walk = func(v any, all bool, list *[]string) {
		switch v := v.(type) {
		case string:
			addTo(list, v)
		case json.Number:
			addTo(list, v.String())
		case bool:
			if all {
				addTo(list, strconv.FormatBool(v))
			}
		case []any:
			for _, member := range v {
				walk(member, all, list)
			}
		case map[string]any:
			for name, member := range v {
				switch {
				case all:
					walk(member, true, list)
				case !publicMembers[name]:
					// Chabi reads its members in any letter case.
					walk(member, strings.EqualFold(name, "fields"), listFor(name, list))
				}
			}
		}
	}
	if r.json != nil {
		walk(decodeAny(body), false, &sent.inBody)
	}
	return sent
}

var anyEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// quotes reports whether a text has one of the secrets in it, whole: as it is, or escaped
// for JSON or for a URL, in any letter case. A part of a secret is not noticed.
//
// Programs do not agree on what they percent-encode, so the text is decoded, as a path and as
// a form, and not the secret encoded.
func quotes(text string, secrets []string) bool { return hasAny(text, secrets, strings.Contains) }

// isOneOf reports whether a text is one of the secrets, written in any of the ways that quotes knows.
func isOneOf(text string, secrets []string) bool {
	return hasAny(text, secrets, func(text, secret string) bool { return text == secret })
}

func hasAny(text string, secrets []string, match func(text, secret string) bool) bool {
	texts := []string{strings.ToLower(text)}
	for _, encoded := range []string{text, strings.ReplaceAll(text, "+", " ")} {
		decoded := strings.ToLower(anyEscape.ReplaceAllStringFunc(encoded, unescape))
		if !slices.Contains(texts, decoded) {
			texts = append(texts, decoded)
		}
	}
	for _, secret := range secrets {
		for _, spelling := range spellings(secret) {
			spelling = strings.ToLower(spelling)
			if slices.ContainsFunc(texts, func(text string) bool { return match(text, spelling) }) {
				return true
			}
		}
	}
	return false
}

// spellings are a text as it is, and as programs write it inside a JSON string: with "<", ">"
// and "&" escaped or not, in ASCII only or not, and with "/" as "\/" or not.
func spellings(text string) []string {
	var b strings.Builder
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	encoder.Encode(text) // a string can always be written
	plain := strings.Trim(b.String(), "\n")
	plain = plain[1 : len(plain)-1]
	var ascii strings.Builder
	for _, r := range plain {
		if r < 0x80 {
			ascii.WriteRune(r)
			continue
		}
		for _, unit := range utf16.AppendRune(nil, r) {
			fmt.Fprintf(&ascii, `\u%04x`, unit)
		}
	}
	found := []string{text}
	for _, one := range []string{plain, ascii.String()} {
		html := htmlEscaper.Replace(one)
		for _, spelling := range []string{one, html, strings.ReplaceAll(one, "/", `\/`), strings.ReplaceAll(html, "/", `\/`)} {
			if !slices.Contains(found, spelling) {
				found = append(found, spelling)
			}
		}
	}
	return found
}

var htmlEscaper = strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`)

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
	errPanicked         = errors.New("panic")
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
