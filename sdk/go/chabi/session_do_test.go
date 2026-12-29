package chabi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

const apiOrigin = "https://api.example.com"

// resource is the application's own API, in memory. It notes what it gets.
type resource struct {
	// answer gives the status for a request, the first of which is number 1. It is 200
	// without it, and 0 is no answer.
	answer func(number int, r *http.Request) int

	mu   sync.Mutex
	got  []string // "<Authorization> <method> <URL> <body>"
	open int      // the answers whose body was not closed
}

func (a *resource) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	a.mu.Lock()
	a.got = append(a.got, strings.TrimSpace(strings.Join([]string{strings.Join(r.Header["Authorization"], "+"), r.Method, r.URL.String(), string(body)}, " ")))
	number := len(a.got)
	a.mu.Unlock()
	status := 200
	if a.answer != nil {
		status = a.answer(number, r)
	}
	if status == 0 {
		return nil, errors.New("TRANSPORT-MARKER")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.open++
	return &http.Response{
		StatusCode: status, Header: http.Header{"Location": {apiOrigin + "/elsewhere?LOCATION-MARKER"}, "Set-Cookie": {"c=1"}}, ContentLength: -1, Request: r,
		Body: &closing{Reader: strings.NewReader("the answer"), closed: func() { a.mu.Lock(); defer a.mu.Unlock(); a.open-- }},
	}, nil
}

// has checks what the API got, since the start, and that no answer was left open.
func (a *resource) has(t *testing.T, what string, want ...string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.Equal(a.got, want) {
		t.Errorf("%s: the API got %q, want %q", what, a.got, want)
	}
	if a.open != 0 {
		t.Errorf("%s: %d answers were not closed", what, a.open)
	}
}

// config is that of a session which sends to the API.
func (a *resource) config() SessionConfig {
	return SessionConfig{AllowedOrigins: []string{apiOrigin}, HTTPClient: &http.Client{Transport: a}}
}

// closing is a body that says when it is closed, the first time.
type closing struct {
	io.Reader
	once   sync.Once
	closed func()
}

func (c *closing) Close() error { c.once.Do(c.closed); return nil }

func requestTo(t *testing.T, method, to string, body io.Reader) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, to, body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// answers has a request sent, and checks the status and the whole body of the answer.
func answers(t *testing.T, what string, s *Session, r *http.Request, status int) {
	t.Helper()
	res, err := s.Do(r)
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	defer res.Body.Close()
	if text, err := io.ReadAll(res.Body); res.StatusCode != status || string(text) != "the answer" || err != nil {
		t.Errorf("%s: the answer is %d %q (%v), want %d", what, res.StatusCode, text, err, status)
	}
}

// noAnswer has a request sent, and gives the error.
func noAnswer(t *testing.T, what string, s *Session, r *http.Request) error {
	t.Helper()
	res, err := s.Do(r)
	if res != nil || err == nil {
		t.Errorf("%s: got the answer %v and the error %v, want only an error", what, res != nil, err)
	}
	return err
}

func TestTheAccessTokenGoesOnlyToAllowedOrigins(t *testing.T) {
	api := &resource{}
	config := api.config()
	config.AllowedOrigins = []string{"https://API.example.com:443/", "https://api.example.com:8443", "http://localhost:3000", "https://[2001:DB8::1]"}
	inBubble(t, config, func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		var want []string
		for _, to := range []string{
			"https://api.example.com", "https://api.example.com/x?y=1", "https://api.example.com:443/", "https://api.example.com:/", "HTTPS://API.EXAMPLE.COM/x",
			"https://api.example.com:8443/x", "http://localhost:3000/x", "https://[2001:db8::1]/x",
		} {
			r := requestTo(t, "GET", to, nil)
			answers(t, to, s, r, 200)
			want = append(want, "Bearer access-a-1 GET "+r.URL.String())
		}
		api.has(t, "the allowed ones", want...)

		refused := func(what string, change func(*http.Request)) {
			t.Helper()
			closed := false
			r := requestTo(t, "POST", apiOrigin+"/PATH-MARKER?QUERY-MARKER", strings.NewReader("BODY-MARKER"))
			r.Body = &closing{Reader: r.Body, closed: func() { closed = true }}
			change(r)
			err := noAnswer(t, what, s, r)
			if e := (*Error)(nil); errors.As(err, &e) {
				t.Errorf("%s: %v is an *Error, and this is a mistake of the program", what, err)
			}
			noMarkerIn(t, err, "MARKER", "access-a-1")
			if !closed {
				t.Errorf("%s: the body was not closed", what)
			}
			api.has(t, what, want...)
		}
		for _, to := range []string{
			"https://example.com", "https://evil.example", "https://x.api.example.com", "https://api.example.com.evil.example", "https://api.example.com.", "https://api-example.com",
			"http://api.example.com", "http://api.example.com:443", "https://api.example.com:8444", "https://api.example.com:80", "https://api.example.com:0443", "http://api.example.com:8443",
			"https://localhost:3000", "http://localhost", "http://127.0.0.1:3000", "http://localhost:3001",
			"https://user:MARKER@api.example.com", "https://user@api.example.com", "https://@api.example.com", "https://api.example.com@evil.example",
			"ftp://api.example.com", "ws://api.example.com", "blob:https://api.example.com", "//api.example.com/x", "/x", "api.example.com", "", "https:///x", "https:api.example.com",
			// strings.ToLower makes an "i" of this letter, and net/http looks up another host.
			"https://ap\u0130.example.com", "https://ap%C4%B0.example.com", "https://\uff41pi.example.com",
		} {
			refused(to, func(r *http.Request) {
				u, err := url.Parse(to)
				if err != nil {
					t.Fatal(err)
				}
				r.URL, r.Host = u, u.Host
			})
		}
		for what, change := range map[string]func(*http.Request){
			"another Host": func(r *http.Request) { r.Host = "evil.example" }, "a Host with another port": func(r *http.Request) { r.Host = "api.example.com:8443" },
			"no URL": func(r *http.Request) { r.URL = nil }, "a request line for another host": func(r *http.Request) { r.URL.Opaque = "//evil.example/x" },
			"a scheme in upper case": func(r *http.Request) { r.URL.Scheme = "HTTPS" }, "a RequestURI": func(r *http.Request) { r.RequestURI = "/x" },
			"an Authorization header":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer MARKER") },
			"an empty Authorization header": func(r *http.Request) { r.Header.Set("Authorization", "") },
			"one that is not canonical":     func(r *http.Request) { r.Header["authorizatioN"] = []string{"Bearer MARKER"} },
			"a line break in a header":      func(r *http.Request) { r.Header.Set("X-Note", "a\r\nAuthorization: MARKER") },
			"a header name that is none":    func(r *http.Request) { r.Header["X MARKER"] = []string{"x"} },
			"a method that is none":         func(r *http.Request) { r.Method = "GET /MARKER" },
		} {
			refused(what, change)
		}
		chabi.sent("in all")

		// No Host is the URL's.
		r := requestTo(t, "GET", apiOrigin, nil)
		r.Host, r.Header, r.Method = "", nil, ""
		answers(t, "a bare request", s, r, 200)

		// Without the option there is no such origin.
		s = newSession(t, chabi, SessionConfig{HTTPClient: &http.Client{Transport: api}})
		returned(t, "Adopt", s.Adopt(t.Context(), chabi.signIn("b")), nil)
		noAnswer(t, "no AllowedOrigins", s, requestTo(t, "GET", apiOrigin, nil))
		api.has(t, "no AllowedOrigins", append(want, "Bearer access-a-1  "+apiOrigin)...)
	})

	for _, origin := range []string{
		"", "api.example.com", "//api.example.com", "https://", "https://api.example.com/v1", "https://api.example.com//", "https://api.example.com?", "https://api.example.com/?x=1", "https://api.example.com#",
		"https://user:MARKER@api.example.com", "https://@api.example.com", "https://*.example.com", "*", "https://ap\u0130.example.com", "ftp://api.example.com", "http://api.example.com", "http://localhost.example.com",
	} {
		s, err := NewSession(emptyAPI{}, SessionConfig{AllowedOrigins: []string{apiOrigin, origin}})
		if s != nil || err == nil || !strings.Contains(err.Error(), "AllowedOrigins") {
			t.Errorf("the origin %q gave the error %v", origin, err)
		}
		noMarkerIn(t, err, "MARKER")
	}
	inBubble(t, SessionConfig{AllowInsecureHTTP: true, AllowedOrigins: []string{"http://api.example.com"}, HTTPClient: &http.Client{Transport: &resource{}}}, func(t *testing.T, s *Session, _ *testAPI, _ *testStore) {
		answers(t, "AllowInsecureHTTP", s, requestTo(t, "GET", "http://api.example.com/x", nil), 200)
		noAnswer(t, "AllowInsecureHTTP, but another origin", s, requestTo(t, "GET", "https://api.example.com/x", nil))
	})
}

func TestTheSessionOfAPublicClientSendsToChabi(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	me := func(s *Session) error {
		t.Helper()
		res, err := s.Do(requestTo(t, "GET", c.URL+fakechabi.Me, nil))
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if text, _ := io.ReadAll(res.Body); res.StatusCode != 200 || !strings.Contains(string(text), c.User.Email) {
			t.Errorf("Chabi answered %d %s", res.StatusCode, text)
		}
		return nil
	}
	s, tokens := sessionOf(t, c, client, SessionConfig{})
	returned(t, "the default", me(s), nil)

	// After Chabi has refused the token: the session is asked for another one.
	c.FailNext(fakechabi.Me, 401, fakechabi.Failure{})
	returned(t, "a refused token", me(s), nil)
	refreshesAre(t, c, 1)
	if got := lastTo(t, c, fakechabi.Me).Header.Get("Authorization"); got == bearer(tokens.AccessToken) || !strings.HasPrefix(got, "Bearer ") {
		t.Errorf("the second request had %q", got)
	}

	// Origins of the application's own take the place of that one, also when there are none.
	for _, origins := range [][]string{{apiOrigin}, {}} {
		s, _ = sessionOf(t, c, client, SessionConfig{AllowedOrigins: origins})
		if err := me(s); err == nil || errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: got %v", origins, err)
		}
	}

	// A session without an HTTP client gets one.
	s = must(NewSession(client, SessionConfig{AllowedOrigins: []string{c.URL}}))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), must(client.Login(t.Context(), credentialsOf(c.User)))(t)), nil)
	returned(t, "no HTTP client", me(s), nil)

	// The client's HTTP client and its leave to use http: go to the session.
	api := &resource{}
	insecure := newPublic(t, ClientConfig{BaseURL: "http://id.example.com/chabi", ClientID: "app", AllowInsecureHTTP: true, HTTPClient: &http.Client{Transport: api}})
	for _, origins := range [][]string{nil, {"http://id.example.com"}} {
		s = must(insecure.Session(SessionConfig{AllowedOrigins: origins}))(t)
		returned(t, "Adopt", s.Adopt(t.Context(), newTestAPI(t).signIn("a")), nil)
		answers(t, "the client's options", s, requestTo(t, "GET", "http://id.example.com/x", nil), 200)
	}
	own := &resource{}
	s = must(insecure.Session(SessionConfig{HTTPClient: &http.Client{Transport: own}}))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), newTestAPI(t).signIn("a")), nil)
	answers(t, "an HTTP client of its own", s, requestTo(t, "GET", "http://id.example.com/y", nil), 200)
	own.has(t, "an HTTP client of its own", "Bearer access-a-1 GET http://id.example.com/y")
	api.has(t, "the client's", "Bearer access-a-1 GET http://id.example.com/x", "Bearer access-a-1 GET http://id.example.com/x")
	if _, err := publicOf(t, c).Session(SessionConfig{AllowedOrigins: []string{"http://api.example.com"}}); err == nil {
		t.Error("an http: origin was accepted")
	}
}

func TestDoDoesNotFollowARedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, first := range []int{1, 2} { // the second attempt is held to it too
			api := &resource{answer: func(number int, _ *http.Request) int {
				if number < first {
					return 401
				}
				return status
			}}
			config := api.config()
			// One that follows every redirect.
			config.HTTPClient.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
			inBubble(t, config, func(t *testing.T, s *Session, _ *testAPI, _ *testStore) {
				err := noAnswer(t, "a redirect", s, requestTo(t, "POST", apiOrigin+"/PATH-MARKER?QUERY-MARKER", strings.NewReader("BODY-MARKER")))
				noMarkerIn(t, failed(t, err, ErrUnavailable, CodeUnavailable), "MARKER", "access-a")
				if !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), apiOrigin) {
					t.Errorf("%d: the error is %v", status, err)
				}
				want := []string{"Bearer access-a-1 POST " + apiOrigin + "/PATH-MARKER?QUERY-MARKER BODY-MARKER", "Bearer access-a-2 POST " + apiOrigin + "/PATH-MARKER?QUERY-MARKER BODY-MARKER"}
				api.has(t, http.StatusText(status), want[:first]...)
			})
			if config.HTTPClient.CheckRedirect == nil || config.HTTPClient.CheckRedirect(nil, nil) != nil {
				t.Error("the application's client was changed")
			}
		}
	}
	for _, status := range []int{300, 304} {
		api := &resource{answer: func(int, *http.Request) int { return status }}
		inBubble(t, api.config(), func(t *testing.T, s *Session, _ *testAPI, _ *testStore) {
			answers(t, "an answer that is no redirect", s, requestTo(t, "GET", apiOrigin, nil), status)
		})
	}
}

func TestDoRetriesOnceAfterA401(t *testing.T) {
	first, second := "Bearer access-a-1 POST "+apiOrigin+"/x BODY", "Bearer access-a-2 POST "+apiOrigin+"/x BODY"
	post := func(t *testing.T) *http.Request {
		return requestTo(t, "POST", apiOrigin+"/x", strings.NewReader("BODY"))
	}
	for name, c := range map[string]struct {
		statuses []int
		want     int
		got      []string
	}{
		"a 401 and then a 200": {[]int{401, 200}, 200, []string{first, second}},
		"two 401s":             {[]int{401, 401, 200}, 401, []string{first, second}},
		"a 401 and then a 500": {[]int{401, 500}, 500, []string{first, second}},
		"a 200":                {[]int{200}, 200, []string{first}},
		"a 403":                {[]int{403}, 403, []string{first}},
		"a 407":                {[]int{407}, 407, []string{first}},
		"a 503":                {[]int{503}, 503, []string{first}},
	} {
		api := &resource{answer: func(number int, _ *http.Request) int { return c.statuses[number-1] }}
		inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
			answers(t, name, s, post(t), c.want)
			api.has(t, name, c.got...)
			chabi.sent(name, []string{"refresh-a-1"}[:len(c.got)-1]...)
		})
	}

	// When there is no other token, that is the error.
	for name, c := range map[string]struct{ failure, want error }{
		"Chabi is down":            {apiError(503, CodeInternalError, "x", nil), ErrAPI},
		"Chabi ended the session":  {apiError(401, CodeInvalidRefreshToken, "x", nil), ErrSignedOut},
		"no answer from Chabi":     {errDown, ErrUnavailable},
		"an error of another kind": {errLoad, errLoad},
	} {
		api := &resource{answer: func(int, *http.Request) int { return 401 }}
		inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
			chabi.failNext(c.failure)
			returned(t, name, noAnswer(t, name, s, post(t)), c.want)
			api.has(t, name, first)
		})
	}

	// No answer is not a 401: whether the request was carried out is not known.
	api := &resource{answer: func(int, *http.Request) int { return 0 }}
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		err := noAnswer(t, "no answer", s, requestTo(t, "POST", apiOrigin+"/PATH-MARKER?QUERY-MARKER", strings.NewReader("BODY-MARKER")))
		noMarkerIn(t, failed(t, err, ErrUnavailable, CodeUnavailable), "MARKER", "access-a-1")
		if !strings.Contains(err.Error(), "POST "+apiOrigin) {
			t.Errorf("the error does not say where: %v", err)
		}
		api.has(t, "no answer", "Bearer access-a-1 POST "+apiOrigin+"/PATH-MARKER?QUERY-MARKER BODY-MARKER")
		chabi.sent("no answer")
	})

	// Many that are refused at once share a refresh. One about to expire is replaced before.
	api = &resource{answer: func(_ int, r *http.Request) int {
		time.Sleep(time.Second)
		if r.Header.Get("Authorization") == "Bearer access-a-1" {
			return 401
		}
		return 200
	}}
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		var all sync.WaitGroup
		for range 20 {
			all.Go(func() { answers(t, "20 at once", s, post(t), 200) })
		}
		all.Wait()
		chabi.sent("20 at once", "refresh-a-1")
		time.Sleep(accessTTL)
		answers(t, "an old token", s, post(t), 200)
		chabi.sent("an old token", "refresh-a-1", "refresh-a-2")
		if n := len(api.got); n != 41 {
			t.Errorf("the API got %d requests, want 41", n)
		}
	})
}

func TestABodyThatCannotBeSentTwiceIsRefused(t *testing.T) {
	api := &resource{answer: func(number int, _ *http.Request) int { return 401 - 201*(number%2^1) }} // 401, 200, 401, ...
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		opened, closed := 0, 0
		body := func(text string) io.ReadCloser {
			opened++
			return &closing{Reader: strings.NewReader(text), closed: func() { closed++ }}
		}
		allClosed := func(what string) {
			t.Helper()
			if opened != closed || opened == 0 {
				t.Errorf("%s: %d bodies were made and %d were closed", what, opened, closed)
			}
		}
		stream := requestTo(t, "POST", apiOrigin, body("STREAM-MARKER"))
		err := noAnswer(t, "a stream", s, stream)
		noMarkerIn(t, err, "MARKER")
		if err == nil || !strings.Contains(err.Error(), "GetBody") {
			t.Errorf("a stream: the error is %v", err)
		}
		allClosed("a stream")
		api.has(t, "a stream")

		// With GetBody it can. The body itself is not what is sent, and is closed all the same.
		stream = requestTo(t, "POST", apiOrigin, body("not this one"))
		stream.GetBody = func() (io.ReadCloser, error) { return body("BODY"), nil }
		answers(t, "GetBody", s, stream, 200)
		want := []string{"Bearer access-a-1 POST " + apiOrigin + " BODY", "Bearer access-a-2 POST " + apiOrigin + " BODY"}
		api.has(t, "GetBody", want...)
		allClosed("GetBody")

		// One that fails, the first time or the second.
		errBody := errors.New("cannot open")
		for good := range 2 {
			stream = requestTo(t, "POST", apiOrigin, body(""))
			left := good
			stream.GetBody = func() (io.ReadCloser, error) {
				if left--; left < 0 {
					return nil, errBody
				}
				return body("AGAIN"), nil
			}
			returned(t, "GetBody fails", noAnswer(t, "GetBody fails", s, stream), errBody)
			if good == 1 {
				want = append(want, "Bearer access-a-2 POST "+apiOrigin+" AGAIN")
			}
			api.has(t, "GetBody fails", want...)
			allClosed("GetBody fails")
		}

		// No body needs no GetBody.
		for _, none := range []io.Reader{nil, http.NoBody} {
			r := requestTo(t, "POST", apiOrigin, none)
			r.GetBody = nil
			res, err := s.Do(r)
			if err != nil {
				t.Errorf("no body: %v", err)
				continue
			}
			res.Body.Close()
		}
	})
}

func TestDoNeverSendsARequestAsAnotherSession(t *testing.T) {
	get := func(t *testing.T) *http.Request { return requestTo(t, "GET", apiOrigin, nil) }
	asA, asB := "Bearer access-a-1 GET "+apiOrigin, "Bearer access-b-2 GET "+apiOrigin
	api := &resource{}

	// Another sign-in while the call waits for its token.
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		go s.ReplaceAccessToken(t.Context(), NewSecret("access-a-1")) // has the turn for a second
		synctest.Wait()
		b := chabi.signIn("b")
		go s.Adopt(t.Context(), b)
		synctest.Wait()
		returned(t, "Adopt before the request", noAnswer(t, "Adopt before the request", s, get(t)), ErrSignedOut)
		api.has(t, "Adopt before the request")
		answers(t, "the next call", s, get(t), 200)
		api.has(t, "the next call", asB)
	})
	for name, change := range map[string]func(s *Session, store *testStore, t *testing.T){
		"another process has signed in":  func(_ *Session, store *testStore, _ *testing.T) { store.kept = "refresh-b-0" },
		"another process has signed out": func(_ *Session, store *testStore, _ *testing.T) { store.kept = "" },
		"SignOut":                        func(s *Session, _ *testStore, t *testing.T) { returned(t, "SignOut", s.SignOut(t.Context()), nil) },
	} {
		api := &resource{}
		config := api.config()
		config.Lock = plainLock
		inBubble(t, config, func(t *testing.T, s *Session, _ *testAPI, store *testStore) {
			change(s, store, t)
			time.Sleep(accessTTL)
			returned(t, name, noAnswer(t, name, s, get(t)), ErrSignedOut)
			api.has(t, name)
		})
	}

	// Another sign-in while the request is on its way: the 401 is the answer.
	for name, c := range map[string]struct {
		change func(t *testing.T, s *Session, chabi *testAPI, store *testStore)
		want   error
	}{
		"Adopt":                         {func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) { s.Adopt(t.Context(), chabi.signIn("b")) }, nil},
		"another process has signed in": {func(_ *testing.T, _ *Session, _ *testAPI, store *testStore) { store.kept = "refresh-b-0" }, nil},
		"SignOut":                       {func(t *testing.T, s *Session, _ *testAPI, _ *testStore) { s.SignOut(t.Context()) }, ErrSignedOut},
	} {
		var during func()
		api := &resource{answer: func(int, *http.Request) int { during(); return 401 }}
		config := api.config()
		config.Lock = plainLock
		inBubble(t, config, func(t *testing.T, s *Session, chabi *testAPI, store *testStore) {
			during = func() { c.change(t, s, chabi, store) }
			if c.want == nil {
				answers(t, name, s, get(t), 401)
			} else {
				returned(t, name, noAnswer(t, name, s, get(t)), c.want)
			}
			api.has(t, name, asA)
		})
	}

	// A refresh by somebody else is no other session, and neither is one that begins with the
	// call, from what the store has.
	resumed := &resource{}
	inBubble(t, resumed.config(), func(t *testing.T, s *Session, chabi *testAPI, store *testStore) {
		go s.ReplaceAccessToken(t.Context(), NewSecret("access-a-1"))
		synctest.Wait()
		answers(t, "behind a refresh", s, get(t), 200)
		config := resumed.config()
		config.Store = store
		answers(t, "after a restart", newSession(t, chabi, config), get(t), 200)
		resumed.has(t, "in all", "Bearer access-a-2 GET "+apiOrigin, "Bearer access-a-3 GET "+apiOrigin)
	})
	isEmpty := newSession(t, emptyAPI{}, api.config())
	returned(t, "nobody signed in", noAnswer(t, "nobody signed in", isEmpty, get(t)), ErrSignedOut)
}

func TestDoDoesNotHoldTheTurn(t *testing.T) {
	api := &resource{answer: func(int, *http.Request) int { time.Sleep(time.Hour); return 200 }}
	inBubble(t, api.config(), func(t *testing.T, s *Session, _ *testAPI, _ *testStore) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			answers(t, "a slow request", s, requestTo(t, "GET", apiOrigin, nil), 200)
		}()
		synctest.Wait()
		takes(t, 0, func() { givesToken(t, "during a request", s, "access-a-1") })
		takes(t, time.Second, func() { returned(t, "SignOut during a request", s.SignOut(t.Context()), nil) })
		<-done
		api.has(t, "a slow request", "Bearer access-a-1 GET "+apiOrigin)
	})
}

func TestDoLeavesTheCallersRequestAlone(t *testing.T) {
	var cookies []string
	var values []any
	api := &resource{answer: func(number int, r *http.Request) int {
		cookies = append(cookies, r.Header.Get("Cookie"))
		values = append(values, r.Context().Value(callerKey{}))
		r.Header.Set("X-Added", "by the transport")
		r.URL.Path = "/changed"
		return 401 - 201*(number-1)
	}}
	config := api.config()
	config.HTTPClient.Jar = must(cookiejar.New(nil))(t)
	config.HTTPClient.Jar.SetCookies(&url.URL{Scheme: "https", Host: "api.example.com"}, []*http.Cookie{{Name: "c", Value: "1"}})
	inBubble(t, config, func(t *testing.T, s *Session, _ *testAPI, _ *testStore) {
		r := requestTo(t, "POST", apiOrigin+"/x", strings.NewReader("BODY")).WithContext(context.WithValue(t.Context(), callerKey{}, "caller-1"))
		r.Header.Add("X-Own", "1")
		r.Header.Add("X-Own", "2")
		body, before := r.Body, r.Clone(r.Context())
		answers(t, "a retry", s, r, 200)
		if !reflect.DeepEqual(r.Header, before.Header) || *r.URL != *before.URL || r.Body != body || r.Host != before.Host || r.Method != before.Method ||
			r.ContentLength != before.ContentLength || r.GetBody == nil || r.Context() != before.Context() {
			t.Errorf("the request became %+v, and was %+v", r, before)
		}
		// Each attempt starts from the caller's request, not from the one before.
		if !slices.Equal(cookies, []string{"c=1", "c=1"}) || !slices.Equal(values, []any{"caller-1", "caller-1"}) {
			t.Errorf("sent with the cookies %q and the values %v", cookies, values)
		}
		api.has(t, "a retry", "Bearer access-a-1 POST "+apiOrigin+"/x BODY", "Bearer access-a-2 POST "+apiOrigin+"/x BODY")
	})
}

func TestDoEndsWithTheContextOfTheRequest(t *testing.T) {
	api := &resource{answer: func(_ int, r *http.Request) int { <-r.Context().Done(); return 0 }}
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		r := requestTo(t, "GET", apiOrigin, nil).WithContext(ctx)
		takes(t, time.Second, func() {
			err := noAnswer(t, "during the request", s, r)
			failed(t, err, ErrUnavailable, CodeUnavailable)
			returned(t, "during the request", err, context.Canceled)
		})
		returned(t, "before the request", noAnswer(t, "before the request", s, r), context.Canceled)
		api.has(t, "in all", "Bearer access-a-1 GET "+apiOrigin)
		chabi.sent("in all")
	})
}

// An API of the application's own may give a token that cannot be a header.
func TestAnAccessTokenThatCannotBeSentIsRefused(t *testing.T) {
	api := &resource{}
	inBubble(t, api.config(), func(t *testing.T, s *Session, chabi *testAPI, _ *testStore) {
		tokens := chabi.signIn("a")
		tokens.AccessToken = NewSecret("ACCESS-MARKER\r\nX-Injected: 1")
		returned(t, "Adopt", s.Adopt(t.Context(), tokens), nil)
		noMarkerIn(t, noAnswer(t, "a line break in the token", s, requestTo(t, "GET", apiOrigin, nil)), "MARKER")
		api.has(t, "a line break in the token")
	})
}

func TestAClientOfAHostOutsideASCIIHasASession(t *testing.T) {
	api := &resource{}
	client := newPublic(t, ClientConfig{BaseURL: "https://b\u00fccher.example", ClientID: "app", HTTPClient: &http.Client{Transport: api}})
	s := must(client.Session(SessionConfig{}))(t)
	returned(t, "Adopt", s.Adopt(t.Context(), newTestAPI(t).signIn("a")), nil)
	givesToken(t, "AccessToken", s, "access-a-1")
	noAnswer(t, "Do", s, requestTo(t, "GET", "https://b\u00fccher.example/x", nil))
	api.has(t, "Do")
}
