package chabi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Do sends a request to the application's own API with the session's access token, and gives
// the answer, whatever its status. The caller closes its body. After a 401 it gets another
// access token and sends the request a second time, once.
//
// The origin of the URL has to be one of SessionConfig.AllowedOrigins. A session of a
// PublicClient allows that of the client when none are set. These are refused before anything
// is sent: any other URL, one with a user name in it, a request whose Host is not the URL's,
// one that has an Authorization header, and one whose body can be read only once.
// http.NewRequest sets GetBody for a bytes.Buffer, a bytes.Reader and a strings.Reader; for
// any other body the application has to set it.
//
// A redirect (301, 302, 303, 307, 308) is not followed, wherever it leads, and is an
// ErrUnavailable. So is no answer.
//
// The request is sent as the session that was held when Do was called, or not at all. When
// another user has signed in before there is a token, the error is ErrSignedOut; when that
// happens after a 401, the 401 is what is returned. A session that held nothing yet, after a
// restart for example, uses what it finds in its store.
//
// There is no time limit but the context of the request and the Timeout of
// SessionConfig.HTTPClient. The end of the context does not stop a refresh that has begun.
// Other calls of the session do not wait for the request. req is not changed, but its body is
// closed, as http.Client.Do does. Response.Request has the access token in its header, so do
// not print it.
func (s *Session) Do(req *http.Request) (*http.Response, error) {
	caller := s.heldNow() // before anything is waited for
	if req.Body != nil {
		// What is sent comes from GetBody, each time.
		defer req.Body.Close()
	}
	ctx := req.Context()
	mine := req.Clone(ctx) // what was checked is what is sent
	origin, err := s.checkRequest(mine)
	if err != nil {
		return nil, err
	}

	first, err := s.current(ctx, Secret{})
	if err != nil {
		return nil, err
	}
	if caller != nil && caller.era != first.era {
		return nil, signedOut(nil)
	}
	res, err := s.send(ctx, mine, origin, first.accessToken)
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		return res, err
	}

	next, err := s.current(ctx, first.accessToken)
	if err == nil && next.era != first.era {
		return res, nil // what the first user asked for is not done as the second
	}
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	return s.send(ctx, mine, origin, next.accessToken)
}

// heldNow is what the session holds, without waiting for the turn.
func (s *Session) heldNow() *heldTokens {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held
}

// checkRequest refuses a request that must not have the access token, or that cannot be sent
// twice, and gives the origin it goes to. The errors quote no more of it than that.
func (s *Session) checkRequest(req *http.Request) (origin string, err error) {
	u := req.URL
	if u == nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.Opaque != "" {
		return "", errors.New("chabi: Do takes a request with an absolute http or https URL")
	}
	if u.User != nil {
		return "", errors.New("chabi: the URL of a request must not hold a user name or a password")
	}
	origin = originOf(u)
	if !isASCII(u.Host) || !s.origins[origin] {
		return "", fmt.Errorf("chabi: the access token is not sent to %+q: it is not one of AllowedOrigins", origin)
	}
	if req.Host != "" && req.Host != u.Host {
		return "", errors.New("chabi: the Host of a request must be that of its URL")
	}
	if req.RequestURI != "" {
		return "", errors.New("chabi: RequestURI must be empty; make a new request instead of passing on one that a server got")
	}
	if req.Method != "" && !isToken(req.Method) {
		return "", errors.New("chabi: the method is not one that can be sent")
	}
	for name, values := range req.Header {
		if strings.EqualFold(name, "Authorization") {
			return "", errors.New("chabi: Do sets the Authorization header itself")
		}
		for _, value := range values {
			if err := checkHeader(name, value); err != nil {
				return "", err
			}
		}
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return "", errors.New("chabi: the body must be one that can be sent twice: set GetBody of the request")
	}
	return origin, nil
}

// send makes one attempt, with a copy of the request: http.Client adds its cookies to what it
// is given.
func (s *Session) send(ctx context.Context, from *http.Request, origin string, token Secret) (*http.Response, error) {
	req := from.Clone(ctx)
	if req.Header == nil {
		req.Header = http.Header{}
	}
	authorization := bearer(token)
	if err := checkHeader("Authorization", authorization); err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authorization)
	if req.Body != nil && req.Body != http.NoBody {
		body, err := req.GetBody()
		if err != nil {
			return nil, err // the application's own
		}
		req.Body = body
	}
	// Only the origin: the path and the query are the application's, and may hold a secret.
	label := "a request to " + origin
	if req.Method != "" {
		label = req.Method + " " + origin
	}
	res, err := s.http.Do(req)
	if err != nil {
		return nil, unavailable(CodeUnavailable, label+": no answer", causeOf(ctx, err))
	}
	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		res.Body.Close()
		return nil, unavailable(CodeUnavailable, label+": the answer was a redirect, which is not followed", nil)
	}
	return res, nil
}

// originsOf reads AllowedOrigins, each into the spelling of originOf.
func originsOf(list []string, allowInsecure bool) (map[string]bool, error) {
	origins := make(map[string]bool, len(list))
	for _, text := range list {
		u, err := secureURL(text, allowInsecure, "an origin in AllowedOrigins")
		if err != nil {
			return nil, err
		}
		if !isOrigin(text, u) {
			return nil, errors.New(`chabi: AllowedOrigins takes origins such as "https://api.example.com": a scheme, a host and a port, and nothing else`)
		}
		origins[originOf(u)] = true
	}
	return origins, nil
}

// isOrigin: a "?" and a "#" with nothing after them are seen only in the text.
func isOrigin(text string, u *url.URL) bool {
	return (u.Path == "" || u.Path == "/") && !strings.ContainsAny(text, "?#") && !strings.Contains(u.Host, "*") && isASCII(u.Host)
}

// isASCII: a host with other letters is not compared. strings.ToLower makes an ASCII letter of
// some, where net/http looks up another host.
func isASCII(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
