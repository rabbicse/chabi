package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

// chabiOver answers the refreshes and sign-outs of a client from a testAPI. Like some
// transports of an application's own, it does not look at the context of a request.
func chabiOver(api *testAPI) roundTrip {
	return func(r *http.Request) (*http.Response, error) {
		text, _ := io.ReadAll(r.Body)
		var body struct {
			RefreshToken Secret `json:"refresh_token"`
		}
		if err := json.Unmarshal(text, &body); err != nil {
			return nil, err
		}
		if r.URL.Path == fakechabi.Logout {
			if err := api.Logout(context.Background(), body.RefreshToken); err != nil {
				return nil, err
			}
			return answerWith(204, "")(r)
		}
		tokens, err := api.Refresh(context.Background(), body.RefreshToken)
		if e := (*Error)(nil); errors.As(err, &e) && e.Status != 0 {
			return answerWith(e.Status, `{"error":{"code":"`+e.Code+`","message":"m"}}`)(r)
		}
		if err != nil {
			return nil, err
		}
		text, _ = json.Marshal(map[string]any{"data": map[string]any{
			"access_token": tokens.AccessToken, "refresh_token": tokens.RefreshToken, "session_id": tokens.SessionID,
			"expires_in": accessTTL.Seconds(), "refresh_expires_in": (24 * time.Hour).Seconds(),
		}})
		return answerWith(200, string(text))(r)
	}
}

// withALateAnswer runs a test in a bubble, ten seconds after the refresh of a session began:
// the time limit is over, and the call has failed. Chabi answers after the given time.
func withALateAnswer(t *testing.T, takes time.Duration, run func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		api, store := newTestAPI(t), &testStore{}
		client := newPublic(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: chabiOver(api)}})
		s := must(client.Session(SessionConfig{Store: store}))(t)
		returned(t, "Adopt", s.Adopt(t.Context(), api.signIn("a")), nil)
		api.takes = takes
		givesUp(t, "the first call", s, 10*time.Second)
		run(t, s, client, api, store)
		time.Sleep(time.Minute) // for the calls that are still running
	})
}

// givesUp has the access token replaced, which must fail after the given time.
func givesUp(t *testing.T, what string, s *Session, after time.Duration) {
	t.Helper()
	takes(t, after, func() {
		_, err := s.ReplaceAccessToken(t.Context(), NewSecret("access-a-1"))
		failed(t, err, ErrUnavailable, CodeUnavailable)
		returned(t, what, err, context.DeadlineExceeded)
	})
}

// nowTakes changes how long a call takes from now on.
func nowTakes(api *testAPI, d time.Duration) {
	synctest.Wait() // for the race detector: a call that is running has read the old value
	api.takes = d
}

func nothingKept(t *testing.T, what string, client *PublicClient) {
	t.Helper()
	client.late.mu.Lock()
	defer client.late.mu.Unlock()
	if n := len(client.late.calls); n != 0 {
		t.Errorf("%s: %d refreshes are still kept", what, n)
	}
}

// testAPI fails the test when a refresh token is sent again.
func TestARefreshThatWasGivenUpIsNotSentAgain(t *testing.T) {
	replacedAfter := func(t *testing.T, s *Session, after time.Duration, want string) {
		t.Helper()
		takes(t, after, func() { replaces(t, "the next call", s, "access-a-1", want, nil) })
	}
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		replacedAfter(t, s, 2*time.Second, "access-a-2")
		api.sent("a call that joins", "refresh-a-1")
		store.has(t, "a call that joins", "refresh-a-2")
		nothingKept(t, "a call that joins", client)
	})

	// With nobody waiting the answer is kept, and its token ends when it would have.
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		arrival := time.Now().Add(2 * time.Second)
		time.Sleep(5 * time.Minute)
		replacedAfter(t, s, 0, "access-a-2")
		if ends := s.held.expiresAt; !ends.Equal(arrival.Add(accessTTL)) {
			t.Errorf("the token ends at %v, want %v after its arrival at %v", ends, accessTTL, arrival)
		}
		api.sent("a late answer", "refresh-a-1")
		store.has(t, "a late answer", "refresh-a-2")
		nothingKept(t, "a late answer", client)
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		time.Sleep(time.Hour) // an access token that has ended is of no use; the refresh token is
		nowTakes(api, time.Second)
		replacedAfter(t, s, time.Second, "access-a-3")
		api.sent("an answer from long ago", "refresh-a-1", "refresh-a-2")
		store.has(t, "an answer from long ago", "refresh-a-3")
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		time.Sleep(24*time.Hour + 3*time.Second)
		synctest.Wait()
		nothingKept(t, "a refresh token that has ended", client)
	})

	// It can take longer than one time limit, and the end of the caller's context counts too.
	withALateAnswer(t, 25*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		takes(t, time.Second, func() {
			_, err := client.Refresh(ctx, NewSecret("refresh-a-1"))
			failed(t, err, ErrUnavailable, CodeUnavailable)
			returned(t, "a caller that goes", err, context.Canceled)
		})
		givesUp(t, "the second call", s, 10*time.Second)
		replacedAfter(t, s, 4*time.Second, "access-a-2")
		api.sent("the fourth call", "refresh-a-1")
	})

	// A session that was signed out, or replaced, does not come back.
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		nowTakes(api, time.Second)
		returned(t, "SignOut", s.SignOut(t.Context()), nil)
		api.revoked("SignOut", "refresh-a-1")
		time.Sleep(time.Minute)
		isSignedOut(t, "SignOut", s)
		store.has(t, "SignOut", "")
		api.sent("SignOut", "refresh-a-1")
		nothingKept(t, "SignOut", client)
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		time.Sleep(time.Minute)
		returned(t, "SignOut", s.SignOut(t.Context()), ErrUnavailable) // it takes 12 seconds too
		nothingKept(t, "SignOut after the answer", client)
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		returned(t, "Adopt", s.Adopt(t.Context(), api.signIn("b")), nil)
		time.Sleep(time.Minute)
		givesToken(t, "Adopt", s, "access-b-2")
		nowTakes(api, time.Second)
		replaces(t, "Adopt", s, "access-b-2", "access-b-4", nil)
		api.sent("Adopt", "refresh-a-1", "refresh-b-2")
		store.has(t, "Adopt", "refresh-b-4")
	})

	// The other answers. No answer at all is what the next call has always gone on from.
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		api.failNext(apiError(401, CodeInvalidRefreshToken, "m", nil))
		takes(t, 2*time.Second, func() { replaces(t, "a refusal", s, "access-a-1", "", ErrSignedOut) })
		api.sent("a refusal", "refresh-a-1")
		nothingKept(t, "a refusal", client)
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		api.failNext(errDown)
		nowTakes(api, 3*time.Second)
		replacedAfter(t, s, 5*time.Second, "access-a-2")
		api.sent("no answer", "refresh-a-1", "refresh-a-1")
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		api.failNext(errDown) // and the call that follows has what is left of the time limit
		givesUp(t, "no answer, twice", s, 10*time.Second)
		time.Sleep(4 * time.Second)
		replaces(t, "no answer, twice", s, "access-a-1", "access-a-2", nil)
		api.sent("no answer, twice", "refresh-a-1", "refresh-a-1")
	})
	withALateAnswer(t, 12*time.Second, func(t *testing.T, s *Session, client *PublicClient, api *testAPI, store *testStore) {
		api.failNext(errDown)
		time.Sleep(time.Minute)
		nothingKept(t, "no answer, and nobody waits", client)
	})
}

// Chabi has used the refresh token up when it answers with 200, whatever is in the answer. One
// that is not Chabi's says nothing about the token.
func TestAnAnswerWithoutTokensEndsTheSession(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"no access token":           func(d map[string]any) { delete(d, "access_token") },
		"an empty access token":     func(d map[string]any) { d["access_token"] = "" },
		"nothing":                   func(d map[string]any) { clear(d) },
		"a refresh token that is 5": func(d map[string]any) { d["refresh_token"] = 5 },
		"no expiry":                 func(d map[string]any) { delete(d, "expires_in") },
		"another kind of token":     func(d map[string]any) { d["token_type"] = "mac" },
		"a user that is none":       func(d map[string]any) { d["user"] = "x" },
	} {
		c, store := fakechabi.New(t), &testStore{}
		s, tokens := sessionOf(t, c, publicOf(t, c), SessionConfig{Store: store})
		c.AlterNext(fakechabi.Refresh, change)
		_, err := s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
		if cause, _ := errors.Unwrap(failed(t, err, ErrSignedOut, CodeSignedOut)).(*Error); cause == nil || cause.Code != CodeInvalidResponse {
			t.Errorf("%s: the cause is %v", name, cause)
		}
		store.has(t, name, "")
		isSignedOut(t, name, s)
		refreshesAre(t, c, 1)
	}

	for name, answer := range map[string]string{
		"a page": "<html>sign in to the network</html>", "nothing": "", "a cut answer": `{"data":{"access_token":"a","refre`, "no data": `{"ok":true}`,
		"data that is null": `{"data":null}`, "data that is a list": `{"data":[{}]}`, "data that is a text": `{"data":"{}"}`, "a list": `[{"data":{}}]`,
		"too much": `{"data":{"x":"` + strings.Repeat("x", maxAnswerBytes) + `"}}`,
	} {
		c, store := fakechabi.New(t), &testStore{}
		gateway := false
		client := newPublic(t, ClientConfig{BaseURL: c.URL, ClientID: c.ClientID, HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if gateway {
				return answerWith(200, answer)(r)
			}
			return http.DefaultTransport.RoundTrip(r)
		})}})
		s, tokens := sessionOf(t, c, client, SessionConfig{Store: store})
		gateway = true
		_, err := s.ReplaceAccessToken(t.Context(), tokens.AccessToken)
		failed(t, err, ErrUnavailable, CodeInvalidResponse)
		if errors.Is(err, ErrSignedOut) {
			t.Errorf("%s ended the session", name)
		}
		store.has(t, name, tokens.RefreshToken.Reveal())
		gateway = false
		must(s.ReplaceAccessToken(t.Context(), tokens.AccessToken))(t)
	}
}

// panicking is a body that panics.
type panicking struct{}

func (panicking) Read([]byte) (int, error) { panic("PANIC-MARKER") }
func (panicking) Close() error             { return nil }

// It runs on a goroutine of the SDK, where the application cannot recover it.
func TestAPanicInTheTransportIsAnError(t *testing.T) {
	for name, broken := range map[string]roundTrip{
		"a panic": func(*http.Request) (*http.Response, error) { panic("PANIC-MARKER") },
		"a panic in the body": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: panicking{}, Request: r}, nil
		},
		"a goroutine that is ended": func(*http.Request) (*http.Response, error) { runtime.Goexit(); return nil, nil },
	} {
		synctest.Test(t, func(t *testing.T) {
			own := &http.Client{Transport: broken}
			client := newPublic(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: own})
			store := &testStore{kept: "refresh-a-1"}
			s := must(client.Session(SessionConfig{Store: store}))(t)
			v := mustVerifier(t, VerifierConfig{Issuer: "https://id.example.com", Audience: []string{"app"}, HTTPClient: own})
			takes(t, 0, func() {
				_, err := client.Login(t.Context(), Credentials{Email: "e", Password: NewSecret("p")})
				noMarkerIn(t, failed(t, err, ErrUnavailable, CodeUnavailable), "MARKER")
				for range 2 {
					_, err = s.AccessToken(t.Context())
					noMarkerIn(t, failed(t, err, ErrUnavailable, CodeUnavailable), "MARKER")
				}
				_, err = v.keys.key(t.Context(), "k", RS256)
				noMarkerIn(t, failed(t, err, ErrKeysUnavailable, CodeIdentityUnavailable), "MARKER")
			})
			store.has(t, name, "refresh-a-1")
		})
	}
}

func TestALockThatEndsItsGoroutineIsWaitedOut(t *testing.T) {
	// It has begun to run what it was given.
	signedIn := false
	started := func(ctx context.Context, run func(context.Context) error) error {
		if !signedIn {
			return run(ctx)
		}
		go run(ctx)
		time.Sleep(time.Second)
		runtime.Goexit()
		return nil
	}
	inBubble(t, SessionConfig{Lock: started}, func(t *testing.T, s *Session, api *testAPI, store *testStore) {
		signedIn = true
		api.takes = 3 * time.Second
		takes(t, 3*time.Second, func() { replaces(t, "the call", s, "access-a-1", "", errUnfinished) })
		replaces(t, "the next call", s, "access-a-1", "", errUnfinished)
		api.sent("the next call", "refresh-a-1")
	})

	// It has not, and does when it is too late.
	var late func(context.Context) error
	gone := func(_ context.Context, run func(context.Context) error) error {
		late = run
		runtime.Goexit()
		return nil
	}
	synctest.Test(t, func(t *testing.T) {
		api, store := newTestAPI(t), &testStore{kept: "refresh-a-1"}
		s := newSession(t, api, SessionConfig{Store: store, Lock: gone})
		_, err := s.AccessToken(t.Context())
		returned(t, "AccessToken", err, errUnfinished)
		if late(t.Context()) == nil {
			t.Error("a lock that came too late was told that all is well")
		}
		api.sent("AccessToken")
		returned(t, "SignOut", s.SignOut(t.Context()), errUnfinished)
		late(t.Context())
		api.revoked("SignOut", "refresh-a-1")
		store.has(t, "SignOut", "")
	})
}
