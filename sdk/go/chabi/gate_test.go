package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

func gateOf(t *testing.T, refresh RefreshFunc, config RefreshGateConfig) *RefreshGate {
	t.Helper()
	return must(NewRefreshGate(refresh, config))(t)
}

// withAGate runs a test in a bubble, with a gate in front of a testAPI, which fails the test
// when a refresh token is sent again.
func withAGate(t *testing.T, config RefreshGateConfig, run func(t *testing.T, g *RefreshGate, api *testAPI)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		api := newTestAPI(t)
		api.issued = 1                // the callers have refresh-<session>-1
		defer time.Sleep(time.Minute) // for what is still running, also when a test stops
		run(t, gateOf(t, api.Refresh, config), api)
	})
}

// refreshesTo has a token refreshed, and checks the new access token and the error.
func refreshesTo(t *testing.T, what string, g *RefreshGate, token, session, want string, wantErr error) {
	t.Helper()
	tokens, err := g.Refresh(t.Context(), NewSecret(token), session)
	got := ""
	if tokens != nil {
		got = tokens.AccessToken.Reveal()
	}
	if !errors.Is(err, wantErr) || got != want {
		t.Errorf("%s: %s gave %q (%v), want %q (%v)", what, token, got, err, want, wantErr)
	}
}

// remembers checks how many refreshes the gate knows.
func remembers(t *testing.T, what string, g *RefreshGate, want int) {
	t.Helper()
	synctest.Wait()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.byKey) != want || g.inOrder.Len() != want {
		t.Errorf("%s: %d refreshes are kept by token and %d in order, want %d", what, len(g.byKey), g.inOrder.Len(), want)
	}
}

func TestTheGateSharesOneRefreshPerToken(t *testing.T) {
	for name, c := range map[string]struct{ remember, shared time.Duration }{
		"the default": {0, 30 * time.Second}, "longer": {5 * time.Minute, 5 * time.Minute},
	} {
		withAGate(t, RefreshGateConfig{Remember: c.remember}, func(t *testing.T, g *RefreshGate, api *testAPI) {
			start := time.Now()
			var calls sync.WaitGroup
			for range 50 {
				calls.Go(func() { refreshesTo(t, name, g, "refresh-a-1", "a", "access-a-2", nil) })
			}
			takes(t, time.Second, calls.Wait)
			time.Sleep(c.shared - time.Second - time.Since(start))
			refreshesTo(t, name+", a second before the end", g, "refresh-a-1", "a", "access-a-2", nil)
			api.sent(name, "refresh-a-1")

			time.Sleep(2 * time.Second) // it counts from the start of the refresh
			api.allowsAgain()
			refreshesTo(t, name+", a second after the end", g, "refresh-a-1", "a", "access-a-3", nil)
			api.sent(name+", a second after the end", "refresh-a-1", "refresh-a-1")
		})
	}

	// Only while it runs.
	withAGate(t, RefreshGateConfig{Remember: -1}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		var calls sync.WaitGroup
		for range 2 {
			calls.Go(func() { refreshesTo(t, "not remembered", g, "refresh-a-1", "a", "access-a-2", nil) })
		}
		calls.Wait()
		remembers(t, "not remembered", g, 0)
	})

	// One that takes longer than it is remembered is shared as well: the token is on its way.
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.takes = 40 * time.Second
		go refreshesTo(t, "the first of a slow one", g, "refresh-a-1", "a", "access-a-2", nil)
		time.Sleep(35 * time.Second)
		takes(t, 5*time.Second, func() { refreshesTo(t, "a slow one", g, "refresh-a-1", "a", "access-a-2", nil) })
		api.sent("a slow one", "refresh-a-1")
		remembers(t, "a slow one", g, 0)
	})

	// The clock of the configuration decides.
	withAGate(t, RefreshGateConfig{Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		refreshesTo(t, "a clock that stands", g, "refresh-a-1", "a", "access-a-2", nil)
		time.Sleep(time.Hour)
		refreshesTo(t, "a clock that stands", g, "refresh-a-1", "a", "access-a-2", nil)
	})
}

// Whoever comes next, for whatever token, has the old ones dropped.
func TestTheGateDropsWhatItRemembersNoLonger(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.takes = 0
		refreshesTo(t, "a", g, "refresh-a-1", "a", "access-a-2", nil)
		nowTakes(api, 45*time.Second)
		go refreshesTo(t, "b", g, "refresh-b-1", "b", "access-b-5", nil) // runs until 45 s, in the middle of the others
		nowTakes(api, 0)
		refreshesTo(t, "c", g, "refresh-c-1", "c", "access-c-3", nil)
		time.Sleep(20 * time.Second)
		refreshesTo(t, "d", g, "refresh-d-1", "d", "access-d-4", nil)
		remembers(t, "20 s", g, 4)
		time.Sleep(11 * time.Second)
		g.Forget("nobody")
		remembers(t, "31 s: a and c are over", g, 2)
		time.Sleep(20 * time.Second)
		refreshesTo(t, "e", g, "refresh-e-1", "e", "access-e-6", nil)
		remembers(t, "51 s: only e", g, 1)
	})
}

func TestAFailedRefreshIsNotRemembered(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.failNext(errDown)
		var calls sync.WaitGroup
		for range 5 {
			calls.Go(func() { refreshesTo(t, "all who wait", g, "refresh-a-1", "a", "", errDown) })
		}
		calls.Wait()
		remembers(t, "a failure", g, 0)
		api.sent("a failure", "refresh-a-1")
		refreshesTo(t, "the next call", g, "refresh-a-1", "a", "access-a-2", nil)
		api.sent("the next call", "refresh-a-1", "refresh-a-1")
	})

	// What the application's own function can do besides.
	for name, c := range map[string]struct {
		refresh RefreshFunc
		want    error
	}{
		"a panic":                    {func(context.Context, Secret) (*Tokens, error) { panic("PANIC-MARKER") }, errRefreshFunc},
		"a goroutine that is ended":  {func(context.Context, Secret) (*Tokens, error) { runtime.Goexit(); return nil, nil }, errRefreshFunc},
		"neither tokens nor a error": {func(context.Context, Secret) (*Tokens, error) { return nil, nil }, ErrSignedOut},
	} {
		synctest.Test(t, func(t *testing.T) {
			_, err := gateOf(t, c.refresh, RefreshGateConfig{}).Refresh(t.Context(), NewSecret("refresh-a-1"), "a")
			returned(t, name, err, c.want)
			noMarkerIn(t, err, "MARKER")
		})
	}
	if _, err := NewRefreshGate(nil, RefreshGateConfig{}); err == nil {
		t.Error("a gate was made without a function")
	}
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		if _, err := g.Refresh(t.Context(), Secret{}, "a"); err == nil {
			t.Error("an empty token was taken")
		}
		api.sent("an empty token")
	})
}

func TestOnlyARefusalSignsOut(t *testing.T) {
	errs := refreshErrors()
	noTokens := errs["invalid"]
	noTokens.ends = &Error{Code: CodeInvalidResponse, kind: kindUnavailable, tokenUsedUp: true}
	noTokens.err = noTokens.ends
	errs["an answer without tokens"] = noTokens
	for name, c := range errs {
		withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
			api.failNext(c.err)
			_, got := g.Refresh(t.Context(), NewSecret("refresh-a-1"), "a")
			if c.ends == nil {
				if !errors.Is(got, c.err) || errors.Is(got, ErrSignedOut) {
					t.Errorf("%s: the error is %v", name, got)
				}
				refreshesTo(t, name, g, "refresh-a-1", "a", "access-a-2", nil)
				api.sent(name, "refresh-a-1", "refresh-a-1")
				return
			}
			if e := failed(t, got, ErrSignedOut, CodeSignedOut); errors.Unwrap(e) != error(c.ends) {
				t.Errorf("%s: the cause is %v", name, errors.Unwrap(e))
			}
			time.Sleep(20 * time.Second)
			refreshesTo(t, name+", 20 s later", g, "refresh-a-1", "a", "", ErrSignedOut)
			api.sent(name, "refresh-a-1")
		})
	}
}

// Chabi has used the token up, but there is no next one. A Session ends then, and so does the
// gate: a caller that goes on with the old token would send it again, which looks like theft.
func TestTokensThatNobodyCanGoOnWithSignOut(t *testing.T) {
	for name, change := range map[string]func(*Tokens){
		"no refresh token": func(tokens *Tokens) { tokens.RefreshToken = Secret{} },
		"no access token":  func(tokens *Tokens) { tokens.AccessToken = Secret{} },
		"no expiry":        func(tokens *Tokens) { tokens.ExpiresAt = time.Time{} },
	} {
		withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
			api.alter = change
			var calls sync.WaitGroup
			for range 5 {
				calls.Go(func() { refreshesTo(t, name, g, "refresh-a-1", "a", "", ErrSignedOut) })
			}
			calls.Wait()
			time.Sleep(20 * time.Second)
			refreshesTo(t, name+", 20 s later", g, "refresh-a-1", "a", "", ErrSignedOut)
			api.sent(name, "refresh-a-1")
		})
	}

	c, client := confidentialApp(t, fakechabi.Options{})
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	g := gateOf(t, client.Refresh, RefreshGateConfig{})
	c.AlterNext(fakechabi.Refresh, func(d map[string]any) { delete(d, "refresh_token") })
	for range 2 {
		_, err := g.Refresh(t.Context(), tokens.RefreshToken, tokens.SessionID)
		failed(t, err, ErrSignedOut, CodeSignedOut)
	}
	refreshesAre(t, c, 1)
}

// A clock that was set back makes an older refresh look new, and the sweep stops at that one.
// What is behind it is still not given out when its own time is over.
func TestAClockThatIsSetBackDoesNotMakeTheGateRemember(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	withAGate(t, RefreshGateConfig{Now: func() time.Time { return now }}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		move := func(d time.Duration) {
			synctest.Wait()
			g.mu.Lock()
			defer g.mu.Unlock()
			now = now.Add(d)
		}
		refreshesTo(t, "before", g, "refresh-b-1", "b", "access-b-2", nil)
		move(-time.Hour)
		refreshesTo(t, "after", g, "refresh-a-1", "a", "access-a-3", nil)
		move(29 * time.Second)
		refreshesTo(t, "29 s", g, "refresh-a-1", "a", "access-a-3", nil)
		move(2 * time.Second)
		api.allowsAgain()
		refreshesTo(t, "31 s", g, "refresh-a-1", "a", "access-a-4", nil)
		remembers(t, "31 s", g, 2)
	})
}

func TestForgetDropsASessionsEntries(t *testing.T) {
	inBoth := func(name string, given []string, forget string, dropped bool) {
		check := func(t *testing.T, what string, g *RefreshGate) {
			t.Helper()
			want := 2
			if dropped {
				want = 1
			}
			remembers(t, name+", "+what, g, want)
			refreshesTo(t, name+", "+what+", another session", g, "refresh-b-1", "b", "access-b-2", nil)
		}
		start := func(t *testing.T, g *RefreshGate, api *testAPI) *sync.WaitGroup {
			go refreshesTo(t, name+", another session", g, "refresh-b-1", "b", "access-b-2", nil)
			synctest.Wait()
			time.Sleep(time.Millisecond) // for the order of the answers
			var calls sync.WaitGroup
			for _, session := range given {
				calls.Go(func() { refreshesTo(t, name, g, "refresh-a-1", session, "access-a-3", nil) })
				synctest.Wait() // one after the other
			}

			return &calls
		}
		withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
			start(t, g, api).Wait()
			g.Forget(forget)
			check(t, "finished", g)
		})
		withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
			calls := start(t, g, api)
			g.Forget(forget)
			calls.Wait() // those who wait get the tokens
			check(t, "running", g)
		})
	}
	inBoth("the ID that was given", []string{"mine"}, "mine", true)
	inBoth("the ID that the second caller gave", []string{"", "mine"}, "mine", true)
	inBoth("named only by the answer", []string{""}, "a", true)
	inBoth("given and named otherwise", []string{"mine"}, "a", true)
	inBoth("another one", []string{"a"}, "c", false)
	inBoth("no ID", []string{""}, "", false)

	// Chabi names no session either: that is not "no ID".
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.alter = func(tokens *Tokens) { tokens.SessionID = "" }
		go refreshesTo(t, "no ID at all", g, "refresh-a-1", "", "access-a-2", nil)
		synctest.Wait()
		g.Forget("")
		time.Sleep(2 * time.Second)
		g.Forget("")
		remembers(t, "no ID at all", g, 1)
	})
	// A refusal has only the ID that was given.
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.failNext(apiError(401, CodeInvalidRefreshToken, "m", nil))
		refreshesTo(t, "a refusal", g, "refresh-a-1", "a", "", ErrSignedOut)
		g.Forget("a")
		remembers(t, "a refusal", g, 0)
	})
}

func TestAnOldRefreshDoesNotRemoveANewerOne(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		api.failNext(errDown)
		go refreshesTo(t, "the old one", g, "refresh-a-1", "a", "", errDown)
		synctest.Wait()
		g.Forget("a")
		time.Sleep(time.Second / 2)
		api.allowsAgain() // that the token is sent again is what Forget asks for
		go refreshesTo(t, "the newer one", g, "refresh-a-1", "a", "access-a-2", nil)
		time.Sleep(time.Second * 3 / 4) // the old one has failed
		refreshesTo(t, "a call that joins", g, "refresh-a-1", "a", "access-a-2", nil)
		api.sent("the newer one", "refresh-a-1", "refresh-a-1")
		remembers(t, "the newer one", g, 1)
	})
}

func TestTwoTokensRefreshInParallel(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		takes(t, time.Second, func() {
			var calls sync.WaitGroup
			for _, session := range []string{"a", "b"} {
				calls.Go(func() {
					tokens := must(g.Refresh(t.Context(), NewSecret("refresh-"+session+"-1"), session))(t)
					if tokens.SessionID != session {
						t.Errorf("session %s got the tokens of %s", session, tokens.SessionID)
					}
				})
			}
			calls.Wait()
		})
	})
}

func TestACancelledCallerDoesNotStopTheOthers(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		go func() {
			time.Sleep(time.Second / 4)
			refreshesTo(t, "one who waits too", g, "refresh-a-1", "a", "access-a-2", nil)
		}()
		takes(t, time.Second/2, func() {
			_, err := g.Refresh(ctx, NewSecret("refresh-a-1"), "a")
			returned(t, "the first", err, context.DeadlineExceeded)
		})
		time.Sleep(time.Second)
		refreshesTo(t, "the next", g, "refresh-a-1", "a", "access-a-2", nil)

		// What is there already is given, but nothing is started for one who has gone.
		for range 50 { // a select with two ways takes either
			if _, err := g.Refresh(ctx, NewSecret("refresh-a-1"), "a"); err != nil {
				t.Errorf("a remembered refresh gave %v", err)
			}
		}
		_, err := g.Refresh(ctx, NewSecret("refresh-b-1"), "b")
		returned(t, "one who has gone", err, context.DeadlineExceeded)
		synctest.Wait()
		api.sent("one who has gone", "refresh-a-1")
	})
}

func TestTheForwardedUserReachesTheRefresh(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	tokens := must(client.Login(t.Context(), credentialsOf(c.User)))(t)
	g := gateOf(t, client.Refresh, RefreshGateConfig{})
	ctx := WithForwarded(t.Context(), Forwarded{IP: netip.MustParseAddr("203.0.113.7"), UserAgent: "Browser/1.0"})
	fresh := must(g.Refresh(ctx, tokens.RefreshToken, tokens.SessionID))(t)
	must(client.Profile(t.Context(), fresh.AccessToken))(t)
	header := c.RequestsTo(fakechabi.Refresh)[0].Header
	if ip, agent := header.Get("X-Forwarded-For"), header.Get("User-Agent"); ip != "203.0.113.7" || agent != "Browser/1.0" {
		t.Errorf("the refresh was made for %q with %q", ip, agent)
	}

	// The rule for the end of a session is the client's own.
	c.Disable(c.User.Email)
	for range 2 {
		_, err := g.Refresh(ctx, fresh.RefreshToken, fresh.SessionID)
		failed(t, err, ErrSignedOut, CodeSignedOut)
	}
	refreshesAre(t, c, 2)
}

func TestCallersCannotChangeEachOthersTokens(t *testing.T) {
	full := func() *Tokens {
		return &Tokens{
			AccessToken: NewSecret("access"), RefreshToken: NewSecret("refresh"), ExpiresAt: time.Unix(1_800_000_000, 0), SessionID: "a", Scope: "openid",
			Device: &Device{ID: "device-1", Token: NewSecret("device")},
			User:   &User{ID: "user-1", Fields: map[string]any{"team": "a"}, Raw: json.RawMessage(`{"id":"user-1"}`)},
		}
	}
	g := gateOf(t, func(context.Context, Secret) (*Tokens, error) { return full(), nil }, RefreshGateConfig{})
	for range 3 {
		got := must(g.Refresh(t.Context(), NewSecret("refresh-a-1"), "a"))(t)
		if !reflect.DeepEqual(got, full()) {
			t.Fatalf("got %+v with %+v and %+v", got, got.Device, got.User)
		}
		got.AccessToken, got.SessionID = NewSecret("x"), "x"
		got.Device.ID, got.User.ID, got.User.Raw[2], got.User.Fields["team"] = "x", "x", 'x', "x"
	}
	// A field of a kind that is shared by a copy needs a line in copyOf.
	for _, of := range []reflect.Type{reflect.TypeFor[Tokens](), reflect.TypeFor[Device](), reflect.TypeFor[User]()} {
		for i := range of.NumField() {
			field := of.Field(i)
			switch field.Type.Kind() {
			case reflect.Pointer, reflect.Slice, reflect.Map:
				if name := of.Name() + "." + field.Name; name != "Tokens.Device" && name != "Tokens.User" && name != "User.Raw" && name != "User.Fields" {
					t.Errorf("copyOf does not know %s", name)
				}
			}
		}
	}
}

// textsIn is every text that can be reached from a value, but for what a function holds.
func textsIn(v reflect.Value, seen map[uintptr]bool) (texts []string) {
	add := func(v reflect.Value) { texts = append(texts, textsIn(v, seen)...) }
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer:
		if !v.IsNil() && !seen[v.Pointer()] {
			seen[v.Pointer()] = true
			add(v.Elem())
		}
	case reflect.Interface:
		if !v.IsNil() {
			add(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			add(v.Field(i))
		}
	case reflect.Map:
		for entries := v.MapRange(); entries.Next(); {
			add(entries.Key())
			add(entries.Value())
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, v.Len())
			for i := range b {
				b[i] = byte(v.Index(i).Uint())
			}
			return []string{string(b)}
		}
		for i := range v.Len() {
			add(v.Index(i))
		}
	}
	return texts
}

func TestTheRawTokenIsNotKept(t *testing.T) {
	withAGate(t, RefreshGateConfig{}, func(t *testing.T, g *RefreshGate, api *testAPI) {
		check := func(when, control string) {
			t.Helper()
			synctest.Wait()
			g.mu.Lock()
			texts := strings.Join(textsIn(reflect.ValueOf(g), map[uintptr]bool{}), "\n")
			g.mu.Unlock()
			if !strings.Contains(texts, control) {
				t.Errorf("%s: %q was not found; the search sees too little", when, control)
			}
			noMarker(t, when, texts, "refresh-a-1")
			// None of the forms shows one of the tokens, also where fmt cannot ask the gate.
			for _, v := range []any{g, hider{g}, hider{holder{g}}} {
				for form, text := range printed(v) {
					noMarker(t, when+", "+form, text, "refresh-a-", "access-a-")
				}
			}
			if text := fmt.Sprintf("%+v", g); !strings.Contains(text, "RefreshGate") {
				t.Errorf("%s: a gate prints as %s", when, text)
			}
			api.sent(when, "refresh-a-1") // its lock is also for the race detector: the answer comes after the printing
		}
		go g.Refresh(t.Context(), NewSecret("refresh-a-1"), "session-1")
		check("running", "session-1")
		time.Sleep(2 * time.Second)
		check("remembered", "access-a-2")
	})
}
