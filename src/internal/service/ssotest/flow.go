package ssotest

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/jwt"
)

// The plain groups: nothing runs at the same moment as anything else. Single
// sign-on is not ready to use and has not been independently reviewed.

// authTime is the auth_time claim of tok's ID token.
func (w *World) authTime(tok *service.Tokens) int64 {
	w.T.Helper()
	if tok.IDToken == "" {
		w.T.Fatal("the exchange returned no ID token")
	}
	c, err := jwt.Verify(tok.IDToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test",
		Audience: w.Target.ClientID, Now: w.Clock.Now})
	if err != nil {
		w.T.Fatal("the ID token does not verify")
	}
	return c.AuthTime
}

// session reads a stored session.
func (w *World) session(id string) *domain.Session {
	w.T.Helper()
	s, err := w.raw.GetSession(ctx, id)
	w.must("read the session", err)
	return s
}

// Flow: sign in through the sign-in app, open the application a second time
// with prompt=none and the sso_token only, exchange both codes, log out for
// every application at once, and see that nothing of it still works.
func testFlow(t *testing.T, open Open) {
	w := NewWorld(t, open(t), nil)
	start := w.Clock.Now()
	a := w.Start(w.User)
	if !strings.HasPrefix(a.SSOToken, "chso_") {
		t.Fatal("the sso_token does not start with chso_")
	}
	if !a.AuthTime.Equal(start) {
		t.Fatalf("the sign-in's auth_time is %v, want %v", a.AuthTime, start)
	}
	x := w.Shared(a.SSOToken)
	first := w.Redeem(a.Code)
	if first.AccessToken == "" || first.RefreshToken == "" {
		t.Fatal("the first exchange returned no tokens")
	}

	w.Clock.Advance(10 * time.Minute)
	req := w.Req()
	req.Prompt = "none"
	b, err := w.SSO(req, service.SSOInput{SSOToken: a.SSOToken})
	w.must("prompt=none with the sso_token", err)
	if b.Code == "" || b.Code == a.Code {
		t.Fatal("prompt=none with the sso_token returned no new code")
	}
	if b.SSOToken != "" {
		t.Fatal("using the shared sign-in returned an sso_token")
	}
	if !b.AuthTime.Equal(a.AuthTime) || !b.ExpiresAt.Equal(a.ExpiresAt) {
		t.Fatalf("using the shared sign-in moved its times: %v and %v, want %v and %v", b.AuthTime, b.ExpiresAt, a.AuthTime, a.ExpiresAt)
	}
	second := w.Redeem(b.Code)
	if second.SessionID == first.SessionID {
		t.Fatal("the second code opened the first session again")
	}
	for _, tok := range []*service.Tokens{first, second} {
		if s := w.session(tok.SessionID); s.SSOSessionID != x.ID || s.ApplicationID != w.Target.ID {
			t.Fatalf("session %s was not opened from the shared sign-in for the target application", s.ID)
		}
	}
	at1, at2 := w.authTime(first), w.authTime(second)
	if at1 != a.AuthTime.Unix() || at2 != at1 || at2 != b.AuthTime.Unix() {
		t.Fatalf("ID token auth_time %d and %d, want the sign-in's %d for both", at1, at2, a.AuthTime.Unix())
	}

	w.must("shared logout", w.Logout(a.SSOToken))
	if !w.Ended(x) {
		t.Fatal("the shared sign-in is not ended after a shared logout")
	}
	for i, tok := range []*service.Tokens{first, second} {
		if _, err := w.Svc.Refresh(ctx, w.Target, tok.RefreshToken, Meta); !errors.Is(err, domain.ErrInvalidRefreshToken) {
			t.Fatalf("refresh of session %d after the shared logout: got %s, want invalid_refresh_token", i+1, Code(err))
		}
		if _, err := w.Svc.Authenticate(ctx, tok.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
			t.Fatalf("the access token of session %d after the shared logout: got %s, want invalid_token", i+1, Code(err))
		}
	}
	w.NoneSurvive(x, nil)
	_, err = w.Use(a.SSOToken)
	wantCode(t, "use after the shared logout", err, "login_required")
	_, err = w.SSO(req, service.SSOInput{SSOToken: a.SSOToken})
	wantCode(t, "prompt=none after the shared logout", err, "login_required")
	for typ, want := range map[string]int{"sso.started": 1, "sso.used": 1, "sso.ended": 1} {
		if got := w.Events(typ); got != want {
			t.Fatalf("%d audit events %s, want %d", got, typ, want)
		}
	}
	// A second logout answers as the first did, and ends nothing more.
	w.must("a second shared logout", w.Logout(a.SSOToken))
	w.NoneSurvive(x, nil)

	// The shared sign-in's ID is in its audit events: the search finds what
	// is there, so finding no token means something.
	if !w.auditMentions(x.ID) {
		t.Fatal("the search of the audit events did not find the shared sign-in's ID, which is in them")
	}
	if w.auditMentions(a.SSOToken) {
		t.Fatal("an audit event contains the sso_token or its hash")
	}
}

// TimeLimitsAtTheEdge: both time limits at the instant itself and one
// millisecond each side of it, as the store keeps times. A use at exactly the
// limit is refused; one millisecond earlier it is answered.
func testTimeLimitsAtTheEdge(t *testing.T, open Open) {
	const total, idle = 8 * time.Hour, time.Hour
	limits := func(o *service.Options) { o.SSOTTL, o.SSOIdleTTL = total, idle }
	ok := func(t *testing.T, w *World, token, step string) {
		t.Helper()
		a, err := w.Use(token)
		w.must(step, err)
		if a.Code == "" {
			t.Fatalf("%s: no code", step)
		}
		// The use is stored at the millisecond it happened: the next limit
		// is counted from it.
		if got := w.Shared(token).LastUsedAt; !got.Equal(w.Clock.Now()) {
			t.Fatalf("%s: the store has the last use at %v, want %v", step, got, w.Clock.Now())
		}
	}
	refused := func(t *testing.T, w *World, token, step string) {
		t.Helper()
		before := w.SessionsOf(w.User.ID)
		_, err := w.Use(token)
		wantCode(t, step, err, "login_required")
		if w.SessionsOf(w.User.ID) != before {
			t.Fatalf("%s: a refused use opened a session", step)
		}
	}

	t.Run("idle", func(t *testing.T) {
		w := NewWorld(t, open(t), limits)
		a := w.Start(w.User)
		// Twice, so that the second limit is counted from a use at a time
		// that is not a whole second.
		for _, step := range []string{"first use, 1ms before the idle limit", "second use, 1ms before the idle limit"} {
			w.Clock.Advance(idle - time.Millisecond)
			ok(t, w, a.SSOToken, step)
		}
		w.Clock.Advance(idle)
		refused(t, w, a.SSOToken, "use at exactly the idle limit")
		w.Clock.Advance(time.Millisecond)
		refused(t, w, a.SSOToken, "use 1ms after the idle limit")
	})

	t.Run("total", func(t *testing.T) {
		w := NewWorld(t, open(t), limits)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		end := a.AuthTime.Add(total)
		if !a.ExpiresAt.Equal(end) || !x.ExpiresAt.Equal(end) {
			t.Fatalf("the shared sign-in expires at %v (stored %v), want %v", a.ExpiresAt, x.ExpiresAt, end)
		}
		for w.Clock.Now().Add(30 * time.Minute).Before(end) {
			w.Clock.Advance(30 * time.Minute)
			ok(t, w, a.SSOToken, "use every 30 minutes")
		}
		w.Clock.Advance(end.Sub(w.Clock.Now()) - time.Millisecond)
		ok(t, w, a.SSOToken, "use 1ms before the total limit")
		if got := w.Shared(a.SSOToken).ExpiresAt; !got.Equal(end) {
			t.Fatalf("using the shared sign-in moved its expiry to %v, want %v", got, end)
		}
		w.Clock.Advance(time.Millisecond)
		refused(t, w, a.SSOToken, "use at exactly the total limit")
		w.Clock.Advance(time.Millisecond)
		refused(t, w, a.SSOToken, "use 1ms after the total limit")

		// Signing in again, with the old token, renews the same shared
		// sign-in after it has expired.
		b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
		w.must("sign in again 1ms after the total limit", err)
		if b.SSOToken == "" || b.SSOToken == a.SSOToken || b.Code == "" {
			t.Fatal("signing in again returned no new sso_token or no code")
		}
		now := w.Clock.Now()
		y := w.Shared(b.SSOToken)
		if y.ID != x.ID {
			t.Fatal("signing in again started another shared sign-in")
		}
		if got := w.Steps.Started(); len(got) != 1 {
			t.Fatalf("%d shared sign-ins were started, want 1", len(got))
		}
		if !y.AuthTime.Equal(now) || !y.ExpiresAt.Equal(now.Add(total)) || !y.LastUsedAt.Equal(now) || y.EndedAt != nil {
			t.Fatalf("the renewed shared sign-in has times %v, %v and %v, want %v and %v", y.AuthTime, y.LastUsedAt, y.ExpiresAt, now, now.Add(total))
		}
		refused(t, w, a.SSOToken, "use with the old token after signing in again")
		ok(t, w, b.SSOToken, "use with the new token")
		w.Clock.Advance(idle)
		refused(t, w, b.SSOToken, "use at exactly the idle limit of the renewed shared sign-in")
	})
}
