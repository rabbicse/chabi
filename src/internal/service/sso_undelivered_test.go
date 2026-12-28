package service_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// What the suite's group UndeliveredToken cannot see on every store: the
// contexts that a failed sign-in gives the store, and what it logs. Single
// sign-on is not ready to use and has not been independently reviewed.

// finishLimit is how long a sign-in that must finish a step goes on without
// its caller.
const finishLimit = 10 * time.Second

// auditLimit is how long the write of one audit event may take, counted apart
// from finishLimit.
const auditLimit = 20 * time.Second

// givenContext is what one store call was given.
type givenContext struct {
	err      error // the context's error when the call was made
	deadline time.Time
	limited  bool
}

// contextStore records the context of the last call of each store call that
// must finish even if the caller has gone.
type contextStore struct {
	store.Store
	given map[string]givenContext
}

func (s *contextStore) note(ctx context.Context, call string) {
	g := givenContext{err: ctx.Err()}
	g.deadline, g.limited = ctx.Deadline()
	s.given[call] = g
}

func (s *contextStore) RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error {
	s.note(ctx, "RenewSSOSession")
	return s.Store.RenewSSOSession(ctx, x, oldTokenHash)
}

func (s *contextStore) EndSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	s.note(ctx, "EndSSOSessions")
	return s.Store.EndSSOSessions(ctx, tenantID, f, at)
}

func (s *contextStore) RevokeSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	s.note(ctx, "RevokeSSOSessions")
	return s.Store.RevokeSSOSessions(ctx, tenantID, f, at)
}

func (s *contextStore) RevokeSession(ctx context.Context, id string, at time.Time) error {
	s.note(ctx, "RevokeSession")
	return s.Store.RevokeSession(ctx, id, at)
}

func (s *contextStore) AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error {
	s.note(ctx, "AppendAuditEvent")
	return s.Store.AppendAuditEvent(ctx, e)
}

// The renewal, and every step that ends the shared sign-in of a sign-in that
// failed, runs although the request was cancelled, and for a limited time that
// starts with the step: a slow start of the sign-in takes nothing from it.
func TestSSOUndoOutlivesTheRequest(t *testing.T) {
	limitFromNow := func() time.Time {
		c, cancel := context.WithTimeout(ctx, finishLimit)
		defer cancel()
		d, _ := c.Deadline()
		return d
	}
	end := []string{"EndSSOSessions", "RevokeSSOSessions", "AppendAuditEvent"}
	cases := []struct {
		name string
		step ssotest.Step
		fail func(w *ssotest.World, x *domain.SSOSession)
		undo []string
	}{
		{"renewal answer lost", ssotest.BeforeRenew, func(w *ssotest.World, _ *domain.SSOSession) { w.Steps.LoseAnswerOnce() },
			append([]string{"RenewSSOSession"}, end...)},
		{"session not stored", ssotest.AfterRenew, func(w *ssotest.World, _ *domain.SSOSession) { w.Steps.FailOnce("CreateSession") }, end},
		{"check failed", ssotest.AfterCreateSession, func(w *ssotest.World, _ *domain.SSOSession) { w.Steps.FailOnce("CheckSSOSession") },
			append([]string{"RevokeSession"}, end...)},
		{"logged out meanwhile", ssotest.AfterCreateSession, func(w *ssotest.World, x *domain.SSOSession) { w.EndByID(x) },
			append([]string{"RevokeSession"}, end...)},
		{"code not stored", ssotest.BeforeCode, func(w *ssotest.World, _ *domain.SSOSession) { w.Steps.FailOnce("CreateAuthorizationCode") },
			append([]string{"RevokeSession"}, end...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := &contextStore{Store: memory.New(), given: map[string]givenContext{}}
			w := ssotest.NewWorld(t, st, nil)
			token := w.Start(w.User).SSOToken
			x := w.Shared(token)
			rctx, cancel := context.WithCancel(ctx)
			defer cancel()
			var from time.Time
			w.Steps.At(c.step, func() {
				cancel()
				c.fail(w, x)
				clear(st.given) // only what the sign-in does from here on
				from = limitFromNow()
			})
			start := limitFromNow()
			a, err := w.Svc.SSOAuthorize(rctx, w.SignIn, w.Req(), w.Again(w.User, token), "", meta)
			to := limitFromNow()
			if err == nil || a != nil || rctx.Err() == nil {
				t.Fatalf("a cancelled sign-in answered %s, want an error and no answer", ssotest.Code(err))
			}
			for _, call := range c.undo {
				g, ok := st.given[call]
				limit, earliest, latest := finishLimit, from, to
				if call == "RenewSSOSession" { // it starts before the hook runs
					earliest = start
				}
				if call == "AppendAuditEvent" { // it has a limit of its own
					limit = auditLimit
					earliest, latest = earliest.Add(auditLimit-finishLimit), latest.Add(auditLimit-finishLimit)
				}
				switch {
				case !ok:
					t.Errorf("%s was not called", call)
				case g.err != nil:
					t.Errorf("%s was given the cancelled request's context", call)
				case !g.limited:
					t.Errorf("%s was given no time limit", call)
				case g.deadline.Before(earliest) || g.deadline.After(latest):
					t.Errorf("%s was not given %v from when it started", call, limit)
				}
			}
		})
	}
}

// A request that is over before the renewal starts changes nothing: the user
// keeps the shared sign-in, its token and its sessions.
func TestSSOCancelledBeforeTheRenewalKeepsTheSharedSignIn(t *testing.T) {
	st := &contextStore{Store: memory.New(), given: map[string]givenContext{}}
	w := ssotest.NewWorld(t, st, nil)
	token := w.Start(w.User).SSOToken
	x, sessions := w.Shared(token), w.SessionsOf(w.User.ID)
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The memory store does not look at the context, so the sign-in goes on to
	// the renewal, as it would if the caller left just before it.
	w.Steps.At(ssotest.BeforeLookup, cancel)
	a, err := w.Svc.SSOAuthorize(rctx, w.SignIn, w.Req(), w.Again(w.User, token), "", meta)
	if a != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled sign-in answered %s, want only context.Canceled", ssotest.Code(err))
	}
	if _, ok := st.given["RenewSSOSession"]; ok {
		t.Error("the renewal was started for a request that was over")
	}
	if w.Ended(x) {
		t.Fatal("the user lost the shared sign-in")
	}
	if n := w.SessionsOf(w.User.ID); n != sessions {
		t.Errorf("%d sessions, want the %d from before", n, sessions)
	}
	if _, err := w.Use(token); err != nil {
		t.Fatalf("the token no longer works: %s", ssotest.Code(err))
	}
}

// If the shared sign-in of a failed sign-in cannot be ended either, the caller
// gets that error, and the log has both: without the first one nobody could
// tell what went wrong. Neither names a secret.
func TestSSOFailedEndLogsTheFirstError(t *testing.T) {
	cases := []struct {
		name  string
		fail  func(t *testing.T, w *ssotest.World, x *domain.SSOSession)
		first string
	}{
		{"target turned off", func(t *testing.T, w *ssotest.World, _ *domain.SSOSession) {
			must(t, w.Svc.SetApplicationSSO(ctx, w.Tenant.ID, w.Target.ID, false, meta))
		}, "sso_not_allowed"},
		{"logged out meanwhile", func(_ *testing.T, w *ssotest.World, x *domain.SSOSession) { w.EndByID(x) }, "login_required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			var mu sync.Mutex
			w := ssotest.NewWorld(t, memory.New(), nil)
			svc, err := service.New(w.Steps, testutil.KeyRing(t), w.Mail, service.Options{Issuer: "https://id.test",
				PBKDF2Iterations: 1000, SynchronousMail: true, Clock: w.Clock.Now},
				slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &mu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
			must(t, err)
			w.Svc = svc
			token := w.Start(w.User).SSOToken
			x := w.Shared(token)
			w.Steps.At(ssotest.AfterCreateSession, func() {
				c.fail(t, w, x)
				w.Steps.FailOnce("EndSSOSessions")
			})
			_, err = w.SSO(w.Req(), w.Again(w.User, token))
			if got := ssotest.Code(err); got == c.first || err == nil {
				t.Fatalf("got %s, want the error of the end that failed", got)
			}
			mu.Lock()
			defer mu.Unlock()
			found := false
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, "shared sign-in not fully ended") {
					found = strings.Contains(line, c.first) && strings.Contains(line, context.DeadlineExceeded.Error()) &&
						strings.Contains(line, x.ID)
				}
			}
			if !found {
				t.Fatalf("no log line says that the shared sign-in was not fully ended after %s", c.first)
			}
			for what, secret := range map[string]string{"an sso_token": "chso_", "the password": ssotest.Password, "the token's hash": x.TokenHash} {
				if strings.Contains(logs.String(), secret) {
					t.Fatalf("the log contains %s", what)
				}
			}
		})
	}
}
