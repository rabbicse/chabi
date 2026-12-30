// Package ssotest is the suite of single sign-on rules that the service must
// keep on every store. Each backend's test package runs it with the store it
// knows how to open: the memory store, SQLite, PostgreSQL, PgBouncer, MySQL,
// MongoDB and the cache wrapper. Running one suite on all of them is what
// shows that a rule does not depend on how one backend stores a time or
// orders two writes.
//
// The suite builds the service on the store with a clock that the test moves
// (testutil.NewEnv), and wraps the store in Steps, so that a second request
// can run at a named store call of the first. It never skips: a group that
// cannot run fails.
//
// Single sign-on is not ready to use and has not been independently reviewed.
package ssotest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

var ctx = context.Background()

// Meta is the request data that the world's calls carry.
var Meta = service.Meta{IP: "203.0.113.9", UserAgent: "ssotest", RequestID: "req-1"}

const (
	// Password is the password of the world's users.
	Password = "correct horse battery"
	// Redirect is the target application's redirect URI.
	Redirect = "https://b.example.com/cb"
	// Verifier is the PKCE verifier of every request the world makes.
	Verifier = "verifier-verifier-verifier-verifier-verifier-1"
)

// StartTime is when every world's clock starts: a fixed instant on a whole
// 30-second step, so that a run does not depend on the time of day it was
// started at, and a group that uses time-based codes sees the same steps on
// every run. It is in the future so that no store takes a record of the suite
// for an expired one.
var StartTime = time.Date(2031, time.March, 5, 9, 0, 0, 0, time.UTC)

// Open returns a new, empty store. The suite calls it once for each world.
type Open func(t *testing.T) store.Store

// groups are the suite's groups, in the order they run.
var groups = []struct {
	name string
	run  func(t *testing.T, open Open)
}{
	{"Flow", testFlow},
	{"TimeLimitsAtTheEdge", testTimeLimitsAtTheEdge},
	{"LogoutDuringUse", testLogoutDuringUse},
	{"LogoutDuringRenewal", testLogoutDuringRenewal},
	{"LogoutDuringExchange", testLogoutDuringExchange},
	{"TwoRenewalsAtOnce", testTwoRenewalsAtOnce},
	{"ManyRenewalsAtOnce", testManyRenewalsAtOnce},
	{"ChangeDuringSignIn", testChangeDuringSignIn},
	{"SecurityChangeDuringUse", testSecurityChangeDuringUse},
	{"LogoutAgainstManyUses", testLogoutAgainstManyUses},
	{"UndeliveredToken", testUndeliveredToken},
	{"MFARule", testMFARule},
}

// Run runs the single sign-on rules against a store. open returns a new,
// empty store each time it is called. Single sign-on is not ready to use and
// has not been independently reviewed; passing the suite does not change that.
func Run(t *testing.T, open func(t *testing.T) store.Store) {
	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) { g.run(t, open) })
	}
}

// World is a tenant set up for single sign-on, on one store, with the service
// that runs on it.
type World struct {
	*testutil.Env
	T *testing.T
	// Steps is the store the service uses: the store given to NewWorld,
	// wrapped. The world's own reads and checks go to the store underneath,
	// so that they neither run a hook nor use up a failure meant for the
	// service.
	Steps  *Steps
	Tenant *domain.Tenant
	// SignIn is the tenant's sign-in app (confidential). Target is a public
	// application that a shared sign-in may open. Other is a confidential
	// application that may not use single sign-on, and is not the sign-in
	// app.
	SignIn, Target, Other *domain.Application
	// User is a registered user with the password Password.
	User *domain.User

	raw store.Store
}

func ptr[T any](v T) *T { return &v }

// NewWorld builds the service on st, wrapped in Steps, and sets the world up
// through the service, as an operator would. mod may change the options.
func NewWorld(t *testing.T, st store.Store, mod func(*service.Options)) *World {
	t.Helper()
	steps := NewSteps(st)
	w := &World{Env: testutil.NewEnv(t, steps, mod), T: t, Steps: steps, raw: st}
	// Only the injected clock is read: it is moved to StartTime before
	// anything is stored.
	w.Clock.Advance(StartTime.Sub(w.Clock.Now()))
	var err error
	w.Tenant, err = w.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, Meta)
	w.must("create the tenant", err)
	app := func(name, typ, redirect string) *domain.Application {
		a, _, err := w.Svc.CreateApplication(ctx, w.Tenant.ID, service.ApplicationInput{Name: &name, Type: &typ,
			RedirectURIs: &[]string{redirect}}, Meta)
		w.must("create the application "+name, err)
		return a.Application
	}
	w.SignIn = app("sign-in", domain.AppConfidential, "https://login.example.com/cb")
	w.Target = app("b", domain.AppPublic, Redirect)
	w.Other = app("other", domain.AppConfidential, "https://other.example.com/cb")
	w.must("set the sign-in app", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, w.SignIn.ID, Meta))
	w.must("turn single sign-on on for the target", w.Svc.SetApplicationSSO(ctx, w.Tenant.ID, w.Target.ID, true, Meta))
	w.User = w.Register("ada@example.com")
	return w
}

// must stops the test if a step failed. It names the step and the error's
// code or text, never an answer.
func (w *World) must(step string, err error) {
	w.T.Helper()
	if err != nil {
		w.T.Fatalf("%s: %v", step, err)
	}
}

// Register registers a user with the password Password.
func (w *World) Register(email string) *domain.User {
	w.T.Helper()
	u, err := w.Svc.Register(ctx, w.Other, service.RegisterInput{Email: email, Password: Password, Name: "Ada"}, Meta)
	w.must("register "+email, err)
	return u.User
}

// Req is an authorization request for the target application.
func (w *World) Req() service.AuthorizeRequest {
	sum := sha256.Sum256([]byte(Verifier))
	return service.AuthorizeRequest{ClientID: w.Target.ClientID, RedirectURI: Redirect, ResponseType: "code", Scope: "openid",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
}

// Again is u's email and password together with the old sso_token: signing
// in again. With token "" it is a first sign-in.
func (w *World) Again(u *domain.User, token string) service.SSOInput {
	return service.SSOInput{SSOToken: token, SignIn: service.SignInInput{Email: u.Email, Password: Password}}
}

// SSO sends an authorization request through the sign-in app.
func (w *World) SSO(req service.AuthorizeRequest, in service.SSOInput) (*service.SSOAuthorization, error) {
	return w.Svc.SSOAuthorize(ctx, w.SignIn, req, in, "", Meta)
}

// Start signs u in through the sign-in app and returns the answer, which
// carries the new sso_token.
func (w *World) Start(u *domain.User) *service.SSOAuthorization {
	w.T.Helper()
	a, err := w.SSO(w.Req(), w.Again(u, ""))
	w.must("sign in through the sign-in app", err)
	if a.SSOToken == "" || a.Code == "" {
		w.T.Fatal("a sign-in returned no sso_token or no code")
	}
	return a
}

// Use opens the target application from the shared sign-in, with no password.
func (w *World) Use(token string) (*service.SSOAuthorization, error) {
	return w.SSO(w.Req(), service.SSOInput{SSOToken: token})
}

// Shared returns the stored shared sign-in that token names.
func (w *World) Shared(token string) *domain.SSOSession {
	w.T.Helper()
	x, err := w.raw.GetSSOSessionByHash(ctx, w.Tenant.ID, security.HashToken(token))
	w.must("read the shared sign-in", err)
	return x
}

// Exchange exchanges a code for the target application's tokens.
func (w *World) Exchange(code string) (*service.Tokens, error) {
	tok, _, err := w.Svc.ExchangeCode(ctx, w.Target, code, Redirect, Verifier, Meta)
	return tok, err
}

// Redeem is Exchange for a code that must work.
func (w *World) Redeem(code string) *service.Tokens {
	w.T.Helper()
	tok, err := w.Exchange(code)
	w.must("exchange the code", err)
	return tok
}

// Logout is the shared logout of the sign-in app.
func (w *World) Logout(token string) error {
	return w.Svc.SSOLogout(ctx, w.SignIn, token, "", Meta)
}

// StillOpen reports whether the session behind tok can still refresh. A
// refresh that works spends tok's refresh token. Closed means that the
// refresh answered invalid_refresh_token; any other error stops the test, so
// that a store that failed is not taken for a session that was closed.
func (w *World) StillOpen(tok *service.Tokens) bool {
	w.T.Helper()
	_, err := w.Svc.Refresh(ctx, w.Target, tok.RefreshToken, Meta)
	switch {
	case err == nil:
		return true
	case errors.Is(err, domain.ErrInvalidRefreshToken):
		return false
	}
	w.T.Fatalf("refresh: got %s, want no error or invalid_refresh_token", Code(err))
	return false
}

// Ended reports whether the shared sign-in x is stored as ended.
func (w *World) Ended(x *domain.SSOSession) bool {
	w.T.Helper()
	got, err := w.raw.GetSSOSession(ctx, x.TenantID, x.ID)
	w.must("read the shared sign-in", err)
	return got.EndedAt != nil
}

// EndByID does what a shared logout does once it has found the shared
// sign-in: end it, then revoke its sessions. A logout that read the old token
// just before a renewal changed it gets this far.
func (w *World) EndByID(x *domain.SSOSession) {
	w.T.Helper()
	f := store.SSOFilter{ID: x.ID}
	_, err := w.raw.EndSSOSessions(ctx, w.Tenant.ID, f, w.Clock.Now())
	w.must("end the shared sign-in", err)
	_, err = w.raw.RevokeSSOSessions(ctx, w.Tenant.ID, f, w.Clock.Now())
	w.must("revoke the shared sign-in's sessions", err)
}

// NoneSurvive checks that no session opened from x is left unrevoked, and
// that the code of a, if a is not nil, cannot be exchanged. It fails if no
// session was opened from x at all, because then it has checked nothing.
func (w *World) NoneSurvive(x *domain.SSOSession, a *service.SSOAuthorization) {
	w.T.Helper()
	if a != nil {
		if _, err := w.Exchange(a.Code); !errors.Is(err, domain.ErrInvalidGrant) {
			w.T.Fatalf("the code of a request that raced the end of its shared sign-in: exchange answered %s, want invalid_grant", Code(err))
		}
	}
	list, _, err := w.raw.ListSessions(ctx, w.Tenant.ID, store.SessionFilter{UserID: x.UserID}, store.Page{})
	w.must("list the user's sessions", err)
	seen := 0
	for _, s := range list {
		if s.SSOSessionID != x.ID {
			continue
		}
		seen++
		if s.RevokedAt == nil {
			w.T.Fatalf("session %s from the ended shared sign-in survived", s.ID)
		}
	}
	if seen == 0 {
		w.T.Fatal("no session was opened from the shared sign-in, so nothing was checked")
	}
}

// SessionsOf counts the user's sessions, revoked ones too.
func (w *World) SessionsOf(userID string) int {
	w.T.Helper()
	_, n, err := w.raw.ListSessions(ctx, w.Tenant.ID, store.SessionFilter{UserID: userID}, store.Page{Limit: 1})
	w.must("count the user's sessions", err)
	return n
}

// Events counts the tenant's audit events of one type.
func (w *World) Events(typ string) int {
	w.T.Helper()
	_, n, err := w.raw.ListAuditEvents(ctx, w.Tenant.ID, store.AuditFilter{Type: typ}, store.Page{Limit: 1})
	w.must("count the audit events", err)
	return n
}

// auditMentions reports whether any audit event of the tenant contains
// secret or its hash.
func (w *World) auditMentions(secret string) bool {
	w.T.Helper()
	list, _, err := w.raw.ListAuditEvents(ctx, w.Tenant.ID, store.AuditFilter{}, store.Page{})
	w.must("list the audit events", err)
	if len(list) == 0 {
		w.T.Fatal("the tenant has no audit events to look through")
	}
	return eventsMention(list, secret)
}

// eventsMention reports whether any of the events contains secret or its
// hash, in any field.
func eventsMention(list []*domain.AuditEvent, secret string) bool {
	for _, e := range list {
		s := fmt.Sprintf("%+v", *e)
		if strings.Contains(s, secret) || strings.Contains(s, security.HashToken(secret)) {
			return true
		}
	}
	return false
}

const (
	noError        = "no error"
	notDomainError = "an error that is not a domain error"
)

// Code is the stable code of a domain error, "no error" for nil, and "an
// error that is not a domain error" for anything else. Failures print it in
// place of an answer or an error text, so that no secret reaches a log.
func Code(err error) string {
	var de *domain.Error
	switch {
	case err == nil:
		return noError
	case errors.As(err, &de):
		return de.Code
	}
	return notDomainError
}

// wantCode fails unless err is the domain error with this code.
func wantCode(t *testing.T, step string, err error, code string) {
	t.Helper()
	if got := Code(err); got != code {
		t.Fatalf("%s: got %s, want %s", step, got, code)
	}
}
