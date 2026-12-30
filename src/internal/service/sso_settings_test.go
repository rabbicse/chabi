package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// ssoStore links the sessions it creates to a shared sign-in, as single
// sign-on will, and records the order of the calls that end them.
type ssoStore struct {
	store.Store
	mu         sync.Mutex
	link       *domain.SSOSession
	calls      []string
	failEnd    bool
	failRevoke bool
	ssoCheck   int
	// ssoCreated and ssoRenewed count the shared sign-ins stored and renewed.
	ssoCreated, ssoRenewed int
	// hooks run once, at the named step (see at), as another request running
	// at that moment would.
	hooks map[string]func()
	// lookupGate, if set, runs after every GetSSOSessionByHash has read, so
	// that it can hold requests that have all read the same record.
	lookupGate func()
	// fail names reads that fail once each, as a timeout would (see failOnce).
	fail map[string]bool
	// touchAnything makes TouchSSOSession succeed without storing anything,
	// as a store that does not check that the shared sign-in has ended would.
	touchAnything bool
}

// failOnce makes the next call of each named read (GetTenant,
// GetApplication, GetUser, GetMFA or CheckSSOSession) fail with a timeout.
func (s *ssoStore) failOnce(names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == nil {
		s.fail = map[string]bool{}
	}
	for _, n := range names {
		s.fail[n] = true
	}
}

// failing reports whether the call name must fail now, and forgets it.
func (s *ssoStore) failing(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fail[name]
	delete(s.fail, name)
	return f
}

func (s *ssoStore) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	if s.failing("GetTenant") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetTenant(ctx, id)
}

func (s *ssoStore) GetApplication(ctx context.Context, tenantID, id string) (*domain.Application, error) {
	if s.failing("GetApplication") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetApplication(ctx, tenantID, id)
}

func (s *ssoStore) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if s.failing("GetUser") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetUser(ctx, tenantID, id)
}

func (s *ssoStore) GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	if s.failing("GetMFA") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetMFA(ctx, tenantID, userID)
}

// Steps at which a hook can run.
const (
	beforeLookup        = "before-lookup"         // GetSSOSessionByHash, before reading
	beforeCreateSSO     = "before-create-sso"     // CreateSSOSession, before storing
	afterCreateSSO      = "after-create-sso"      // CreateSSOSession, after storing
	beforeRenew         = "before-renew"          // RenewSSOSession, before storing
	afterRenew          = "after-renew"           // RenewSSOSession, after storing
	afterTouch          = "after-touch"           // TouchSSOSession, after storing
	afterCreateSession  = "after-create-session"  // CreateSession of a linked session, after storing
	beforeCreateSession = "before-create-session" // CreateSession of a linked session, before storing
	beforeCode          = "before-code"           // CreateAuthorizationCode, before storing
	beforeCheck         = "before-check"          // CheckSSOSession, before reading
	beforeDetach        = "before-detach"         // DetachSession, before storing
	afterDetach         = "after-detach"          // DetachSession, after storing
)

// at arranges for fn to run once at step.
func (s *ssoStore) at(step string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hooks == nil {
		s.hooks = map[string]func(){}
	}
	s.hooks[step] = fn
}

// run runs the hook for step, if any, and removes it first, so that a hook
// that makes the same call does not run itself again.
func (s *ssoStore) run(step string) {
	s.mu.Lock()
	fn := s.hooks[step]
	delete(s.hooks, step)
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *ssoStore) linkTo(x *domain.SSOSession) {
	s.mu.Lock()
	s.link = x
	s.mu.Unlock()
}

func (s *ssoStore) record(call string) {
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()
}

func (s *ssoStore) takeCalls() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := strings.Join(s.calls, ",")
	s.calls = nil
	return out
}

func (s *ssoStore) CreateSession(ctx context.Context, x *domain.Session) error {
	s.mu.Lock()
	if s.link != nil {
		x.SSOSessionID, x.AuthTime = s.link.ID, s.link.AuthTime
	}
	s.mu.Unlock()
	if x.SSOSessionID == "" {
		return s.Store.CreateSession(ctx, x)
	}
	s.run(beforeCreateSession)
	if err := s.Store.CreateSession(ctx, x); err != nil {
		return err
	}
	s.run(afterCreateSession)
	return nil
}

func (s *ssoStore) GetSSOSessionByHash(ctx context.Context, tenantID, tokenHash string) (*domain.SSOSession, error) {
	s.run(beforeLookup)
	s.mu.Lock()
	gate := s.lookupGate
	s.mu.Unlock()
	x, err := s.Store.GetSSOSessionByHash(ctx, tenantID, tokenHash)
	if gate != nil {
		gate()
	}
	return x, err
}

func (s *ssoStore) CreateSSOSession(ctx context.Context, x *domain.SSOSession) error {
	s.run(beforeCreateSSO)
	if err := s.Store.CreateSSOSession(ctx, x); err != nil {
		return err
	}
	s.mu.Lock()
	s.ssoCreated++
	s.mu.Unlock()
	s.run(afterCreateSSO)
	return nil
}

func (s *ssoStore) RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error {
	s.run(beforeRenew)
	if err := s.Store.RenewSSOSession(ctx, x, oldTokenHash); err != nil {
		return err
	}
	s.mu.Lock()
	s.ssoRenewed++
	s.mu.Unlock()
	s.run(afterRenew)
	return nil
}

func (s *ssoStore) TouchSSOSession(ctx context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error {
	s.mu.Lock()
	anything := s.touchAnything
	s.mu.Unlock()
	if anything {
		return nil
	}
	if err := s.Store.TouchSSOSession(ctx, tenantID, id, tokenHash, lastUsed); err != nil {
		return err
	}
	s.run(afterTouch)
	return nil
}

func (s *ssoStore) CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error {
	s.run(beforeCode)
	return s.Store.CreateAuthorizationCode(ctx, c)
}

// counts returns how many shared sign-ins were stored and renewed.
func (s *ssoStore) counts() (created, renewed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ssoCreated, s.ssoRenewed
}

func (s *ssoStore) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error {
	s.record("set")
	return s.Store.SetTenantSSOApplication(ctx, tenantID, applicationID, at)
}

func (s *ssoStore) UpdateTenant(ctx context.Context, t *domain.Tenant, read time.Time) error {
	s.record("update")
	return s.Store.UpdateTenant(ctx, t, read)
}

func (s *ssoStore) UpdateApplication(ctx context.Context, a *domain.Application, read time.Time) error {
	s.record("update")
	return s.Store.UpdateApplication(ctx, a, read)
}

func (s *ssoStore) DeleteApplication(ctx context.Context, tenantID, id string) error {
	s.record("delete")
	return s.Store.DeleteApplication(ctx, tenantID, id)
}

func (s *ssoStore) EndSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	s.record(filterCall("end", f))
	if s.failEnd {
		return 0, context.DeadlineExceeded
	}
	return s.Store.EndSSOSessions(ctx, tenantID, f, at)
}

func (s *ssoStore) RevokeSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	s.record(filterCall("revoke", f))
	if s.failRevoke {
		return 0, context.DeadlineExceeded
	}
	return s.Store.RevokeSSOSessions(ctx, tenantID, f, at)
}

// filterCall names a call by what it selects: a settings change must select
// every shared sign-in of the tenant.
func filterCall(call string, f store.SSOFilter) string {
	if !f.All {
		return call + "-some"
	}
	return call
}

func (s *ssoStore) DetachSession(ctx context.Context, tenantID, userID, id, ssoSessionID string, now time.Time) error {
	s.record("detach")
	s.run(beforeDetach)
	if err := s.Store.DetachSession(ctx, tenantID, userID, id, ssoSessionID, now); err != nil {
		return err
	}
	s.run(afterDetach)
	return nil
}

func (s *ssoStore) CheckSSOSession(ctx context.Context, tenantID, userID, id string) error {
	s.run(beforeCheck)
	s.mu.Lock()
	s.ssoCheck++
	s.mu.Unlock()
	if s.failing("CheckSSOSession") {
		return context.DeadlineExceeded
	}
	return s.Store.CheckSSOSession(ctx, tenantID, userID, id)
}

const ssoRedirect = "https://b.example.com/cb"

type ssoWorld struct {
	*world
	st *ssoStore
	// signIn is the tenant's sign-in app; target is an app that a shared
	// sign-in can open, with app (from world) left as an ordinary one.
	signIn, target *domain.Application
	user           *domain.User
}

func newSSOWorld(t *testing.T) *ssoWorld { return newSSOWorldWith(t, nil) }

// newSSOWorldWith is newSSOWorld with options changed by mod.
func newSSOWorldWith(t *testing.T, mod func(*service.Options)) *ssoWorld {
	t.Helper()
	return newSSOWorldOn(t, memory.New(), mod)
}

// newSSOWorldOn is newSSOWorldWith on base.
func newSSOWorldOn(t *testing.T, base store.Store, mod func(*service.Options)) *ssoWorld {
	t.Helper()
	st := &ssoStore{Store: base}
	w := &ssoWorld{world: &world{Env: testutil.NewEnv(t, st, mod), t: t}, st: st}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	signIn, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("sign-in"),
		RedirectURIs: &[]string{"https://login.example.com/cb"}}, meta)
	must(t, err)
	target, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("b"),
		Type: ptr(domain.AppPublic), RedirectURIs: &[]string{ssoRedirect}}, meta)
	must(t, err)
	w.signIn, w.target = signIn.Application, target.Application
	must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.signIn.ID, meta))
	must(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, true, meta))
	w.user = w.register("ada@example.com")
	w.st.takeCalls()
	return w
}

// newSSO stores a shared sign-in for u that started at authTime and expires at
// expires.
func (w *ssoWorld) newSSO(u *domain.User, authTime, expires time.Time) *domain.SSOSession {
	w.t.Helper()
	x := &domain.SSOSession{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: w.signIn.ID,
		TokenHash: security.HashToken(security.NewToken("chso_")), SecurityStamp: "stamp",
		AuthTime: authTime, CreatedAt: authTime, LastUsedAt: authTime, ExpiresAt: expires}
	must(w.t, w.Store.CreateSSOSession(ctx, x))
	return x
}

// activeSSO is a shared sign-in that started an hour ago.
func (w *ssoWorld) activeSSO() *domain.SSOSession {
	now := w.Clock.Now()
	return w.newSSO(w.user, now.Add(-time.Hour), now.Add(7*time.Hour))
}

// linkedLogin signs the user in to the target app with a session opened from
// x, or an ordinary session if x is nil.
func (w *ssoWorld) linkedLogin(x *domain.SSOSession) *service.Tokens {
	w.t.Helper()
	w.st.linkTo(x)
	defer w.st.linkTo(nil)
	tok, _, err := w.Svc.Login(ctx, w.target, w.user.Email, password, meta)
	must(w.t, err)
	want := ""
	if x != nil {
		want = x.ID
	}
	if got := w.session(tok.SessionID).SSOSessionID; got != want {
		w.t.Fatalf("the session links to %q, want %q", got, want)
	}
	return tok
}

const ssoVerifier = "verifier-verifier-verifier-verifier-verifier-1"

func ssoRequest(app *domain.Application, scope string) service.AuthorizeRequest {
	sum := sha256.Sum256([]byte(ssoVerifier))
	return service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: ssoRedirect, ResponseType: "code", Scope: scope,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
}

// linkedCode returns an authorization code for the target app whose session
// was opened from x (or normally, if x is nil).
func (w *ssoWorld) linkedCode(x *domain.SSOSession, scope string) string {
	w.t.Helper()
	w.st.linkTo(x)
	defer w.st.linkTo(nil)
	a, err := w.Svc.AuthorizeWithPassword(ctx, ssoRequest(w.target, scope), w.user.Email, password, "", meta)
	must(w.t, err)
	return a.Code
}

func (w *ssoWorld) exchange(code string) (*service.Tokens, error) {
	tok, _, err := w.Svc.ExchangeCode(ctx, w.target, code, ssoRedirect, ssoVerifier, meta)
	return tok, err
}

func (w *ssoWorld) introspect(access string) bool {
	w.t.Helper()
	in, err := w.Svc.Introspect(ctx, w.signIn, access)
	must(w.t, err)
	return in.Active
}

func (w *ssoWorld) ended(x *domain.SSOSession) bool {
	w.t.Helper()
	got, err := w.Store.GetSSOSession(ctx, x.TenantID, x.ID)
	must(w.t, err)
	return got.EndedAt != nil
}

func (w *ssoWorld) revoked(sessionID string) bool {
	return w.session(sessionID).RevokedAt != nil
}

// works reports whether each check of a session accepts it: using the access
// token, introspecting it, refreshing and exchanging a new code.
func (w *ssoWorld) works(x *domain.SSOSession) map[string]error {
	w.t.Helper()
	tok := w.linkedLogin(x)
	code := w.linkedCode(x, "")
	return w.stillWorks(tok, code)
}

func (w *ssoWorld) stillWorks(tok *service.Tokens, code string) map[string]error {
	w.t.Helper()
	out := map[string]error{}
	_, out["authenticate"] = w.Svc.Authenticate(ctx, tok.AccessToken)
	if !w.introspect(tok.AccessToken) {
		out["introspect"] = errInactive
	} else {
		out["introspect"] = nil
	}
	_, out["refresh"] = w.Svc.Refresh(ctx, w.target, tok.RefreshToken, meta)
	_, out["exchange"] = w.exchange(code)
	return out
}

var errInactive = errors.New("introspection reports the token inactive")

// refusedAs is how each check refuses a revoked session.
var refusedAs = map[string]error{
	"authenticate": domain.ErrInvalidToken, "introspect": errInactive,
	"refresh": domain.ErrInvalidRefreshToken, "exchange": domain.ErrInvalidGrant,
}

// wantAll checks that every check accepts the session, or that every check
// refuses it exactly as it refuses a revoked one.
func wantAll(t *testing.T, got map[string]error, accept bool, why string) {
	t.Helper()
	if len(got) != 4 {
		t.Fatalf("%s: checked %d of 4", why, len(got))
	}
	for check, err := range got {
		switch {
		case accept && err != nil:
			t.Errorf("%s: %s refused it: %v", why, check, err)
		case !accept && !errors.Is(err, refusedAs[check]):
			t.Errorf("%s: %s answered %v, want %v", why, check, err, refusedAs[check])
		}
	}
}

// A session opened from a shared sign-in stops working at every check once the
// shared sign-in has ended or is missing, exactly as if it had been revoked.
// If the shared sign-in has only expired, the session still works.
func TestSSOLinkedSessionChecks(t *testing.T) {
	w := newSSOWorld(t)
	x := w.activeSSO()
	wantAll(t, w.works(x), true, "an active shared sign-in")
	if w.st.ssoCheck < 4 {
		t.Fatalf("the shared sign-in was checked %d times, want one per check", w.st.ssoCheck)
	}

	// Ended after the tokens and the code were issued.
	tok, code := w.linkedLogin(x), w.linkedCode(x, "")
	_, err := w.Store.EndSSOSessions(ctx, w.tenant.ID, store.SSOFilter{ID: x.ID}, w.Clock.Now())
	must(t, err)
	w.st.takeCalls()
	wantAll(t, w.stillWorks(tok, code), false, "an ended shared sign-in")
	if w.revoked(tok.SessionID) {
		t.Fatal("the test needs the session itself to be unrevoked")
	}

	now := w.Clock.Now()
	expired := w.newSSO(w.user, now.Add(-9*time.Hour), now.Add(-time.Hour))
	wantAll(t, w.works(expired), true, "an expired shared sign-in")

	missing := &domain.SSOSession{ID: security.NewID(), AuthTime: now}
	wantAll(t, w.works(missing), false, "a missing shared sign-in")

	// One that belongs to another user does not count.
	other := w.register("bob@example.com")
	wantAll(t, w.works(w.newSSO(other, now, now.Add(time.Hour))), false, "another user's shared sign-in")

	// Ordinary sessions are not checked against any shared sign-in.
	before := w.st.ssoCheck
	wantAll(t, w.stillWorks(w.linkedLogin(nil), w.linkedCode(nil, "")), true, "an ordinary session")
	if w.st.ssoCheck != before {
		t.Fatal("an ordinary session was checked against a shared sign-in")
	}
}

// The ID token's auth_time is when the user last signed in: the session's
// creation for an ordinary session, the shared sign-in's time for one opened
// from it.
func TestIDTokenAuthTime(t *testing.T) {
	w := newSSOWorld(t)
	authTime := func(code string) int64 {
		tok, err := w.exchange(code)
		must(t, err)
		c, err := jwt.Verify(tok.IDToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: w.target.ClientID, Now: w.Clock.Now})
		must(t, err)
		if s := w.session(tok.SessionID); !s.AuthTime.Equal(s.CreatedAt) && s.SSOSessionID == "" {
			t.Fatalf("an ordinary session's auth time is %v, created %v", s.AuthTime, s.CreatedAt)
		}
		return c.AuthTime
	}
	if got := authTime(w.linkedCode(nil, "openid")); got != w.Clock.Now().Unix() {
		t.Fatalf("auth_time = %d, want the sign-in time %d", got, w.Clock.Now().Unix())
	}
	x := w.activeSSO()
	if got := authTime(w.linkedCode(x, "openid")); got != x.AuthTime.Unix() {
		t.Fatalf("auth_time = %d, want the shared sign-in's %d", got, x.AuthTime.Unix())
	}
}

func TestSetTenantSSOApplicationValidation(t *testing.T) {
	w := newSSOWorld(t)
	public := w.target
	disabled, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("off")}, meta)
	must(t, err)
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, disabled.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
	must(t, err)
	_, foreign, _ := w.newTenant("other")
	for name, id := range map[string]string{
		"unknown": "no-such-app", "public": public.ID, "disabled": disabled.ID, "another tenant's": foreign.ID,
	} {
		err := w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, id, meta)
		if !isFieldError(err, "sso_application_id") {
			t.Errorf("%s application: got %v, want a validation error on sso_application_id", name, err)
		}
	}
	if got, _ := w.Store.GetTenant(ctx, w.tenant.ID); got.SSOApplicationID != w.signIn.ID {
		t.Fatalf("a refused change was stored: %q", got.SSOApplicationID)
	}
	wantErr(t, w.Svc.SetTenantSSOApplication(ctx, "no-such-tenant", "", meta), domain.ErrNotFound)

	// The application is read from the database, never a cached copy.
	must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.app.ID, meta))
	if got, _ := w.Store.GetTenant(ctx, w.tenant.ID); got.SSOApplicationID != w.app.ID {
		t.Fatalf("SSOApplicationID = %q, want %q", got.SSOApplicationID, w.app.ID)
	}
	must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
	if got, _ := w.Store.GetTenant(ctx, w.tenant.ID); got.SSOApplicationID != "" {
		t.Fatalf("clearing left %q", got.SSOApplicationID)
	}
	if n := w.events("tenant.sso_application.changed"); n != 3 {
		t.Fatalf("%d tenant.sso_application.changed events, want 3", n)
	}
}

func isFieldError(err error, field string) bool {
	var de *domain.Error
	return errors.As(err, &de) && de.Kind == domain.KindInvalid && de.Details[field] != ""
}

// Changing, clearing or even re-setting the sign-in app ends every shared
// sign-in of the tenant first, then revokes the sessions opened from them.
// Other sessions are left alone.
func TestChangingTheSignInAppEndsSharedSignIns(t *testing.T) {
	for name, next := range map[string]func(w *ssoWorld) string{
		"change": func(w *ssoWorld) string { return w.app.ID },
		"clear":  func(*ssoWorld) string { return "" },
		"same":   func(w *ssoWorld) string { return w.signIn.ID },
	} {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			x, y := w.activeSSO(), w.activeSSO()
			linked, other := w.linkedLogin(x), w.linkedLogin(y)
			plain := w.login(w.user.Email)

			must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, next(w), meta))
			if got := w.st.takeCalls(); got != "set,end,revoke" {
				t.Fatalf("calls %q, want set,end,revoke", got)
			}
			if !w.ended(x) || !w.ended(y) || !w.revoked(linked.SessionID) || !w.revoked(other.SessionID) {
				t.Fatal("the shared sign-ins and their sessions are still open")
			}
			if w.revoked(plain.SessionID) {
				t.Fatal("an ordinary session was revoked")
			}
		})
	}
}

// If ending the shared sign-ins fails, the change reports it and nothing is
// revoked before they have ended.
func TestSignInAppChangeReportsAFailedEnd(t *testing.T) {
	w := newSSOWorld(t)
	w.st.failEnd = true
	if err := w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta); err == nil {
		t.Fatal("a failed end was not reported")
	}
	if got := w.st.takeCalls(); got != "set,end" {
		t.Fatalf("calls %q, want set,end", got)
	}
}

func TestSetApplicationSSO(t *testing.T) {
	w := newSSOWorld(t)
	tried := 0
	for i, uri := range []string{
		"http://b.example.com/cb", "com.example.app:/callback", "http://localhost:3000/cb",
		"HTTPS://b.example.com/cb", "https://user@b.example.com/cb", "https:///cb", "https:b.example.com/cb",
	} {
		app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr(fmt.Sprintf("m%d", i)),
			Type: ptr(domain.AppPublic), RedirectURIs: &[]string{ssoRedirect, uri}}, meta)
		if err != nil {
			continue // not even a valid redirect URI
		}
		tried++
		wantField(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, app.ID, true, meta), "redirect_uris")
		if got, _ := w.Store.GetApplication(ctx, w.tenant.ID, app.ID); got.SSOEnabled {
			t.Fatalf("SSO was turned on with redirect URI %q", uri)
		}
	}
	if tried < 5 {
		t.Fatalf("only %d of the redirect URIs could be registered", tried)
	}
	wantErr(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, "no-such-app", true, meta), domain.ErrNotFound)
	_, foreign, _ := w.newTenant("other")
	wantErr(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, foreign.ID, true, meta), domain.ErrNotFound)

	// Turning it off stops new sign-ins but ends nothing.
	x := w.activeSSO()
	tok := w.linkedLogin(x)
	must(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, false, meta))
	if got, _ := w.Store.GetApplication(ctx, w.tenant.ID, w.target.ID); got.SSOEnabled {
		t.Fatal("SSO is still on")
	}
	if w.ended(x) || w.revoked(tok.SessionID) || w.st.takeCalls() != "" {
		t.Fatal("turning SSO off ended something")
	}
	if n := w.events("application.sso.updated"); n != 2 {
		t.Fatalf("%d application.sso.updated events, want 2", n)
	}
}

// While SSO is on, an application cannot gain a redirect URI that is not https.
func TestSSOApplicationKeepsHTTPSRedirects(t *testing.T) {
	w := newSSOWorld(t)
	for _, uri := range []string{"http://b.example.com/cb", "com.example.app:/callback"} {
		_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.target.ID, service.ApplicationInput{RedirectURIs: &[]string{ssoRedirect, uri}}, meta)
		wantField(t, err, "redirect_uris")
	}
	_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.target.ID, service.ApplicationInput{RedirectURIs: &[]string{ssoRedirect, "https://c.example.com/cb"}}, meta)
	must(t, err)
	// Other changes still work, and an application without SSO keeps any URI.
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, w.target.ID, service.ApplicationInput{Name: ptr("b2")}, meta)
	must(t, err)
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{RedirectURIs: &[]string{"com.example.app:/callback"}}, meta)
	must(t, err)
}

// Disabling or deleting the tenant's sign-in app, or suspending the tenant,
// ends every shared sign-in of the tenant, then revokes their sessions.
func TestSignInAppOrTenantGoneEndsSharedSignIns(t *testing.T) {
	cases := map[string]struct {
		do    func(w *ssoWorld) error
		calls string
	}{
		"sign-in app disabled": {func(w *ssoWorld) error {
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.signIn.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			return err
		}, "update,end,revoke"},
		"sign-in app deleted": {func(w *ssoWorld) error {
			return w.Svc.DeleteApplication(ctx, w.tenant.ID, w.signIn.ID, meta)
		}, "end,delete,revoke"},
		"tenant suspended": {func(w *ssoWorld) error {
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, meta)
			return err
		}, "update,end,revoke"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			x := w.activeSSO()
			linked := w.linkedLogin(x)
			plain := w.login(w.user.Email)
			must(t, c.do(w))
			if got := w.st.takeCalls(); got != c.calls {
				t.Fatalf("calls %q, want %q", got, c.calls)
			}
			if got, err := w.Store.GetSSOSession(ctx, x.TenantID, x.ID); err == nil && got.EndedAt == nil {
				t.Fatal("the shared sign-in is still open")
			}
			if !w.revoked(linked.SessionID) || w.revoked(plain.SessionID) {
				t.Fatal("wrong sessions revoked")
			}
			if w.events("sso.ended") != 1 {
				t.Fatal("ending the shared sign-ins was not audited")
			}
		})
	}
}

// Disabling or deleting any other application, or other tenant changes, end
// nothing.
func TestOtherChangesKeepSharedSignIns(t *testing.T) {
	w := newSSOWorld(t)
	x := w.activeSSO()
	linked := w.linkedLogin(x)
	_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
	must(t, err)
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, w.signIn.ID, service.ApplicationInput{Name: ptr("renamed")}, meta)
	must(t, err)
	extra, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("extra")}, meta)
	must(t, err)
	must(t, w.Svc.DeleteApplication(ctx, w.tenant.ID, extra.ID, meta))
	_, err = w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Name: ptr("Acme")}, meta)
	must(t, err)
	if w.ended(x) || w.revoked(linked.SessionID) {
		t.Fatal("an unrelated change ended the shared sign-in")
	}
	if got := w.st.takeCalls(); strings.Contains(got, "end") || strings.Contains(got, "revoke") {
		t.Fatalf("calls %q", got)
	}
}

func TestSSOLifetimeOptions(t *testing.T) {
	for _, o := range []service.Options{
		{SSOTTL: time.Hour, SSOIdleTTL: 2 * time.Hour},
		{SSOTTL: 30 * time.Minute}, // the default idle limit is shortened to fit
	} {
		o.Issuer = "https://id.test"
		_, err := service.New(memory.New(), testutil.KeyRing(t), nil, o, testutil.Logger())
		if (err != nil) != (o.SSOIdleTTL > o.SSOTTL) {
			t.Errorf("%v / %v: got error %v", o.SSOTTL, o.SSOIdleTTL, err)
		}
	}
}
