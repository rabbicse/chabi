// The pausing store of the suite. Single sign-on is not ready to use and has
// not been independently reviewed.
package ssotest

import (
	"context"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Step names a point in a store call where a hook can run, as another request
// running at that moment would.
type Step string

// The steps. A "before" step runs before the call reaches the store, an
// "after" step after the store has answered without an error.
const (
	BeforeLookup        Step = "before-lookup"         // GetSSOSessionByHash, before reading
	BeforeCreateSSO     Step = "before-create-sso"     // CreateSSOSession, before storing
	AfterCreateSSO      Step = "after-create-sso"      // CreateSSOSession, after storing
	BeforeRenew         Step = "before-renew"          // RenewSSOSession, before storing
	AfterRenew          Step = "after-renew"           // RenewSSOSession, after storing
	AfterTouch          Step = "after-touch"           // TouchSSOSession, after storing
	BeforeCreateSession Step = "before-create-session" // CreateSession of a session opened from a shared sign-in, before storing
	AfterCreateSession  Step = "after-create-session"  // CreateSession of a session opened from a shared sign-in, after storing
	BeforeCode          Step = "before-code"           // CreateAuthorizationCode, before storing
	BeforeCheck         Step = "before-check"          // CheckSSOSession, before reading
	BeforeEnd           Step = "before-end"            // EndSSOSessions, before storing
	AfterEnd            Step = "after-end"             // EndSSOSessions, after storing
	BeforeTokens        Step = "before-tokens"         // CreateRefreshToken, before storing
)

// Steps wraps a store so that a test can run something at a named step of a
// request, or make one store call fail once. It changes nothing else: every
// call reaches the store it wraps.
//
// A hook runs in the goroutine of the request that reached the step, between
// two store calls: before Steps hands the call to the store, or after the
// store has returned. So the store holds no connection, transaction or lock
// for that request while the hook runs, and the hook may use the store
// freely. Steps holds its own mutex only around its maps, never around a
// call to the store or to a hook.
type Steps struct {
	store.Store
	mu      sync.Mutex
	hooks   map[Step]func()
	fail    map[string]bool
	started []string
	// lookupGate, if set, runs after every GetSSOSessionByHash has read, in
	// the goroutine of the request that read (see gateLookups).
	lookupGate func()
	// gates run every time a request reaches their step (see gateStep).
	gates map[Step]func(context.Context)
	// loseRenewal is set if the answer of the next renewal must get lost (see
	// LoseAnswerOnce).
	loseRenewal bool
}

// NewSteps wraps st.
func NewSteps(st store.Store) *Steps {
	return &Steps{Store: st, hooks: map[Step]func(){}, fail: map[string]bool{}, gates: map[Step]func(context.Context){}}
}

// At arranges for fn to run once, the next time a request reaches step. It
// replaces a hook already set for that step.
func (s *Steps) At(step Step, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks[step] = fn
}

// gateLookups arranges for fn to run after every GetSSOSessionByHash has
// read, whatever it answered, until gateLookups(nil). Unlike a hook it is
// not removed when it runs: it can hold several requests that have all read
// the same record until the last of them has. Like a hook, it runs after the
// store has returned, so the store holds nothing for the request meanwhile.
func (s *Steps) gateLookups(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookupGate = fn
}

// gateStep arranges for fn to run every time a request reaches step, until
// gateStep(step, nil). Unlike a hook it is not removed when it runs, so it
// can count the requests that reach the step, or hold one until others have
// got far enough. Several requests can run it at once. fn is given the
// context of the store call, so that it can tell whose call it is.
func (s *Steps) gateStep(step Step, fn func(context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gates[step] = fn
}

// run runs the gate for step, if any, and then the hook, if any. It removes
// the hook first, so that a hook that makes the same call does not run itself
// again.
func (s *Steps) run(ctx context.Context, step Step) {
	s.mu.Lock()
	gate, fn := s.gates[step], s.hooks[step]
	delete(s.hooks, step)
	s.mu.Unlock()
	if gate != nil {
		gate(ctx)
	}
	if fn != nil {
		fn()
	}
}

// canFail lists the store calls that FailOnce accepts.
var canFail = map[string]bool{
	"CheckSSOSession": true, "GetTenant": true, "GetApplication": true, "GetUser": true, "GetMFA": true,
	"CreateSession": true, "CreateAuthorizationCode": true, "EndSSOSessions": true,
	"RenewSSOSession": true,
}

// FailOnce makes the next call of each named store call return
// context.DeadlineExceeded without reaching the store, as a timeout would.
// The names are CheckSSOSession, GetTenant, GetApplication, GetUser, GetMFA,
// CreateSession, CreateAuthorizationCode, EndSSOSessions and RenewSSOSession;
// any other name panics.
func (s *Steps) FailOnce(calls ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range calls {
		if !canFail[c] {
			panic("ssotest: FailOnce cannot fail " + c)
		}
		s.fail[c] = true
	}
}

// LoseAnswerOnce makes the next RenewSSOSession reach the store and then, if
// the store did it, return context.DeadlineExceeded: the change is stored, but
// the caller cannot know.
func (s *Steps) LoseAnswerOnce() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loseRenewal = true
}

// losing reports whether the renewal's answer must be lost now, and forgets it.
func (s *Steps) losing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.loseRenewal
	s.loseRenewal = false
	return l
}

// failing reports whether the call must fail now, and forgets it.
func (s *Steps) failing(call string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fail[call]
	delete(s.fail, call)
	return f
}

// Started returns the IDs of the shared sign-ins that CreateSSOSession has
// stored, oldest first.
func (s *Steps) Started() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.started...)
}

func (s *Steps) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	if s.failing("GetTenant") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetTenant(ctx, id)
}

func (s *Steps) GetApplication(ctx context.Context, tenantID, id string) (*domain.Application, error) {
	if s.failing("GetApplication") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetApplication(ctx, tenantID, id)
}

func (s *Steps) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if s.failing("GetUser") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetUser(ctx, tenantID, id)
}

func (s *Steps) GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	if s.failing("GetMFA") {
		return nil, context.DeadlineExceeded
	}
	return s.Store.GetMFA(ctx, tenantID, userID)
}

// CreateSession has steps only for a session opened from a shared sign-in;
// an ordinary sign-in passes through.
func (s *Steps) CreateSession(ctx context.Context, x *domain.Session) error {
	linked := x.SSOSessionID != ""
	if linked {
		s.run(ctx, BeforeCreateSession)
	}
	if s.failing("CreateSession") {
		return context.DeadlineExceeded
	}
	if err := s.Store.CreateSession(ctx, x); err != nil {
		return err
	}
	if linked {
		s.run(ctx, AfterCreateSession)
	}
	return nil
}

func (s *Steps) GetSSOSessionByHash(ctx context.Context, tenantID, tokenHash string) (*domain.SSOSession, error) {
	s.run(ctx, BeforeLookup)
	s.mu.Lock()
	gate := s.lookupGate
	s.mu.Unlock()
	x, err := s.Store.GetSSOSessionByHash(ctx, tenantID, tokenHash)
	if gate != nil {
		gate()
	}
	return x, err
}

func (s *Steps) CreateSSOSession(ctx context.Context, x *domain.SSOSession) error {
	s.run(ctx, BeforeCreateSSO)
	if err := s.Store.CreateSSOSession(ctx, x); err != nil {
		return err
	}
	s.mu.Lock()
	s.started = append(s.started, x.ID)
	s.mu.Unlock()
	s.run(ctx, AfterCreateSSO)
	return nil
}

func (s *Steps) RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error {
	s.run(ctx, BeforeRenew)
	if s.failing("RenewSSOSession") {
		return context.DeadlineExceeded
	}
	if err := s.Store.RenewSSOSession(ctx, x, oldTokenHash); err != nil {
		return err
	}
	s.run(ctx, AfterRenew)
	if s.losing() {
		return context.DeadlineExceeded
	}
	return nil
}

func (s *Steps) TouchSSOSession(ctx context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error {
	if err := s.Store.TouchSSOSession(ctx, tenantID, id, tokenHash, lastUsed); err != nil {
		return err
	}
	s.run(ctx, AfterTouch)
	return nil
}

func (s *Steps) CheckSSOSession(ctx context.Context, tenantID, userID, id string) error {
	s.run(ctx, BeforeCheck)
	if s.failing("CheckSSOSession") {
		return context.DeadlineExceeded
	}
	return s.Store.CheckSSOSession(ctx, tenantID, userID, id)
}

func (s *Steps) EndSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	s.run(ctx, BeforeEnd)
	if s.failing("EndSSOSessions") {
		return 0, context.DeadlineExceeded
	}
	n, err := s.Store.EndSSOSessions(ctx, tenantID, f, at)
	if err != nil {
		return n, err
	}
	s.run(ctx, AfterEnd)
	return n, nil
}

func (s *Steps) CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error {
	s.run(ctx, BeforeCode)
	if s.failing("CreateAuthorizationCode") {
		return context.DeadlineExceeded
	}
	return s.Store.CreateAuthorizationCode(ctx, c)
}

func (s *Steps) CreateRefreshToken(ctx context.Context, t *domain.RefreshToken) error {
	s.run(ctx, BeforeTokens)
	return s.Store.CreateRefreshToken(ctx, t)
}
