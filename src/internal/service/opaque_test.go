package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

var (
	opaqueKey = bytes.Repeat([]byte{9}, 32)
	ke1       = []byte("ke1:client hello")
	// wrongKE3 is well formed but proves nothing.
	wrongKE3    = bytes.Repeat([]byte{1}, sha256.Size)
	errBadInput = domain.E(domain.KindInvalid, "invalid_input", "")
)

// stubPake stands in for the OPAQUE protocol. The proof for a record is
// sha256(record ‖ ke1), which StartLogin returns as the client MAC, and the
// fake record for fakeID is sha256(fakeID), so a test can make the right
// proof for any record, fake ones included.
type stubPake struct {
	mu      sync.Mutex
	credIDs []string // credential IDs given to StartLogin
	fakeIDs []string // fake IDs given to StartFakeLogin
}

func proof(record, ke1 []byte) []byte {
	h := sha256.New()
	h.Write(record)
	h.Write(ke1)
	return h.Sum(nil)
}

func fakeRecord(fakeID string) []byte {
	sum := sha256.Sum256([]byte(fakeID))
	return sum[:]
}

func (p *stubPake) RegistrationResponse(_, _ []byte) ([]byte, error) {
	return nil, errors.New("not used")
}

func (p *stubPake) CheckRecord([]byte) ([]byte, error) { return nil, errors.New("not used") }

func (p *stubPake) StartLogin(credentialID, record, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	p.mu.Lock()
	p.credIDs = append(p.credIDs, string(credentialID))
	p.mu.Unlock()
	return append([]byte("ke2:"), record...), proof(record, ke1), nil
}

func (p *stubPake) StartFakeLogin(fakeID, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	p.mu.Lock()
	p.fakeIDs = append(p.fakeIDs, string(fakeID))
	p.mu.Unlock()
	record := fakeRecord(string(fakeID))
	return append([]byte("ke2:"), record...), proof(record, ke1), nil
}

func (p *stubPake) FinishLogin(ke3, clientMAC []byte) error {
	if len(ke3) != sha256.Size {
		return pake.ErrBadMessage
	}
	if subtle.ConstantTimeCompare(ke3, clientMAC) != 1 {
		return pake.ErrAuthentication
	}
	return nil
}

func (p *stubPake) seen() (credIDs, fakeIDs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.credIDs), slices.Clone(p.fakeIDs)
}

// countingStore records the store calls that matter to a sign-in.
type countingStore struct {
	store.Store
	mu    sync.Mutex
	calls []string
	// beforeCreateLogin, if set, may change a login before it is stored.
	beforeCreateLogin func(*domain.OPAQUELogin)
}

func (c *countingStore) note(name string) {
	c.mu.Lock()
	c.calls = append(c.calls, name)
	c.mu.Unlock()
}

func (c *countingStore) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.calls
	c.calls = nil
	return calls
}

func (c *countingStore) GetUserByEmail(ctx context.Context, tenantID, email string) (*domain.User, error) {
	c.note("GetUserByEmail")
	return c.Store.GetUserByEmail(ctx, tenantID, email)
}

func (c *countingStore) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	c.note("GetUser")
	return c.Store.GetUser(ctx, tenantID, id)
}

func (c *countingStore) GetOPAQUERecord(ctx context.Context, tenantID, userID string) (*domain.OPAQUERecord, error) {
	c.note("GetOPAQUERecord")
	return c.Store.GetOPAQUERecord(ctx, tenantID, userID)
}

func (c *countingStore) CreateOPAQUELogin(ctx context.Context, l *domain.OPAQUELogin) error {
	c.note("CreateOPAQUELogin")
	if c.beforeCreateLogin != nil {
		c.beforeCreateLogin(l)
	}
	return c.Store.CreateOPAQUELogin(ctx, l)
}

func (c *countingStore) ConsumeOPAQUELogin(ctx context.Context, id string, at time.Time) (*domain.OPAQUELogin, error) {
	c.note("ConsumeOPAQUELogin")
	return c.Store.ConsumeOPAQUELogin(ctx, id, at)
}

func (c *countingStore) GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	c.note("GetMFA")
	return c.Store.GetMFA(ctx, tenantID, userID)
}

func (c *countingStore) AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error {
	c.note("AppendAuditEvent")
	return c.Store.AppendAuditEvent(ctx, e)
}

func (c *countingStore) IncrementFailedLogins(ctx context.Context, tenantID, userID string) (int, error) {
	c.note("IncrementFailedLogins")
	return c.Store.IncrementFailedLogins(ctx, tenantID, userID)
}

type opaqueWorld struct {
	*world
	pake *stubPake
	st   *countingStore
}

func newOPAQUEWorld(t *testing.T, mods ...func(*service.Options)) *opaqueWorld {
	t.Helper()
	p, st := &stubPake{}, &countingStore{Store: memory.New()}
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		for _, mod := range mods {
			mod(o)
		}
		o.OPAQUE, o.OPAQUEKey = p, opaqueKey
	})
	w := &opaqueWorld{world: &world{Env: env, t: t}, pake: p, st: st}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w
}

// registerOPAQUE gives the user a new record, as registration does.
func (w *opaqueWorld) registerOPAQUE(u *domain.User) *domain.OPAQUERecord {
	w.t.Helper()
	now := w.Clock.Now()
	rec := &domain.OPAQUERecord{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Suite: pake.Suite,
		Record: security.RandomBytes(32), CreatedAt: now}
	must(w.t, w.Store.SetOPAQUERecord(ctx, rec, now))
	return rec
}

// registered is a user who has signed up and then registered a record.
func (w *opaqueWorld) registered(email string) (*domain.User, *domain.OPAQUERecord) {
	w.t.Helper()
	u := w.register(email)
	return u, w.registerOPAQUE(u)
}

func (w *opaqueWorld) start(email string) *service.OPAQUEStart {
	w.t.Helper()
	st, err := w.Svc.OPAQUELoginStart(ctx, w.app, email, ke1, meta)
	must(w.t, err)
	return st
}

func (w *opaqueWorld) finish(st *service.OPAQUEStart, ke3 []byte) (*service.Tokens, *domain.User, error) {
	return w.Svc.OPAQUELoginFinish(ctx, w.app, st.LoginID, ke3, meta)
}

// signIn signs in with the right proof for rec.
func (w *opaqueWorld) signIn(email string, rec *domain.OPAQUERecord) *service.Tokens {
	w.t.Helper()
	tok, _, err := w.finish(w.start(email), proof(rec.Record, ke1))
	must(w.t, err)
	return tok
}

func (w *opaqueWorld) user(id string) *domain.User {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, id)
	must(w.t, err)
	return u
}

// An unknown email and a user without a record get answers that look like a
// registered user's, at the same store calls, and can never sign in.
func TestOPAQUEUnknownUsersLookRegistered(t *testing.T) {
	w := newOPAQUEWorld(t)
	ada, _ := w.registered("ada@example.com")
	bob := w.register("bob@example.com")
	emails := []string{"ada@example.com", "bob@example.com", "nobody@example.com"}
	actors := []string{ada.ID, bob.ID, ""}
	starts, calls := make([]*service.OPAQUEStart, len(emails)), make([][]string, len(emails))
	for i, email := range emails {
		w.st.take()
		starts[i], calls[i] = w.start(email), w.st.take()
	}
	counted := []string{"GetUserByEmail", "GetOPAQUERecord", "IncrementFailedLogins", "CreateOPAQUELogin"}
	// As at password sign-in, an email without an account has no count of
	// attempts to add to; everything else is the same.
	uncounted := []string{"GetUserByEmail", "GetOPAQUERecord", "CreateOPAQUELogin"}
	for i, email := range emails {
		st, want := starts[i], counted
		if i == 2 {
			want = uncounted
		}
		if len(st.LoginID) != len(starts[0].LoginID) || len(st.KE2) != len(starts[0].KE2) || st.ExpiresIn != 120 {
			t.Fatalf("%s: start %+v does not look like a registered user's %+v", email, st, starts[0])
		}
		if !slices.Equal(calls[i], want) {
			t.Fatalf("%s: store calls at start %v, want %v", email, calls[i], want)
		}
	}
	if _, fakeIDs := w.pake.seen(); !slices.Equal(fakeIDs, []string{w.tenant.ID + ":bob@example.com", w.tenant.ID + ":nobody@example.com"}) {
		t.Fatalf("fake IDs %v", fakeIDs)
	}

	// A wrong proof costs the same for everyone.
	for i, email := range emails {
		w.st.take()
		_, _, err := w.finish(starts[i], wrongKE3)
		wantErr(t, err, domain.ErrInvalidCredentials)
		if got := w.st.take(); !slices.Equal(got, []string{"ConsumeOPAQUELogin", "AppendAuditEvent"}) {
			t.Fatalf("%s: store calls at a wrong finish %v", email, got)
		}
		// The failure is the user's, as at password sign-in, record or not.
		events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.login.failed"}, store.Page{Limit: 100})
		must(t, err)
		if len(events) != i+1 || !slices.ContainsFunc(events, func(e *domain.AuditEvent) bool {
			return e.ActorID == actors[i] && e.TargetID == actors[i] && e.Metadata["reason"] == "bad_password"
		}) {
			t.Fatalf("%s: the failure is not audited against the user", email)
		}
	}
	// Even the right proof for a fake record is refused.
	for _, email := range emails[1:] {
		_, _, err := w.finish(w.start(email), proof(fakeRecord(w.tenant.ID+":"+email), ke1))
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	if w.events("user.login.succeeded") != 0 || w.events("user.login.failed") != 5 {
		t.Fatal("every failed finish must be audited, and nothing else")
	}
}

// The same unknown email gets the same fake record every time, as a real
// account keeps its record. Input that is not an email has a namespace of
// its own, so it can never name a record.
func TestOPAQUEFakeIDIsStable(t *testing.T) {
	w := newOPAQUEWorld(t)
	a, b := w.start("nobody@example.com"), w.start("  NOBODY@example.com ")
	w.start("not an email")
	_, fakeIDs := w.pake.seen()
	want := []string{w.tenant.ID + ":nobody@example.com", w.tenant.ID + ":nobody@example.com", w.tenant.ID + ":raw:not an email"}
	if !slices.Equal(fakeIDs, want) || !bytes.Equal(a.KE2, b.KE2) || a.LoginID == b.LoginID {
		t.Fatalf("fake IDs %v, want %v", fakeIDs, want)
	}
}

func TestOPAQUELogin(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	st := w.start("Ada@Example.com")
	if credIDs, _ := w.pake.seen(); !slices.Equal(credIDs, []string{w.tenant.ID + ":" + rec.ID}) {
		t.Fatalf("credential IDs %v, want tenant:record", credIDs)
	}
	if !bytes.Equal(st.KE2, append([]byte("ke2:"), rec.Record...)) || st.ExpiresIn != int(service.OPAQUELoginTTL.Seconds()) {
		t.Fatalf("unexpected start %+v", st)
	}

	tok, got, err := w.finish(st, proof(rec.Record, ke1))
	must(t, err)
	if got.ID != u.ID || got.LastLoginAt == nil || tok.RefreshToken == "" || w.claims(tok.AccessToken).Subject != u.ID {
		t.Fatalf("unexpected sign-in %+v %+v", tok, got)
	}
	if w.events("user.login.succeeded") != 1 || w.events("user.login.failed") != 0 {
		t.Fatal("the sign-in was not audited")
	}

	// Only the hash of the login_id is stored, with the expected MAC sealed.
	st = w.start("ada@example.com")
	if _, err := w.Store.ConsumeOPAQUELogin(ctx, st.LoginID, w.Clock.Now()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("the login_id is stored in plaintext")
	}
	l, err := w.Store.ConsumeOPAQUELogin(ctx, security.HashToken(st.LoginID), w.Clock.Now())
	must(t, err)
	mac := proof(rec.Record, ke1)
	if l.UserID != u.ID || l.RecordID != rec.ID || l.ApplicationID != w.app.ID || l.TenantID != w.tenant.ID ||
		!l.ExpiresAt.Equal(w.Clock.Now().Add(2*time.Minute)) || strings.Contains(l.State, base64.RawURLEncoding.EncodeToString(mac)) ||
		strings.Contains(l.State, base64.StdEncoding.EncodeToString(mac)) {
		t.Fatalf("unexpected login row %+v", l)
	}

	// Nothing of the protocol reaches the audit trail.
	events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 100})
	must(t, err)
	for _, e := range events {
		for _, v := range e.Metadata {
			if strings.Contains(v, st.LoginID) || strings.Contains(v, l.ID) || strings.Contains(v, l.State) {
				t.Fatalf("audit event %s holds protocol material", e.Type)
			}
		}
	}
}

// A wrong proof, or a malformed one, is invalid_credentials and audited. It
// is not counted again: its start was.
func TestOPAQUEWrongProof(t *testing.T) {
	w := newOPAQUEWorld(t) // MaxFailedLogins is 3
	u, _ := w.registered("ada@example.com")
	for _, ke3 := range [][]byte{wrongKE3, []byte("garbage")} {
		_, _, err := w.finish(w.start(u.Email), ke3)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	if got := w.user(u.ID).FailedLogins; got != 2 || w.events("user.login.failed") != 2 {
		t.Fatalf("two starts and two wrong proofs: count %d, %d failures audited", got, w.events("user.login.failed"))
	}
}

// ke2 alone lets a client test a password, so starts are what count, for a
// user with a record or without one alike.
func TestOPAQUEStartsLock(t *testing.T) {
	w := newOPAQUEWorld(t) // MaxFailedLogins is 3
	ada, _ := w.registered("ada@example.com")
	bob := w.register("bob@example.com")
	for _, u := range []*domain.User{ada, bob} {
		for i := 1; i <= 3; i++ {
			w.start(u.Email) // never finished
			if got := w.user(u.ID).FailedLogins; got != i {
				t.Fatalf("%s: after %d starts the count is %d", u.Email, i, got)
			}
		}
		if w.user(u.ID).LockedUntil == nil {
			t.Fatalf("%s: three starts must lock the user", u.Email)
		}
		w.st.take()
		_, err := w.Svc.OPAQUELoginStart(ctx, w.app, u.Email, ke1, meta)
		wantErr(t, err, domain.ErrAccountLocked)
		if slices.Contains(w.st.take(), "CreateOPAQUELogin") || w.user(u.ID).FailedLogins != 3 {
			t.Fatalf("%s: a locked start stored a login or changed the count", u.Email)
		}
	}
	// A start is not yet a failure; only the two refused starts are.
	if w.events("user.locked") != 2 || w.events("user.login.failed") != 2 {
		t.Fatal("unexpected audit trail")
	}
	// An email without an account has nothing to lock, as at password sign-in.
	for range 5 {
		w.start("nobody@example.com")
	}
}

// A locked user gets no ke2, whatever they send, and the count stays
// (Review Focus 4).
func TestOPAQUELockedUserCannotStart(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	for range 3 {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "not the password", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	before := w.user(u.ID)
	w.st.take()
	st, err := w.Svc.OPAQUELoginStart(ctx, w.app, u.Email, ke1, meta)
	wantErr(t, err, domain.ErrAccountLocked)
	calls := w.st.take()
	if credIDs, _ := w.pake.seen(); st != nil || len(credIDs) != 0 || slices.Contains(calls, "CreateOPAQUELogin") ||
		slices.Contains(calls, "IncrementFailedLogins") || w.user(u.ID).FailedLogins != before.FailedLogins {
		t.Fatalf("a locked start went ahead: %v", calls)
	}
	w.Clock.Advance(10 * time.Minute)
	w.signIn(u.Email, rec)
}

// The start that reaches the limit locks the next start, not its own finish.
func TestOPAQUELimitReachingStartCanFinish(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	w.start(u.Email)
	w.start(u.Email)
	st := w.start(u.Email)
	if w.user(u.ID).LockedUntil == nil {
		t.Fatal("the third start must lock the user")
	}
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	must(t, err)
	if after := w.user(u.ID); after.FailedLogins != 0 || after.LockedUntil != nil {
		t.Fatal("a sign-in must unlock the user")
	}
}

func TestOPAQUESignInClearsCount(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	st := w.start(u.Email)
	if w.user(u.ID).FailedLogins != 1 {
		t.Fatal("the start was not counted")
	}
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	must(t, err)
	if after := w.user(u.ID); after.FailedLogins != 0 || after.LastLoginAt == nil {
		t.Fatal("the sign-in did not clear the count of its start")
	}
}

// A malformed ke1 is the client's fault for every user, and nothing is stored.
func TestOPAQUEMalformedKE1(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.registered("ada@example.com")
	w.st.take()
	for _, email := range []string{"ada@example.com", "nobody@example.com"} {
		st, err := w.Svc.OPAQUELoginStart(ctx, w.app, email, []byte("garbage"), meta)
		wantErr(t, err, errBadInput)
		if st != nil {
			t.Fatal("a refused start returned a login")
		}
	}
	if calls := w.st.take(); slices.Contains(calls, "CreateOPAQUELogin") || slices.Contains(calls, "IncrementFailedLogins") {
		t.Fatalf("a refused start stored a login or was counted: %v", calls)
	}
}

// The sealed state opens only for the login it was stored with.
func TestOPAQUEStateIsBoundToItsLogin(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	first := ""
	w.st.beforeCreateLogin = func(l *domain.OPAQUELogin) {
		if first == "" {
			first = l.State
		} else {
			l.State = first
		}
	}
	a, b := w.start(u.Email), w.start(u.Email)
	w.st.beforeCreateLogin = nil
	// b's row holds a's state, which expects this very proof.
	_, _, err := w.finish(b, proof(rec.Record, ke1))
	var de *domain.Error
	if err == nil || (errors.As(err, &de) && !errors.Is(err, domain.ErrInvalidCredentials)) {
		t.Fatalf("state moved to another login was accepted: %v", err)
	}
	_, _, err = w.finish(a, proof(rec.Record, ke1))
	must(t, err)
}

// A registered user changes their password with a recent sign-in instead of
// the current password. That retires the record.
func TestOPAQUEChangePassword(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	const next = "a brand new passphrase"
	old := w.principal(w.signIn(u.Email, rec))
	w.Clock.Advance(service.RecentSignIn)
	wantErr(t, w.Svc.ChangePassword(ctx, old, password, next, meta), domain.ErrRecentSignInRequired)

	p := w.principal(w.signIn(u.Email, rec))
	must(t, w.Svc.ChangePassword(ctx, p, "not the current password", next, meta))
	st := w.start(u.Email)
	if _, fakeIDs := w.pake.seen(); !slices.Equal(fakeIDs, []string{w.tenant.ID + ":" + u.Email}) {
		t.Fatalf("the record was not retired: %v", fakeIDs)
	}
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, next, meta)
	must(t, err)
}

func TestOPAQUELoginIDWorksOnce(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	st := w.start(u.Email)
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	must(t, err)
	_, _, err = w.finish(st, proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, _, err = w.Svc.OPAQUELoginFinish(ctx, w.app, "chl_made-up", proof(rec.Record, ke1), meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
}

func TestOPAQUELoginExpires(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	early, late := w.start(u.Email), w.start(u.Email)
	w.Clock.Advance(2*time.Minute - time.Second)
	_, _, err := w.finish(early, proof(rec.Record, ke1))
	must(t, err)
	w.Clock.Advance(time.Second)
	_, _, err = w.finish(late, proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
}

func TestOPAQUELoginIsBoundToTheApplication(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	_, _, err = w.Svc.OPAQUELoginFinish(ctx, other, w.start(u.Email).LoginID, proof(rec.Record, ke1), meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	if w.events("user.login.succeeded") != 0 {
		t.Fatal("another application signed the user in")
	}
}

// For a user with MFA, the proof only gets an mfa_token, as a password does.
func TestOPAQUEThenMFA(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA)
	w := &mfaWorld{world: ow.world}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()
	rec := ow.registerOPAQUE(w.user)

	before := w.sessions()
	tok, u, err := ow.finish(ow.start(w.user.Email), proof(rec.Record, ke1))
	token := challengeFrom(t, tok == nil && u == nil, err)
	if w.sessions() != before {
		t.Fatal("the proof alone opened a session")
	}
	tok, u, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	must(t, err)
	if u.ID != w.user.ID || tok.RefreshToken == "" || w.sessions() != before+1 {
		t.Fatal("the code must complete the sign-in")
	}
}

// A sign-in started with one record cannot finish after the user registered
// another.
func TestOPAQUEReRegisterBetweenSteps(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	st := w.start(u.Email)
	next := w.registerOPAQUE(u)
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
	w.signIn(u.Email, next)
}

// Status is only revealed to whoever gives the right proof.
func TestOPAQUEDisabledUser(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
	must(t, err)
	_, _, err = w.finish(w.start(u.Email), wrongKE3)
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, _, err = w.finish(w.start(u.Email), proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrAccountDisabled)
}

// The credential is the record, not the email, so a new email keeps it
// (Review Focus 1).
func TestOPAQUEEmailChange(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	changed := w.user(u.ID)
	changed.Email = "ada@new.example"
	must(t, w.Store.UpdateUser(ctx, changed))

	w.signIn("ada@new.example", rec)
	_, _, err := w.finish(w.start("ada@example.com"), proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
}

// A password set another way retires the record: OPAQUE sign-in treats the
// user as having none, and the password works (Review Focus 2).
func TestOPAQUEPasswordResetRetiresRecord(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	const next = "a brand new passphrase"
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), next, meta))

	st := w.start(u.Email)
	if credIDs, fakeIDs := w.pake.seen(); len(credIDs) != 0 || !slices.Equal(fakeIDs, []string{w.tenant.ID + ":" + u.Email}) {
		t.Fatalf("a retired record was used: %v %v", credIDs, fakeIDs)
	}
	_, _, err := w.finish(st, proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, next, meta)
	must(t, err)
}

// After registering, no password signs the user in, and trying counts.
func TestOPAQUEBlocksPasswordSignIn(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	for i, pw := range []string{password, rec.PasswordHash()} {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, pw, meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
		if got := w.user(u.ID).FailedLogins; got != i+1 {
			t.Fatalf("a password for a registered user was not counted: %d", got)
		}
	}
}

// A registered user has no password to give, so changes that ask for one
// need a sign-in within the last five minutes instead.
func TestOPAQUERecentSignIn(t *testing.T) {
	w := newOPAQUEWorld(t, withMFA)
	u, rec := w.registered("ada@example.com")

	old := w.principal(w.signIn(u.Email, rec))
	w.Clock.Advance(service.RecentSignIn)
	_, err := w.Svc.BeginTOTP(ctx, old, "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	// Refreshing the tokens is not signing in again.
	tok := w.signIn(u.Email, rec)
	w.Clock.Advance(4 * time.Minute)
	refreshed, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)
	w.Clock.Advance(time.Minute)
	_, err = w.Svc.BeginTOTP(ctx, w.principal(refreshed), "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	// A caller without a session, or with another user's, has not signed in.
	other, otherRec := w.registered("bob@example.com")
	otherSession := w.principal(w.signIn(other.Email, otherRec)).SessionID
	for _, p := range []*service.Principal{{UserID: u.ID, TenantID: u.TenantID},
		{UserID: u.ID, TenantID: u.TenantID, SessionID: otherSession}} {
		_, err = w.Svc.BeginTOTP(ctx, p, "", meta)
		wantErr(t, err, domain.ErrRecentSignInRequired)
	}

	fresh := w.principal(w.signIn(u.Email, rec))
	w.Clock.Advance(service.RecentSignIn - time.Second)
	setup, err := w.Svc.BeginTOTP(ctx, fresh, "", meta)
	must(t, err)
	if setup.Secret == "" || w.user(u.ID).FailedLogins != 0 {
		t.Fatal("a recent sign-in must be enough, and the empty password must not count")
	}
}

func TestOPAQUEAuthorize(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, AllowedOrigins: &[]string{"https://app.example.com"}}, meta)
	must(t, err)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb", State: "s",
		Scope: "openid", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}

	// A sign-in started for another application does not work here.
	_, err = w.Svc.AuthorizeWithOPAQUE(ctx, req, w.start(u.Email).LoginID, proof(rec.Record, ke1), "", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)

	st, err := w.Svc.OPAQUELoginStart(ctx, app, u.Email, ke1, meta)
	must(t, err)
	res, err := w.Svc.AuthorizeWithOPAQUE(ctx, req, st.LoginID, proof(rec.Record, ke1), "https://app.example.com", meta)
	must(t, err)
	tok, scope, err := w.Svc.ExchangeCode(ctx, app, res.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	if tok.IDToken == "" || scope != "openid" || res.State != "s" {
		t.Fatalf("unexpected result %+v %q", tok, scope)
	}
}

func TestOPAQUEOff(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	_, err := w.Svc.OPAQUELoginStart(ctx, w.app, "ada@example.com", ke1, meta)
	wantErr(t, err, domain.ErrNotFound)
	_, _, err = w.Svc.OPAQUELoginFinish(ctx, w.app, "chl_x", wrongKE3, meta)
	wantErr(t, err, domain.ErrNotFound)
	// Before the request is even looked at.
	_, err = w.Svc.AuthorizeWithOPAQUE(ctx, service.AuthorizeRequest{}, "chl_x", wrongKE3, "", meta)
	wantErr(t, err, domain.ErrNotFound)
}
