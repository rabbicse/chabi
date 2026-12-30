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
// proof for any record, fake ones included. ke2 starts with an OPRF
// evaluation that, as in OPAQUE, depends on the credential ID alone (for a
// fixed ke1): see oprfPart.
type stubPake struct {
	mu      sync.Mutex
	credIDs []string // credential IDs given to StartLogin
	fakeIDs []string // fake IDs given to StartFakeLogin
	regIDs  []string // credential IDs given to RegistrationResponse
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

// evaluation is the stub's OPRF evaluation for a credential ID.
func evaluation(credentialID []byte) []byte {
	sum := sha256.Sum256(append([]byte("oprf:"), credentialID...))
	return sum[:]
}

// stubKE2 is the stub's ke2: the OPRF evaluation, then the record.
func stubKE2(credentialID, record []byte) []byte {
	return slices.Concat([]byte("ke2:"), evaluation(credentialID), record)
}

// oprfPart is the part of a stub ke2 that depends on the server's OPRF key
// for the credential: what a prober with a fixed ke1 can compare.
func oprfPart(ke2 []byte) []byte { return ke2[len("ke2:") : len("ke2:")+sha256.Size] }

// RegistrationResponse answers "reg1:…" with "reg2:", the credential ID, '#'
// and a random part, which stands for what makes each registration's record
// new in OPAQUE (the envelope nonce). A client that follows the protocol
// uploads "rec:" and the rest (upload), which CheckRecord stores as
// "stored:" and the same, and only a sign-in for that very credential ID
// accepts its proof, as with OPAQUE, where the credential ID goes into the
// keys.
func (p *stubPake) RegistrationResponse(credentialID, request []byte) ([]byte, error) {
	if !bytes.HasPrefix(request, []byte("reg1:")) {
		return nil, pake.ErrBadMessage
	}
	p.mu.Lock()
	p.regIDs = append(p.regIDs, string(credentialID))
	p.mu.Unlock()
	return slices.Concat([]byte("reg2:"), credentialID, []byte("#"+security.NewID())), nil
}

func (p *stubPake) CheckRecord(upload []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(upload, []byte("rec:"))
	if !ok || len(rest) == 0 {
		return nil, pake.ErrBadMessage
	}
	return append([]byte("stored:"), rest...), nil
}

func (p *stubPake) StartLogin(credentialID, record, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	p.mu.Lock()
	p.credIDs = append(p.credIDs, string(credentialID))
	p.mu.Unlock()
	mac := proof(record, ke1)
	if rest, ok := bytes.CutPrefix(record, []byte("stored:")); ok && !bytes.Equal(bytes.Split(rest, []byte("#"))[0], credentialID) {
		mac = proof([]byte("another credential"), ke1)
	}
	return stubKE2(credentialID, record), mac, nil
}

func (p *stubPake) StartFakeLogin(fakeID, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	p.mu.Lock()
	p.fakeIDs = append(p.fakeIDs, string(fakeID))
	p.mu.Unlock()
	record := fakeRecord(string(fakeID))
	return stubKE2(fakeID, record), proof(record, ke1), nil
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
	// setRecordErr, if set, is what SetOPAQUERecord returns instead of
	// storing the record.
	setRecordErr error
	// useErr, if set, is what UseDPoPProof returns instead of storing the use.
	useErr error
	uses   []storedUse // every UseDPoPProof
}

// storedUse is one call of UseDPoPProof.
type storedUse struct {
	id      string
	expires time.Time
}

func (c *countingStore) UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error {
	c.note("UseDPoPProof")
	c.mu.Lock()
	c.uses = append(c.uses, storedUse{id, expiresAt})
	c.mu.Unlock()
	if c.useErr != nil {
		return c.useErr
	}
	return c.Store.UseDPoPProof(ctx, id, expiresAt)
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

func (c *countingStore) SetOPAQUERecord(ctx context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error {
	c.note("SetOPAQUERecord")
	if c.setRecordErr != nil {
		return c.setRecordErr
	}
	return c.Store.SetOPAQUERecord(ctx, r, updatedAt, expect)
}

func (c *countingStore) UpdateUser(ctx context.Context, u *domain.User, expect time.Time) error {
	c.note("UpdateUser")
	return c.Store.UpdateUser(ctx, u, expect)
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
	return newOPAQUEWorldOn(t, memory.New(), mods...)
}

// newOPAQUEWorldOn is newOPAQUEWorld on base.
func newOPAQUEWorldOn(t *testing.T, base store.Store, mods ...func(*service.Options)) *opaqueWorld {
	t.Helper()
	p, st := &stubPake{}, &countingStore{Store: base}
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
	must(w.t, w.Store.SetOPAQUERecord(ctx, rec, now, time.Time{}))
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

func (w *opaqueWorld) finish(st *service.OPAQUEStart, ke3 []byte) (*service.Tokens, *service.UserView, error) {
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
	// An account without a record gets the fake for its user ID, the
	// credential ID a record of its own will have; an unknown email, one for
	// the email.
	if _, fakeIDs := w.pake.seen(); !slices.Equal(fakeIDs, []string{w.tenant.ID + ":" + bob.ID, w.tenant.ID + ":nobody@example.com"}) {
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
		// The failure is the user's, as at password sign-in, record or not;
		// for an email without an account, it is an unknown user's.
		reason := "bad_password"
		if actors[i] == "" {
			reason = "unknown_user"
		}
		events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.login.failed"}, store.Page{Limit: 100})
		must(t, err)
		if len(events) != i+1 || !slices.ContainsFunc(events, func(e *domain.AuditEvent) bool {
			return e.ActorID == actors[i] && e.TargetID == actors[i] && e.Metadata["reason"] == reason
		}) {
			t.Fatalf("%s: the failure is not audited against the user", email)
		}
	}
	// Even the right proof for a fake record is refused.
	for _, fakeID := range []string{w.tenant.ID + ":" + bob.ID, w.tenant.ID + ":nobody@example.com"} {
		email := emails[1]
		if !strings.Contains(fakeID, bob.ID) {
			email = emails[2]
		}
		_, _, err := w.finish(w.start(email), proof(fakeRecord(fakeID), ke1))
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
	if credIDs, _ := w.pake.seen(); !slices.Equal(credIDs, []string{w.tenant.ID + ":" + u.ID}) {
		t.Fatalf("credential IDs %v, want tenant:user", credIDs)
	}
	if !bytes.Equal(st.KE2, stubKE2([]byte(w.tenant.ID+":"+u.ID), rec.Record)) || st.ExpiresIn != int(service.OPAQUELoginTTL.Seconds()) {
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
	if _, fakeIDs := w.pake.seen(); !slices.Equal(fakeIDs, []string{w.tenant.ID + ":" + u.ID}) {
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
	_, _, err = w.Svc.OPAQUELoginFinish(ctx, other.Application, w.start(u.Email).LoginID, proof(rec.Record, ke1), meta)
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

	// Right proofs clear the count of their starts, so however many there
	// are, they never lock the user (MaxFailedLogins is 3).
	for range 4 {
		_, _, err = w.finish(w.start(u.Email), proof(rec.Record, ke1))
		wantErr(t, err, domain.ErrAccountDisabled)
	}
	if got := w.user(u.ID); got.FailedLogins != 0 || got.LockedUntil != nil {
		t.Fatalf("right proofs locked a disabled user: count %d", got.FailedLogins)
	}
	_, err = w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Status: ptr(domain.StatusActive)}, meta)
	must(t, err)
	w.signIn(u.Email, rec)
}

// A user who has not verified their email yet, where verification is
// required, gets email_not_verified for every right proof, never
// account_locked: a right proof clears the count of its start. Once the
// email is verified, the user signs in.
func TestOPAQUEUnverifiedUserIsNotLocked(t *testing.T) {
	w := newOPAQUEWorld(t, func(o *service.Options) { o.RequireEmailVerification = true })
	u, rec := w.registered("ada@example.com")
	for range 4 { // MaxFailedLogins is 3
		_, _, err := w.finish(w.start(u.Email), proof(rec.Record, ke1))
		wantErr(t, err, domain.ErrEmailNotVerified)
	}
	if got := w.user(u.ID); got.FailedLogins != 0 || got.LockedUntil != nil {
		t.Fatalf("right proofs locked an unverified user: count %d", got.FailedLogins)
	}
	must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta))
	w.signIn(u.Email, rec)
}

// The credential ID is the user's, not the email, so a new email keeps the
// record, and the client signs in with only what it learnt at registration
// (Review Focus 1).
func TestOPAQUEEmailChange(t *testing.T) {
	w := newOPAQUEWorld(t)
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
	must(t, err)
	u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	rec := w.record(u.ID)
	// No API changes an email yet; the store can.
	changed := w.user(u.ID)
	changed.Email = "ada@new.example"
	must(t, w.Store.UpdateUser(ctx, changed, time.Time{}))

	tok, got, err := w.finish(w.start("ada@new.example"), clientProof(r))
	must(t, err)
	if got.ID != u.ID || tok.RefreshToken == "" || w.record(u.ID).ID != rec.ID {
		t.Fatal("the new email did not sign in with the record")
	}
	_, _, err = w.finish(w.start("ada@example.com"), clientProof(r))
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
	if credIDs, fakeIDs := w.pake.seen(); len(credIDs) != 0 || !slices.Equal(fakeIDs, []string{w.tenant.ID + ":" + u.ID}) {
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

	st, err := w.Svc.OPAQUELoginStart(ctx, app.Application, u.Email, ke1, meta)
	must(t, err)
	res, err := w.Svc.AuthorizeWithOPAQUE(ctx, req, st.LoginID, proof(rec.Record, ke1), "https://app.example.com", meta)
	must(t, err)
	tok, scope, err := w.Svc.ExchangeCode(ctx, app.Application, res.Code, req.RedirectURI, verifier, meta)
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

// While OPAQUE is off, the authorization request treats the OPAQUE fields as
// if they did not exist: any input with one is not found, whatever else it
// has, before the mixing rule could answer invalid_input.
func TestAuthorizeUserWithOPAQUEOff(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	for name, in := range map[string]service.SignInInput{
		"login and proof":               {OPAQUELoginID: "chl_x", KE3: wrongKE3},
		"login, proof, email, password": {OPAQUELoginID: "chl_x", KE3: wrongKE3, Email: "ada@example.com", Password: password},
		"login only, with a password":   {OPAQUELoginID: "chl_x", Email: "ada@example.com", Password: password},
		"proof only, with an MFA code":  {KE3: wrongKE3, MFAToken: "x", MFACode: "000000"},
	} {
		_, err := w.Svc.AuthorizeUser(ctx, service.AuthorizeRequest{}, in, "", meta)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: got %v, want not_found", name, err)
		}
	}
}

// ---- registration ----

var reg1 = []byte("reg1:client hello")

// upload is what a client that follows the protocol uploads after r.
func upload(r *service.OPAQUERegistration) []byte {
	id, _ := bytes.CutPrefix(r.Response, []byte("reg2:"))
	return append([]byte("rec:"), id...)
}

// clientProof is the proof a client makes from what it learnt at
// registration, without looking at the store.
func clientProof(r *service.OPAQUERegistration) []byte {
	id, _ := bytes.CutPrefix(r.Response, []byte("reg2:"))
	return proof(append([]byte("stored:"), id...), ke1)
}

// record returns the user's record, or nil if they have none.
func (w *opaqueWorld) record(userID string) *domain.OPAQUERecord {
	w.t.Helper()
	rec, err := w.Store.GetOPAQUERecord(ctx, w.tenant.ID, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	must(w.t, err)
	return rec
}

func (w *opaqueWorld) signUp(email string) (*domain.User, *domain.OPAQUERecord) {
	w.t.Helper()
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: "Ada"}, reg1, meta)
	must(w.t, err)
	u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(w.t, err)
	return u.User, w.record(u.ID)
}

// switchTo registers a new record for the signed-in caller.
func (w *opaqueWorld) switchTo(p *service.Principal) error {
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	if err != nil {
		return err
	}
	return w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta)
}

func (w *opaqueWorld) resetToken(email string) string {
	w.t.Helper()
	must(w.t, w.Svc.ForgotPassword(ctx, w.app, email, meta))
	return w.lastToken("chp_")
}

func (w *opaqueWorld) resetStart(token string) *service.OPAQUERegistration {
	w.t.Helper()
	r, err := w.Svc.OPAQUEResetStart(ctx, w.app, token, reg1, meta)
	must(w.t, err)
	return r
}

// noProtocolInAudit fails if any audit event holds one of secrets.
func (w *opaqueWorld) noProtocolInAudit(secrets ...string) {
	w.t.Helper()
	events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 1000})
	must(w.t, err)
	for _, e := range events {
		for _, v := range e.Metadata {
			for _, s := range secrets {
				if s != "" && strings.Contains(v, s) {
					w.t.Fatalf("audit event %s holds protocol material", e.Type)
				}
			}
		}
	}
}

func TestOPAQUESignUp(t *testing.T) {
	w := newOPAQUEWorld(t)
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: " Ada@Example.com ", Name: " Ada "}, reg1, meta)
	must(t, err)
	if r.RegistrationID == "" || r.ExpiresIn != int(service.OPAQUERegistrationTTL.Seconds()) || r.ExpiresIn != 300 {
		t.Fatalf("unexpected start %+v", r)
	}
	// Starting looks nothing up and stores nothing.
	if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "ada@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("the start created the user")
	}
	u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	stored, rec := w.user(u.ID), w.record(u.ID)
	regIDs := w.pake.regIDs
	if u.Email != "ada@example.com" || u.Name != "Ada" || u.EmailVerified || rec == nil ||
		stored.PasswordHash != domain.OPAQUEHashPrefix+rec.ID || strings.HasPrefix(stored.PasswordHash, "pbkdf2") {
		t.Fatalf("unexpected user %+v and record %+v", stored, rec)
	}
	if len(regIDs) != 1 || regIDs[0] != w.tenant.ID+":"+u.ID || !strings.HasPrefix(string(rec.Record), "stored:"+regIDs[0]+"#") ||
		rec.Suite != pake.Suite || rec.UserID != u.ID || rec.TenantID != w.tenant.ID {
		t.Fatalf("the record is not the checked upload for tenant:user: %v %+v", regIDs, rec)
	}
	if w.events("user.registered") != 1 || w.lastToken("chv_") == "" {
		t.Fatal("the sign-up was not audited or the verification email not sent")
	}
	// No password signs the user in.
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	w.noProtocolInAudit(r.RegistrationID, string(r.Response), rec.ID)
}

// The credential ID of registration is the one sign-in uses, so a client
// that registered can sign in with only what it learnt then.
func TestOPAQUESignUpThenSignIn(t *testing.T) {
	w := newOPAQUEWorld(t)
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
	must(t, err)
	u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	st, err := w.Svc.OPAQUELoginStart(ctx, w.app, "ada@example.com", ke1, meta)
	must(t, err)
	tok, got, err := w.Svc.OPAQUELoginFinish(ctx, w.app, st.LoginID, clientProof(r), meta)
	must(t, err)
	credIDs, fakeIDs := w.pake.seen()
	if got.ID != u.ID || tok.RefreshToken == "" || len(fakeIDs) != 0 || !slices.Equal(credIDs, w.pake.regIDs) {
		t.Fatalf("sign-in after sign-up: credential IDs %v, registered %v", credIDs, w.pake.regIDs)
	}
}

// Sign-up checks the email and name as Register does, at the start; a bad
// message is invalid_input and creates nothing.
func TestOPAQUESignUpValidates(t *testing.T) {
	w := newOPAQUEWorld(t)
	for _, email := range []string{"", "not-an-email", "Ada <ada@example.com>"} {
		_, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: "Ada"}, reg1, meta)
		wantField(t, err, "email")
	}
	_, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "bad\x00name"}, reg1, meta)
	wantField(t, err, "name")
	_, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, []byte("garbage"), meta)
	wantErr(t, err, errBadInput)

	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
	must(t, err)
	for _, bad := range [][]byte{nil, []byte("garbage"), []byte("rec:")} {
		_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, bad, meta)
		wantErr(t, err, errBadInput)
	}
	if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "ada@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("a refused upload created the user")
	}
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
}

// Without required verification, a taken email is email_taken at the
// finish, as at Register, even if it was free at the start; the account
// keeps its password.
func TestOPAQUESignUpEmailTaken(t *testing.T) {
	w := newOPAQUEWorld(t)
	ada := w.register("ada@example.com")
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ADA@example.com", Name: "Eve"}, reg1, meta)
	must(t, err)
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	wantErr(t, err, domain.ErrEmailTaken)

	r, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "grace@example.com", Name: "Grace"}, reg1, meta)
	must(t, err)
	grace := w.register("grace@example.com")
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	wantErr(t, err, domain.ErrEmailTaken)

	for _, u := range []*domain.User{ada, grace} {
		if w.record(u.ID) != nil {
			t.Fatalf("%s: a taken email got a record", u.Email)
		}
		w.login(u.Email)
	}
	if w.events("user.registered") != 2 {
		t.Fatal("a refused sign-up was audited as a registration")
	}
}

// With required verification, a taken email answers like a new one, as at
// Register: a placeholder that is never stored, and an email to the owner.
func TestOPAQUESignUpEmailTakenWithVerification(t *testing.T) {
	w := newOPAQUEWorld(t, func(o *service.Options) { o.RequireEmailVerification = true })
	owner := w.register("ada@example.com")
	must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta))

	fresh, _ := w.signUp("eve@example.com")
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ADA@example.com", Name: "Eve"}, reg1, meta)
	must(t, err)
	dup, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	if dup.ID == owner.ID || dup.Email != "ada@example.com" || dup.Name != "Eve" ||
		dup.EmailVerified != fresh.EmailVerified || dup.Status != fresh.Status {
		t.Fatalf("the duplicate sign-up is distinguishable from a new one: %+v vs %+v", dup, fresh)
	}
	if _, err := w.Store.GetUser(ctx, w.tenant.ID, dup.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("the placeholder user was stored")
	}
	if last, _ := w.Mail.Last(owner.Email); !strings.Contains(last.Subject, "already have an account") {
		t.Fatalf("the owner was not told about the attempt: %+v", last)
	}
	if w.record(owner.ID) != nil || w.events("user.register.duplicate") != 1 {
		t.Fatal("the attempt changed the account or was not audited")
	}
	w.login(owner.Email)
}

// If the record cannot be stored, the new user is deleted again, and the
// address can still sign up.
func TestOPAQUESignUpRecordFailure(t *testing.T) {
	w := newOPAQUEWorld(t)
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
	must(t, err)
	boom := errors.New("store is down")
	w.st.setRecordErr = boom
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	wantErr(t, err, boom)
	if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "ada@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("a user without a record was left behind")
	}
	if w.events("user.registered") != 0 {
		t.Fatal("a failed sign-up was audited")
	}
	// That registration_id is used up; the sign-up is started again.
	w.st.setRecordErr = nil
	again, err := w.signUpFinish(r)
	wantUsed(t, "after a failed finish", again, err)
	w.signUp("ada@example.com")
}

// A registration_id that is damaged, expired, for another application or not
// a registration_id at all is invalid_input, and nothing is created.
func TestOPAQUERegistrationID(t *testing.T) {
	w := newOPAQUEWorld(t)
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	start := func(app *domain.Application, email string) *service.OPAQUERegistration {
		r, err := w.Svc.OPAQUESignUpStart(ctx, app, service.OPAQUESignUpInput{Email: email, Name: "Ada"}, reg1, meta)
		must(t, err)
		return r
	}
	r := start(w.app, "ada@example.com")
	damaged := []byte(r.RegistrationID)
	damaged[len(damaged)/2] ^= 1
	_, otherRec := w.registered("bob@example.com")
	login := w.start("bob@example.com")
	for name, id := range map[string]string{
		"damaged":               string(damaged),
		"empty":                 "",
		"another application's": start(other.Application, "ada@example.com").RegistrationID,
		"a login_id":            login.LoginID,
		"a record ID":           otherRec.ID,
	} {
		_, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, id, upload(r), meta)
		if !errors.Is(err, errBadInput) {
			t.Errorf("%s: got %v, want invalid_input", name, err)
		}
	}

	// It lasts five minutes.
	late := start(w.app, "grace@example.com")
	w.Clock.Advance(service.OPAQUERegistrationTTL - time.Second)
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	w.Clock.Advance(time.Second)
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, late.RegistrationID, upload(late), meta)
	wantErr(t, err, errBadInput)
	if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "grace@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("an expired registration created a user")
	}
}

// A registration_id is finished only by the method that started it, even
// if the owners it is sealed for happen to be the same.
func TestOPAQUERegistrationKinds(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	// An application whose ID is the owner of this token's resets.
	token := w.resetToken(u.Email)
	collide := *w.app
	collide.ID = "reset:" + security.HashToken(token)

	signUp, err := w.Svc.OPAQUESignUpStart(ctx, &collide, service.OPAQUESignUpInput{Email: "grace@example.com", Name: "Grace"}, reg1, meta)
	must(t, err)
	sw, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	reset, err := w.Svc.OPAQUEResetStart(ctx, &collide, token, reg1, meta)
	must(t, err)

	for name, try := range map[string]func() error{
		"sign-up as reset": func() error {
			return w.Svc.OPAQUEResetFinish(ctx, token, signUp.RegistrationID, upload(signUp), meta)
		},
		"reset as sign-up": func() error {
			_, err := w.Svc.OPAQUESignUpFinish(ctx, &collide, reset.RegistrationID, upload(reset), meta)
			return err
		},
		"switch as sign-up": func() error {
			_, err := w.Svc.OPAQUESignUpFinish(ctx, &collide, sw.RegistrationID, upload(sw), meta)
			return err
		},
		"switch as reset": func() error {
			return w.Svc.OPAQUEResetFinish(ctx, token, sw.RegistrationID, upload(sw), meta)
		},
		"sign-up as switch": func() error {
			return w.Svc.OPAQUERegisterFinish(ctx, p, signUp.RegistrationID, upload(signUp), meta)
		},
		"reset as switch": func() error {
			return w.Svc.OPAQUERegisterFinish(ctx, p, reset.RegistrationID, upload(reset), meta)
		},
	} {
		if err := try(); !errors.Is(err, errBadInput) {
			t.Errorf("%s: got %v, want invalid_input", name, err)
		}
	}
	if w.record(u.ID) != nil {
		t.Fatal("a registration finished by another method stored a record")
	}
	if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "grace@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("a registration finished by another method created a user")
	}
}

// A signed-in user switches to OPAQUE: the record replaces the password,
// and every other session ends.
func TestOPAQUESwitch(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	other := w.login(u.Email)
	current := w.login(u.Email)
	p := w.principal(current)
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	if r.ExpiresIn != 300 || w.record(u.ID) != nil {
		t.Fatalf("unexpected start %+v", r)
	}
	must(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta))

	rec := w.record(u.ID)
	if rec == nil || w.user(u.ID).PasswordHash != rec.PasswordHash() || !slices.Equal(w.pake.regIDs, []string{w.tenant.ID + ":" + u.ID}) {
		t.Fatal("the record was not stored for tenant:user")
	}
	if _, err := w.Svc.Authenticate(ctx, current.AccessToken); err != nil {
		t.Fatalf("the current session ended: %v", err)
	}
	_, err = w.Svc.Authenticate(ctx, other.AccessToken)
	wantErr(t, err, domain.ErrInvalidToken)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	w.signIn(u.Email, rec)
	if w.events("user.opaque.registered") != 1 {
		t.Fatal("the switch was not audited")
	}
	w.noProtocolInAudit(r.RegistrationID, string(r.Response), rec.ID)

	// Another user's registration_id is not this user's.
	bob := w.register("bob@example.com")
	bobs, err := w.Svc.OPAQUERegisterStart(ctx, w.principal(w.login(bob.Email)), reg1, meta)
	must(t, err)
	p = w.principal(w.signIn(u.Email, rec))
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, p, bobs.RegistrationID, upload(bobs), meta), errBadInput)
	if w.record(bob.ID) != nil || w.record(u.ID).ID != rec.ID {
		t.Fatal("another user's registration_id changed a record")
	}
}

// Switching needs a sign-in within RecentSignIn at the start and the finish.
func TestOPAQUESwitchNeedsRecentSignIn(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	w.Clock.Advance(service.RecentSignIn)
	_, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	p = w.principal(w.login(u.Email))
	w.Clock.Advance(service.RecentSignIn - time.Second)
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	w.Clock.Advance(time.Second)
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta), domain.ErrRecentSignInRequired)
	if w.record(u.ID) != nil {
		t.Fatal("a late finish stored the record")
	}

	// Only a user who signed in can switch.
	for _, p := range []*service.Principal{{Root: true}, {UserID: u.ID, TenantID: u.TenantID}} {
		_, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
		wantErr(t, err, domain.ErrRecentSignInRequired)
	}
	_, err = w.Svc.OPAQUERegisterStart(ctx, w.principal(w.login(u.Email)), []byte("garbage"), meta)
	wantErr(t, err, errBadInput)
}

// Every registration changes the password hash, so an mfa_token from before
// stops working.
func TestOPAQUERegisterEndsMFAToken(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA)
	w := &mfaWorld{world: ow.world}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()

	// From a password to a record.
	token := w.challenge()
	must(t, ow.switchTo(w.p))
	_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)

	// From one record to the next.
	rec := ow.record(w.user.ID)
	tok, u, err := ow.finish(ow.start(w.user.Email), proof(rec.Record, ke1))
	token = challengeFrom(t, tok == nil && u == nil, err)
	must(t, ow.switchTo(w.p))
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)

	next := ow.record(w.user.ID)
	if next.ID == rec.ID {
		t.Fatal("registering again kept the record ID")
	}
	_, _, err = ow.finish(ow.start(w.user.Email), proof(rec.Record, ke1))
	wantErr(t, err, domain.ErrInvalidCredentials)
	tok, u, err = ow.finish(ow.start(w.user.Email), proof(next.Record, ke1))
	_, _, err = w.Svc.LoginMFA(ctx, w.app, challengeFrom(t, tok == nil && u == nil, err), w.code(), meta)
	must(t, err)
}

// A reset with OPAQUE is like ResetPassword: a new record, every session
// ended, the lock cleared and the email verified.
func TestOPAQUEReset(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	session := w.login(u.Email)
	for range 2 {
		w.Svc.Login(ctx, w.app, u.Email, "wrong password!", meta)
	}
	token := w.resetToken(u.Email)
	// The start is the third attempt (MaxFailedLogins is 3); a locked user
	// could not start at all.
	r := w.resetStart(token)
	if w.user(u.ID).LockedUntil == nil {
		t.Fatal("the user should be locked")
	}
	w.st.take()
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	// The email is marked verified first, so the record and its marker are
	// the last write of the password hash.
	calls := w.st.take()
	if i, j := slices.Index(calls, "UpdateUser"), slices.Index(calls, "SetOPAQUERecord"); i < 0 || j < i ||
		slices.Contains(calls[j+1:], "UpdateUser") {
		t.Fatalf("store calls %v: want UpdateUser, then SetOPAQUERecord last of the two", calls)
	}

	got, rec := w.user(u.ID), w.record(u.ID)
	if rec == nil || got.PasswordHash != rec.PasswordHash() || !got.EmailVerified || got.LockedUntil != nil || got.FailedLogins != 0 ||
		!slices.Equal(w.pake.regIDs, []string{w.tenant.ID + ":" + u.ID}) {
		t.Fatalf("unexpected user %+v and record %+v", got, rec)
	}
	_, err := w.Svc.Authenticate(ctx, session.AccessToken)
	wantErr(t, err, domain.ErrInvalidToken)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	tok, _, err := w.finish(w.start(u.Email), clientProof(r))
	must(t, err)
	if tok.RefreshToken == "" || w.events("user.password.reset") != 1 {
		t.Fatal("the reset was not audited")
	}
	w.noProtocolInAudit(r.RegistrationID, string(r.Response), rec.ID, token)
}

// A used or wrong token is invalid_verification_token and changes nothing.
func TestOPAQUEResetBadToken(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	used := w.resetToken(u.Email)
	must(t, w.Svc.ResetPassword(ctx, used, "a brand new passphrase", meta))
	for name, token := range map[string]string{"used": used, "made up": "chp_made-up", "empty": ""} {
		// The start reads the token, to know whose credential to answer for.
		if _, err := w.Svc.OPAQUEResetStart(ctx, w.app, token, reg1, meta); !errors.Is(err, domain.ErrInvalidVerification) {
			t.Errorf("%s: start: got %v, want invalid_verification_token", name, err)
		}
	}
	if w.record(u.ID).ID != rec.ID {
		t.Fatal("a bad token changed the record")
	}
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, "a brand new passphrase", meta)
	must(t, err)
	if len(w.pake.regIDs) != 0 {
		t.Fatal("a bad token got a registration response")
	}

	// A verification token is not a reset token.
	pending := w.register("grace@example.com")
	chv := w.lastToken("chv_")
	_, err = w.Svc.OPAQUEResetStart(ctx, w.app, chv, reg1, meta)
	wantErr(t, err, domain.ErrInvalidVerification)
	if w.record(pending.ID) != nil {
		t.Fatal("a verification token reset the password")
	}
}

// A token used up between the start and the finish is refused at the finish.
func TestOPAQUEResetTokenUsedMeanwhile(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	token := w.resetToken(u.Email)
	r := w.resetStart(token)
	must(t, w.Svc.ResetPassword(ctx, token, "a brand new passphrase", meta))
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta), domain.ErrInvalidVerification)
	if w.record(u.ID) != nil {
		t.Fatal("a used token stored a record")
	}
}

// Starting a reset does not touch the token, so an abandoned start leaves it
// usable.
func TestOPAQUEResetStartLeavesTheToken(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	token := w.resetToken(u.Email)
	w.resetStart(token)
	must(t, w.Svc.ResetPassword(ctx, token, "a brand new passphrase", meta))
}

// A malformed upload, or a registration_id that does not open, is
// invalid_input and does not use up the token.
func TestOPAQUEResetKeepsTheTokenOnBadInput(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	token := w.resetToken(u.Email)
	_, err := w.Svc.OPAQUEResetStart(ctx, w.app, token, []byte("garbage"), meta)
	wantErr(t, err, errBadInput)
	r := w.resetStart(token)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, []byte("garbage"), meta), errBadInput)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, token, "garbage", upload(r), meta), errBadInput)
	w.Clock.Advance(service.OPAQUERegistrationTTL)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta), errBadInput)
	if w.record(u.ID) != nil {
		t.Fatal("a refused reset stored a record")
	}
	r = w.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
}

// A reset cannot start through another tenant's application: the token is
// invalid there, and is left as it was.
func TestOPAQUEResetOtherTenant(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.registered("ada@example.com")
	_, otherApp, _ := w.newTenant("globex")
	token := w.resetToken(u.Email)
	_, err := w.Svc.OPAQUEResetStart(ctx, otherApp, token, reg1, meta)
	wantErr(t, err, domain.ErrInvalidVerification)
	if len(w.pake.regIDs) != 0 || w.record(u.ID).ID != rec.ID || w.user(u.ID).PasswordHash != rec.PasswordHash() {
		t.Fatal("another tenant's reset went ahead")
	}
	r := w.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
}

func TestOPAQUERegistrationOff(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	_, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "grace@example.com", Name: "Grace"}, reg1, meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, "x", []byte("rec:x"), meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, p, "x", []byte("rec:x"), meta), domain.ErrNotFound)
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	token := w.lastToken("chp_")
	_, err = w.Svc.OPAQUEResetStart(ctx, w.app, token, reg1, meta)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, token, "x", []byte("rec:x"), meta), domain.ErrNotFound)
	// The token was not looked at.
	must(t, w.Svc.ResetPassword(ctx, token, "a brand new passphrase", meta))
}

// A reset's registration_id is bound to the token it was started with: no
// other token finishes it, so one record ID cannot reach two users, and the
// refusal uses up neither token.
func TestOPAQUEResetIsBoundToItsToken(t *testing.T) {
	w := newOPAQUEWorld(t)
	ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
	adaToken, bobToken := w.resetToken(ada.Email), w.resetToken(bob.Email)
	bobs := w.resetStart(bobToken)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, adaToken, bobs.RegistrationID, upload(bobs), meta), errBadInput)
	if w.record(ada.ID) != nil || w.record(bob.ID) != nil {
		t.Fatal("a registration_id finished with another token stored a record")
	}
	must(t, w.Svc.OPAQUEResetFinish(ctx, bobToken, bobs.RegistrationID, upload(bobs), meta))
	adas := w.resetStart(adaToken)
	must(t, w.Svc.OPAQUEResetFinish(ctx, adaToken, adas.RegistrationID, upload(adas), meta))
	if a, b := w.record(ada.ID), w.record(bob.ID); a == nil || b == nil || a.ID == b.ID {
		t.Fatal("each token must reset its own user with its own record")
	}
}

// Replaying a switch's registration_id is refused: it would keep the marker,
// and the mfa_token or sign-in it allowed, alive.
func TestOPAQUESwitchReplay(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	must(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta))
	rec := w.record(u.ID)
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta), errBadInput)
	if got := w.record(u.ID); got.ID != rec.ID || !bytes.Equal(got.Record, rec.Record) || w.events("user.opaque.registered") != 1 {
		t.Fatal("a replayed registration_id was stored again")
	}
	must(t, w.switchTo(p))
}

// A switch's registration_id cannot be replayed after a later switch either
// (X, then Y, then X again): that would bring back X's marker, and with it an
// mfa_token issued while X was the record.
func TestOPAQUESwitchReplayAfterAnotherSwitch(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA)
	w := &mfaWorld{world: ow.world}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()

	x, err := w.Svc.OPAQUERegisterStart(ctx, w.p, reg1, meta)
	must(t, err)
	must(t, w.Svc.OPAQUERegisterFinish(ctx, w.p, x.RegistrationID, upload(x), meta))
	recX := ow.record(w.user.ID)
	tok, u, err := ow.finish(ow.start(w.user.Email), proof(recX.Record, ke1))
	tokenX := challengeFrom(t, tok == nil && u == nil, err)

	must(t, ow.switchTo(w.p)) // Y
	recY := ow.record(w.user.ID)
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, w.p, x.RegistrationID, upload(x), meta), errBadInput)
	if got := ow.record(w.user.ID); got.ID != recY.ID || ow.user(w.user.ID).PasswordHash != recY.PasswordHash() {
		t.Fatal("the replay brought back the old record")
	}
	_, _, err = w.Svc.LoginMFA(ctx, w.app, tokenX, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	if w.events("user.opaque.registered") != 2 {
		t.Fatal("the refused replay was audited")
	}
}

// A sign-up's registration_id works once, so replaying it,
// even after the user changed their email, is refused instead of giving the
// same record ID to a second user.
func TestOPAQUESignUpReplay(t *testing.T) {
	for _, verify := range []bool{false, true} {
		t.Run(map[bool]string{false: "verification optional", true: "verification required"}[verify], func(t *testing.T) {
			w := newOPAQUEWorld(t, func(o *service.Options) { o.RequireEmailVerification = verify })
			r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
			must(t, err)
			u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
			must(t, err)
			rec := w.record(u.ID)

			// Replayed at once: refused before the email is looked at.
			_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
			wantErr(t, err, errBadInput)

			changed := w.user(u.ID)
			changed.Email = "ada@new.example"
			must(t, w.Store.UpdateUser(ctx, changed, time.Time{}))
			_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
			wantErr(t, err, errBadInput)

			users, total, err := w.Store.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, store.Page{Limit: 10})
			must(t, err)
			got := w.user(u.ID)
			if total != 1 || users[0].ID != u.ID || got.Email != "ada@new.example" || got.PasswordHash != rec.PasswordHash() {
				t.Fatalf("the replay changed the users: %d %+v", total, got)
			}
			if now := w.record(u.ID); now.ID != rec.ID || !bytes.Equal(now.Record, rec.Record) {
				t.Fatal("the replay changed the record")
			}
			if w.events("user.registered") != 1 {
				t.Fatal("a refused replay was audited as a registration")
			}
		})
	}
}

// The credential ID is tenant_id:user_id for every registration and sign-in,
// and an account without a record gets the fake for that same ID. ke2 holds
// the OPRF evaluation for the credential ID in the clear, so with the
// credential ID changing with the record, a prober sending the same ke1
// would see an account adopt OPAQUE and every later change of its password.
// With this one, ke2's OPRF part stays the same through all of them, and
// still differs between users.
func TestOPAQUECredentialIDIsTheUsers(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	want := []byte(w.tenant.ID + ":" + u.ID)
	probe := func(step string) *service.OPAQUEStart {
		t.Helper()
		st := w.start(u.Email)
		if got := oprfPart(st.KE2); !bytes.Equal(got, evaluation(want)) {
			t.Fatalf("%s: ke2's OPRF part is not the one for tenant:user", step)
		}
		return st
	}

	probe("with a password only")
	p := w.principal(w.login(u.Email))
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	must(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta))
	_, _, err = w.finish(probe("after switching"), clientProof(r))
	must(t, err)

	r, err = w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	must(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta))
	_, _, err = w.finish(probe("after switching again"), clientProof(r))
	must(t, err)

	token := w.resetToken(u.Email)
	r = w.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	_, _, err = w.finish(probe("after a reset"), clientProof(r))
	must(t, err)

	p = w.principal(w.signInWith(u.Email, clientProof(r)))
	must(t, w.Svc.ChangePassword(ctx, p, "", "a brand new passphrase", meta))
	probe("after a password set another way")

	credIDs, fakeIDs := w.pake.seen()
	for _, ids := range [][]string{credIDs, fakeIDs, w.pake.regIDs} {
		for _, id := range ids {
			if id != string(want) {
				t.Fatalf("credential ID %q, want tenant:user", id)
			}
		}
	}
	if len(credIDs) != 4 || len(fakeIDs) != 2 || len(w.pake.regIDs) != 3 {
		t.Fatalf("unexpected protocol calls: %d sign-ins, %d fakes, %d registrations", len(credIDs), len(fakeIDs), len(w.pake.regIDs))
	}

	// Another user, record or not, has another.
	bob := w.register("bob@example.com")
	for _, step := range []string{"without a record", "with a record"} {
		st := w.start(bob.Email)
		if bytes.Equal(oprfPart(st.KE2), evaluation(want)) || !bytes.Equal(oprfPart(st.KE2), evaluation([]byte(w.tenant.ID+":"+bob.ID))) {
			t.Fatalf("bob %s: ke2's OPRF part is not his own", step)
		}
		w.registerOPAQUE(bob)
	}
}

// signInWith signs in with the given proof.
func (w *opaqueWorld) signInWith(email string, ke3 []byte) *service.Tokens {
	w.t.Helper()
	tok, _, err := w.finish(w.start(email), ke3)
	must(w.t, err)
	return tok
}

// A registration_id is for one user: started for one, it stores no record
// for another, whichever way it was started.
func TestOPAQUERegistrationIsForItsUser(t *testing.T) {
	w := newOPAQUEWorld(t)
	ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
	pa, pb := w.principal(w.login(ada.Email)), w.principal(w.login(bob.Email))

	// A switch started by Ada, finished by Bob.
	r, err := w.Svc.OPAQUERegisterStart(ctx, pa, reg1, meta)
	must(t, err)
	wantErr(t, w.Svc.OPAQUERegisterFinish(ctx, pb, r.RegistrationID, upload(r), meta), errBadInput)

	// A reset started with Ada's token, finished with Bob's.
	adaToken, bobToken := w.resetToken(ada.Email), w.resetToken(bob.Email)
	r = w.resetStart(adaToken)
	wantErr(t, w.Svc.OPAQUEResetFinish(ctx, bobToken, r.RegistrationID, upload(r), meta), errBadInput)
	if w.record(ada.ID) != nil || w.record(bob.ID) != nil {
		t.Fatal("a registration_id stored a record for another user")
	}
	// Each answers for its own user's credential.
	if !slices.Equal(w.pake.regIDs, []string{w.tenant.ID + ":" + ada.ID, w.tenant.ID + ":" + ada.ID}) {
		t.Fatalf("registration credential IDs %v, want Ada's", w.pake.regIDs)
	}
	must(t, w.Svc.OPAQUEResetFinish(ctx, adaToken, r.RegistrationID, upload(r), meta))
	if rec := w.record(ada.ID); rec == nil || rec.UserID != ada.ID || w.record(bob.ID) != nil {
		t.Fatal("the reset did not store Ada's record for Ada only")
	}
	w.signInWith(ada.Email, clientProof(r))
}

// A registration start answers with the OPRF evaluation under the user's
// sign-in key, so for an existing user it is a password guess like a sign-in
// start: it is refused while the user is locked, and counts as an attempt.
// Reset starts, with one usable token, lock the user (MaxFailedLogins is 3).
func TestOPAQUEResetStartsLock(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	token := w.resetToken(u.Email)
	for i := 1; i <= 3; i++ {
		w.resetStart(token)
		if got := w.user(u.ID).FailedLogins; got != i {
			t.Fatalf("after %d reset starts the count is %d", i, got)
		}
	}
	if w.user(u.ID).LockedUntil == nil {
		t.Fatal("three reset starts must lock the user")
	}
	_, err := w.Svc.OPAQUEResetStart(ctx, w.app, token, reg1, meta)
	wantErr(t, err, domain.ErrAccountLocked)
	if len(w.pake.regIDs) != 3 || w.user(u.ID).FailedLogins != 3 {
		t.Fatal("a locked reset start answered or was counted")
	}
	// The lock runs out; a reset that is finished clears the count.
	w.Clock.Advance(10 * time.Minute)
	r := w.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	if got := w.user(u.ID); got.FailedLogins != 0 || got.LockedUntil != nil {
		t.Fatalf("a finished reset left the count at %d", got.FailedLogins)
	}
}

// A locked user's reset start is refused before anything is answered or
// sealed, and leaves the token usable for a password reset.
func TestOPAQUELockedUserCannotStartAReset(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	for range 3 {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "not the password", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	token := w.resetToken(u.Email)
	w.st.take()
	r, err := w.Svc.OPAQUEResetStart(ctx, w.app, token, reg1, meta)
	wantErr(t, err, domain.ErrAccountLocked)
	if r != nil || len(w.pake.regIDs) != 0 || slices.Contains(w.st.take(), "IncrementFailedLogins") || w.user(u.ID).FailedLogins != 3 {
		t.Fatal("a locked reset start went ahead")
	}
	must(t, w.Svc.ResetPassword(ctx, token, "a brand new passphrase", meta))
}

// Switch starts count and lock the same way, and a finished switch clears
// the count.
func TestOPAQUESwitchStartsLock(t *testing.T) {
	w := newOPAQUEWorld(t)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	r, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)
	if w.user(u.ID).FailedLogins != 1 {
		t.Fatal("the switch start was not counted")
	}
	must(t, w.Svc.OPAQUERegisterFinish(ctx, p, r.RegistrationID, upload(r), meta))
	if got := w.user(u.ID); got.FailedLogins != 0 || got.LockedUntil != nil {
		t.Fatalf("a finished switch left the count at %d", got.FailedLogins)
	}

	for i := 1; i <= 3; i++ {
		_, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
		must(t, err)
		if got := w.user(u.ID).FailedLogins; got != i {
			t.Fatalf("after %d switch starts the count is %d", i, got)
		}
	}
	if w.user(u.ID).LockedUntil == nil {
		t.Fatal("three switch starts must lock the user")
	}
	before := len(w.pake.regIDs)
	_, err = w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	wantErr(t, err, domain.ErrAccountLocked)
	if len(w.pake.regIDs) != before || w.user(u.ID).FailedLogins != 3 {
		t.Fatal("a locked switch start answered or was counted")
	}
}
