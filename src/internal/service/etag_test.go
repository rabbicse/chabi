package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// conditional is one write that honours Meta.IfMatch: get reads the
// representation the API returns, update changes it.
type conditional struct {
	name   string
	kind   string // the record kind the write reads: tenant, application, user, role, idp, group, user_field
	get    func(t *testing.T) any
	update func(m service.Meta) (any, error)
}

func ifMatch(tag string) service.Meta {
	m := meta
	m.IfMatch = tag
	return m
}

func wantPrecondition(t *testing.T, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Kind != domain.KindPreconditionFailed || de.Code != "precondition_failed" {
		t.Fatalf("got %v, want precondition_failed", err)
	}
}

// conditionals returns the nine writes that take If-Match, each on its own
// record in w's tenant.
func conditionals(t *testing.T, w *world) []conditional {
	t.Helper()
	tn, app := w.tenant, w.app
	u := w.register("ada@example.com")
	self := w.register("bob@example.com")
	for _, p := range []string{"docs:read", "docs:write"} {
		_, err := w.Svc.CreatePermission(ctx, tn.ID, p, "", meta)
		must(t, err)
	}
	r1, err := w.Svc.CreateRole(ctx, tn.ID, "editor", "", nil, meta)
	must(t, err)
	r2, err := w.Svc.CreateRole(ctx, tn.ID, "viewer", "", nil, meta)
	must(t, err)
	_, err = w.Svc.SetIdentityProvider(ctx, tn.ID, "google", service.IdentityProviderInput{ClientID: ptr("cid"), ClientSecret: ptr("s")}, meta)
	must(t, err)

	g := w.group(tn.ID, "staff")
	f := w.field("team", domain.UserFieldString, nil)

	var n atomic.Int64
	next := func() string { return fmt.Sprintf("name-%d", n.Add(1)) }
	got := func(v any, err error) any {
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	return []conditional{
		{"UpdateTenant", "tenant",
			func(t *testing.T) any { return got(w.Svc.GetTenant(ctx, tn.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateTenant(ctx, tn.ID, service.TenantInput{Name: ptr(next())}, m)
			}},
		{"UpdateApplication", "application",
			func(t *testing.T) any { return got(w.Svc.GetApplication(ctx, tn.ID, app.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateApplication(ctx, tn.ID, app.ID, service.ApplicationInput{Name: ptr(next())}, m)
			}},
		{"UpdateUser", "user",
			func(t *testing.T) any { return got(w.Svc.GetUser(ctx, tn.ID, u.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateUser(ctx, tn.ID, u.ID, service.UserInput{Name: ptr(next())}, m)
			}},
		{"UpdateRole", "role",
			func(t *testing.T) any { return got(w.Svc.GetRole(ctx, tn.ID, r1.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateRole(ctx, tn.ID, r1.ID, nil, ptr(next()), m)
			}},
		{"SetRolePermissions", "role",
			func(t *testing.T) any { return got(w.Svc.GetRole(ctx, tn.ID, r2.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.SetRolePermissions(ctx, tn.ID, r2.ID, []string{[]string{"docs:read", "docs:write"}[n.Add(1)%2]}, m)
			}},
		{"UpdateGroup", "group",
			func(t *testing.T) any { return got(w.Svc.GetGroup(ctx, tn.ID, g.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateGroup(ctx, tn.ID, g.ID, ptr(next()), nil, m)
			}},
		{"UpdateUserField", "user_field",
			func(t *testing.T) any { return got(w.Svc.GetUserField(ctx, tn.ID, f.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateUserField(ctx, tn.ID, f.ID, service.UserFieldInput{Label: ptr(next())}, m)
			}},
		{"UpdateProfile", "user",
			func(t *testing.T) any {
				return got(w.Svc.GetProfile(ctx, &service.Principal{TenantID: tn.ID, UserID: self.ID}))
			},
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateProfile(ctx, &service.Principal{TenantID: tn.ID, UserID: self.ID}, service.ProfileInput{Name: ptr(next())}, m)
			}},
		{"SetIdentityProvider", "idp",
			func(t *testing.T) any {
				list, err := w.Svc.ListIdentityProviders(ctx, tn.ID)
				must(t, err)
				return &list[0]
			},
			func(m service.Meta) (any, error) {
				return w.Svc.SetIdentityProvider(ctx, tn.ID, "google", service.IdentityProviderInput{ClientID: ptr(next())}, m)
			}},
	}
}

func TestETagIsStableAndChangesWithTheRecord(t *testing.T) {
	w := newSocialWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			before := service.ETag(op.get(t))
			if before != service.ETag(op.get(t)) {
				t.Fatal("the tag of an unchanged record changed")
			}
			if len(before) != 24 || before[0] != '"' || before[23] != '"' || strings.ContainsAny(before[1:23], `"+/=`) {
				t.Fatalf("not a quoted 22-character base64url tag: %s", before)
			}
			out, err := op.update(meta)
			must(t, err)
			after := service.ETag(op.get(t))
			if after == before {
				t.Fatal("the tag did not change with the record")
			}
			if got := service.ETag(out); got != after {
				t.Fatalf("the write returned a representation tagged %s, a read %s", got, after)
			}
		})
	}
}

func TestUpdateWithStaleETagIsRefused(t *testing.T) {
	w := newSocialWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			stale := service.ETag(op.get(t))
			_, err := op.update(meta)
			must(t, err)
			current := op.get(t)
			_, err = op.update(ifMatch(stale))
			wantPrecondition(t, err)
			if service.ETag(op.get(t)) != service.ETag(current) {
				t.Fatal("a refused write changed the record")
			}
		})
	}
}

func TestUpdateWithCurrentETag(t *testing.T) {
	w := newSocialWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			tag := service.ETag(op.get(t))
			out, err := op.update(ifMatch(tag))
			must(t, err)
			if service.ETag(out) == tag || service.ETag(out) != service.ETag(op.get(t)) {
				t.Fatal("the conditional write was not applied")
			}
			// A list matches when any member matches.
			_, err = op.update(ifMatch(`"nope", ` + service.ETag(out)))
			must(t, err)
		})
	}
}

func TestIfMatchStarAndWeakTags(t *testing.T) {
	w := newSocialWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			_, err := op.update(ifMatch("*"))
			must(t, err)
			_, err = op.update(ifMatch(" * "))
			must(t, err)
			tag := service.ETag(op.get(t))
			_, err = op.update(ifMatch("W/" + tag))
			wantPrecondition(t, err)
			_, err = op.update(ifMatch(`W/"x", W/` + tag))
			wantPrecondition(t, err)
		})
	}
}

func TestBadIfMatchIsInvalid(t *testing.T) {
	w := newSocialWorld(t)
	ops := conditionals(t, w)
	for _, bad := range []string{" ", ",", "abc", `"abc`, `abc"`, `W/abc`, `w/"abc"`, `"a"b"`, `"a" "b"`,
		`*, "a"`, `"a",,"b"`, `"a",`, "\"a\x01\"", "**"} {
		for _, op := range ops {
			_, err := op.update(ifMatch(bad))
			wantField(t, err, "if_match")
		}
	}
	for _, good := range []string{`"a"`, `W/"a"`, `""`, ` "a" , W/"b" `, "*", "\"\x80\""} {
		if _, _, err := service.ParseETags(good); err != nil {
			t.Errorf("ParseETags(%q): %v", good, err)
		}
	}
	any, tags, err := service.ParseETags(` "a",W/"b" `)
	if err != nil || any || len(tags) != 2 || tags[0] != `"a"` || tags[1] != `W/"b"` {
		t.Fatalf("ParseETags: %v %q %v", any, tags, err)
	}
	any, tags, err = service.ParseETags("*")
	if err != nil || !any || len(tags) != 0 {
		t.Fatalf("ParseETags(*): %v %q %v", any, tags, err)
	}
}

// barrierStore holds every read of one kind of record until n of them have
// read, so all the concurrent updates compare their tag against the same
// version and only the store's compare-and-swap can stop the losers. Reads
// after the first n (a write that reloads its result) pass straight through.
type barrierStore struct {
	store.Store
	mu   sync.Mutex
	kind string
	left int
	wg   *sync.WaitGroup
}

func (b *barrierStore) arm(kind string, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.kind, b.left, b.wg = kind, n, nil
	if n > 0 {
		b.wg = &sync.WaitGroup{}
		b.wg.Add(n)
	}
}

func (b *barrierStore) wait(kind string) {
	b.mu.Lock()
	var wg *sync.WaitGroup
	if b.kind == kind && b.left > 0 {
		b.left--
		wg = b.wg
	}
	b.mu.Unlock()
	if wg != nil {
		wg.Done()
		wg.Wait()
	}
}

func (b *barrierStore) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	v, err := b.Store.GetTenant(c, id)
	b.wait("tenant")
	return v, err
}

func (b *barrierStore) GetApplication(c context.Context, tenantID, id string) (*domain.Application, error) {
	v, err := b.Store.GetApplication(c, tenantID, id)
	b.wait("application")
	return v, err
}

func (b *barrierStore) GetUser(c context.Context, tenantID, id string) (*domain.User, error) {
	v, err := b.Store.GetUser(c, tenantID, id)
	b.wait("user")
	return v, err
}

func (b *barrierStore) GetRole(c context.Context, tenantID, id string) (*domain.Role, error) {
	v, err := b.Store.GetRole(c, tenantID, id)
	b.wait("role")
	return v, err
}

func (b *barrierStore) GetGroup(c context.Context, tenantID, id string) (*domain.Group, error) {
	v, err := b.Store.GetGroup(c, tenantID, id)
	b.wait("group")
	return v, err
}

func (b *barrierStore) GetUserField(c context.Context, tenantID, id string) (*domain.UserField, error) {
	v, err := b.Store.GetUserField(c, tenantID, id)
	b.wait("user_field")
	return v, err
}

func (b *barrierStore) GetIdentityProvider(c context.Context, tenantID, provider string) (*domain.IdentityProvider, error) {
	v, err := b.Store.GetIdentityProvider(c, tenantID, provider)
	b.wait("idp")
	return v, err
}

func TestConcurrentConditionalUpdates(t *testing.T) {
	const n = 8
	b := &barrierStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, b, withSocial), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			tag := service.ETag(op.get(t))
			b.arm(op.kind, n)
			errs := make(chan error, n)
			var done sync.WaitGroup
			for range n {
				done.Add(1)
				go func() {
					defer done.Done()
					_, err := op.update(ifMatch(tag))
					errs <- err
				}()
			}
			done.Wait()
			b.arm("", 0)
			close(errs)
			ok := 0
			for err := range errs {
				if err == nil {
					ok++
					continue
				}
				wantPrecondition(t, err)
			}
			if ok != 1 {
				t.Fatalf("%d of %d updates with the same tag succeeded, want 1", ok, n)
			}
		})
	}
}

func TestUpdatedAtAlwaysMovesForward(t *testing.T) {
	// The test clock stands still, so every write lands in the same millisecond.
	w := newSocialWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			first := updatedAt(t, op.update)
			second := updatedAt(t, op.update)
			if !second.Equal(first.Add(time.Millisecond)) {
				t.Fatalf("updated_at went from %v to %v, want +1ms", first, second)
			}
		})
	}
	t.Run("ChangePassword", func(t *testing.T) {
		u := w.register("carol@example.com")
		tok := w.login("carol@example.com")
		p, err := w.Svc.Authenticate(ctx, tok.AccessToken)
		must(t, err)
		before, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		must(t, w.Svc.ChangePassword(ctx, p, password, "another long password", meta))
		after, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if !after.UpdatedAt.Equal(before.UpdatedAt.Add(time.Millisecond)) {
			t.Fatalf("updated_at went from %v to %v, want +1ms", before.UpdatedAt, after.UpdatedAt)
		}
	})
}

func updatedAt(t *testing.T, update func(service.Meta) (any, error)) time.Time {
	t.Helper()
	v, err := update(meta)
	must(t, err)
	switch v := v.(type) {
	case *domain.Tenant:
		return v.UpdatedAt
	case *service.ApplicationView:
		return v.UpdatedAt
	case *service.AdminUserView:
		return v.UpdatedAt
	case *service.Profile:
		return v.UpdatedAt
	case *domain.Role:
		return v.UpdatedAt
	case *domain.UserField:
		return v.UpdatedAt
	case *domain.Group:
		return v.UpdatedAt
	case *service.IdentityProviderView:
		return v.UpdatedAt
	}
	t.Fatalf("unexpected %T", v)
	return time.Time{}
}

func TestSetIdentityProviderIfNoneMatch(t *testing.T) {
	w := newSocialWorld(t)
	set := func(provider string, m service.Meta) error {
		_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, provider, service.IdentityProviderInput{ClientID: ptr("cid"), ClientSecret: ptr("s")}, m)
		return err
	}
	noneMatch := func(v string) service.Meta { m := meta; m.IfNoneMatch = v; return m }

	// If-Match on a provider that does not exist yet fails, even with *.
	wantPrecondition(t, set("google", ifMatch("*")))
	wantPrecondition(t, set("google", ifMatch(`"x"`)))
	must(t, set("google", noneMatch("*")))
	wantPrecondition(t, set("google", noneMatch("*")))
	for _, bad := range []string{`"x"`, `W/"x"`, "**", " "} {
		wantField(t, set("github", noneMatch(bad)), "if_none_match")
	}
	list, err := w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
	must(t, err)
	if len(list) != 1 {
		t.Fatalf("providers: %+v", list)
	}
}

// The writes outside the conditional operations also move updated_at forward.
func TestUpdatedAtMovesForwardOnOtherWrites(t *testing.T) {
	plusOne := func(t *testing.T, before, after time.Time) {
		t.Helper()
		if !after.Equal(before.Add(time.Millisecond)) {
			t.Fatalf("updated_at went from %v to %v, want +1ms", before, after)
		}
	}
	t.Run("RotateApplicationSecret", func(t *testing.T) {
		w := newWorld(t, nil)
		a, _, err := w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, w.app.ID, meta)
		must(t, err)
		b, _, err := w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, w.app.ID, meta)
		must(t, err)
		plusOne(t, w.app.UpdatedAt, a.UpdatedAt)
		plusOne(t, a.UpdatedAt, b.UpdatedAt)
	})
	t.Run("ConfirmEmail", func(t *testing.T) {
		w := newWorld(t, func(o *service.Options) {
			o.RequireEmailVerification = true
			o.EmailVerificationURL = "https://app.test/verify?token={token}"
		})
		u := w.register("ada@example.com")
		msg, ok := w.Mail.Last(u.Email)
		if !ok || !strings.Contains(msg.Body, "chv_") {
			t.Fatalf("no verification email: %+v", msg)
		}
		must(t, w.Svc.ConfirmEmail(ctx, strings.TrimSpace(msg.Body[strings.Index(msg.Body, "chv_"):]), meta))
		got, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if !got.EmailVerified {
			t.Fatal("not verified")
		}
		plusOne(t, u.UpdatedAt, got.UpdatedAt)
	})
	t.Run("PasswordRehashOnLogin", func(t *testing.T) {
		st := memory.New()
		weak := testutil.NewEnv(t, st, func(o *service.Options) { o.PBKDF2Iterations = 1000 })
		slug := "acme"
		tn, err := weak.Svc.CreateTenant(ctx, service.TenantInput{Slug: &slug, Name: &slug}, meta)
		must(t, err)
		app, _, err := weak.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("web")}, meta)
		must(t, err)
		u, err := weak.Svc.Register(ctx, app.Application, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
		must(t, err)
		strong := testutil.NewEnv(t, st, func(o *service.Options) { o.PBKDF2Iterations = 4000; o.Clock = weak.Clock.Now })
		_, _, err = strong.Svc.Login(ctx, app.Application, u.Email, password, meta)
		must(t, err)
		got, err := st.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		if !strings.Contains(got.PasswordHash, "$i=4000$") {
			t.Fatal("not rehashed")
		}
		plusOne(t, u.UpdatedAt, got.UpdatedAt)
	})
	t.Run("OPAQUE", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		u := w.register("ada@example.com")
		reset := func() {
			token := w.resetToken(u.Email)
			r := w.resetStart(token)
			must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		}
		// An unverified user's reset verifies the email, then stores the
		// record: two writes.
		reset()
		first := w.user(u.ID)
		if !first.EmailVerified || !first.UpdatedAt.Equal(u.UpdatedAt.Add(2*time.Millisecond)) {
			t.Fatalf("updated_at went from %v to %v, want +2ms", u.UpdatedAt, first.UpdatedAt)
		}
		reset()
		second := w.user(u.ID)
		plusOne(t, first.UpdatedAt, second.UpdatedAt)

		p := w.principal(w.signIn(u.Email, w.record(u.ID)))
		before := w.user(u.ID)
		must(t, w.switchTo(p))
		plusOne(t, before.UpdatedAt, w.user(u.ID).UpdatedAt)

		v, rec := w.signUp("bob@example.com")
		// The answer has the time of the first write: TestOPAQUESignUpAnswersAlike.
		if got := w.user(v.ID); !got.UpdatedAt.Equal(got.CreatedAt.Add(time.Millisecond)) || !got.CreatedAt.Equal(v.UpdatedAt) || rec == nil {
			t.Fatalf("sign-up: stored updated_at %v, created %v, returned %v; want created+1ms stored and created returned", got.UpdatedAt, got.CreatedAt, v.UpdatedAt)
		}
	})
}

// readHookStore runs the hook carried by the context (once per hook) right
// after a GetTenant has read, so a test can pause one caller there.
type readHookStore struct{ store.Store }

type readHook struct {
	once sync.Once
	f    func()
}

type readHookKey struct{}

func (h *readHookStore) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	t, err := h.Store.GetTenant(c, id)
	if hook, ok := c.Value(readHookKey{}).(*readHook); ok {
		hook.once.Do(hook.f)
	}
	return t, err
}

// pauseAfterRead returns a context whose first GetTenant signals read and
// then waits for resume to be closed.
func pauseAfterRead() (c context.Context, read, resume chan struct{}) {
	read, resume = make(chan struct{}), make(chan struct{})
	hook := &readHook{f: func() { close(read); <-resume }}
	return context.WithValue(ctx, readHookKey{}, hook), read, resume
}

// An update without If-Match that read an older version must not land with
// the updated_at a conditional reader has since seen. On a frozen clock: A
// reads T0; B writes T0+1ms; C reads T0+1ms and checks its tag; A writes;
// C writes. A must not write T0+1ms over B (it re-applies onto B's
// version), so C's compare-and-swap fails instead of silently replacing a
// version C never saw.
func TestUnconditionalWriteCannotHideFromIfMatch(t *testing.T) {
	w := &world{Env: testutil.NewEnv(t, &readHookStore{Store: memory.New()}, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	id := w.tenant.ID
	update := func(c context.Context, name string, m service.Meta) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := w.Svc.UpdateTenant(c, id, service.TenantInput{Name: ptr(name)}, m)
			done <- err
		}()
		return done
	}

	ctxA, readA, resumeA := pauseAfterRead()
	doneA := update(ctxA, "a", meta)
	<-readA
	must(t, <-update(ctx, "b", meta))
	tn, err := w.Svc.GetTenant(ctx, id)
	must(t, err)
	ctxC, readC, resumeC := pauseAfterRead()
	doneC := update(ctxC, "c", ifMatch(service.ETag(tn)))
	<-readC
	close(resumeA)
	must(t, <-doneA)
	close(resumeC)
	wantPrecondition(t, <-doneC)
	tn, err = w.Svc.GetTenant(ctx, id)
	must(t, err)
	if tn.Name != "a" {
		t.Fatalf("name %q, want a", tn.Name)
	}
}

// staleStore makes the guarded writes stale: before the first one, interfere
// changes the record behind the service's back (so the real compare-and-swap
// fails once); with always, every guarded write is ErrStale.
type staleStore struct {
	store.Store
	interfere func()
	skip      int // guarded writes to let through before interfering
	always    bool
	writes    atomic.Int64
}

func (s *staleStore) guard() error {
	s.writes.Add(1)
	if f := s.interfere; f != nil {
		if s.skip > 0 {
			s.skip--
		} else {
			s.interfere = nil
			f()
		}
	}
	if s.always {
		return store.ErrStale
	}
	return nil
}

func (s *staleStore) reset(interfere func(), always bool) {
	s.interfere, s.always, s.skip = interfere, always, 0
	s.writes.Store(0)
}

func (s *staleStore) UpdateTenant(c context.Context, t *domain.Tenant, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateTenant(c, t, expect)
}

func (s *staleStore) UpdateApplication(c context.Context, a *domain.Application, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateApplication(c, a, expect)
}

func (s *staleStore) UpdateUser(c context.Context, u *domain.User, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateUser(c, u, expect)
}

func (s *staleStore) UpdateRole(c context.Context, r *domain.Role, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateRole(c, r, expect)
}

func (s *staleStore) UpdateGroup(c context.Context, g *domain.Group, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateGroup(c, g, expect)
}

func (s *staleStore) UpdateUserField(c context.Context, f *domain.UserField, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.UpdateUserField(c, f, expect)
}

func (s *staleStore) SetRolePermissions(c context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.SetRolePermissions(c, tenantID, roleID, names, at, expect)
}

func (s *staleStore) SetOPAQUERecord(c context.Context, r *domain.OPAQUERecord, at, expect time.Time) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.SetOPAQUERecord(c, r, at, expect)
}

func (s *staleStore) PutIdentityProvider(c context.Context, p *domain.IdentityProvider, cond store.PutCondition) error {
	if err := s.guard(); err != nil {
		return err
	}
	return s.Store.PutIdentityProvider(c, p, cond)
}

// bump moves a record's updated_at on by a second directly in the store, as
// a write from another instance would.
func bump(t *testing.T, st store.Store, w *world, kind string, read func(*testing.T) any) func() {
	return func() {
		ms := time.Second
		switch v := read(t).(type) {
		case *domain.Tenant:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateTenant(ctx, v, time.Time{}))
		case *service.ApplicationView:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateApplication(ctx, v.Application, time.Time{}))
		case *service.AdminUserView:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateUser(ctx, v.User, time.Time{}))
		case *service.Profile:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateUser(ctx, v.User, time.Time{}))
		case *domain.Role:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateRole(ctx, v, time.Time{}))
		case *domain.UserField:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateUserField(ctx, v, time.Time{}))
		case *domain.Group:
			v.UpdatedAt = v.UpdatedAt.Add(ms)
			must(t, st.UpdateGroup(ctx, v, time.Time{}))
		case *service.IdentityProviderView:
			p, err := st.GetIdentityProvider(ctx, w.tenant.ID, v.Provider)
			must(t, err)
			p.UpdatedAt = p.UpdatedAt.Add(ms)
			must(t, st.PutIdentityProvider(ctx, p, store.PutCondition{}))
		default:
			t.Fatalf("unexpected %T", v)
		}
	}
}

func newStaleWorld(t *testing.T) (*world, *staleStore, store.Store) {
	inner := memory.New()
	s := &staleStore{Store: inner}
	w := &world{Env: testutil.NewEnv(t, s, withSocial), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, s, inner
}

func TestUnconditionalUpdateRetriesOnStale(t *testing.T) {
	w, s, inner := newStaleWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			moved := bump(t, inner, w, op.kind, op.get)
			var bumped time.Time
			s.reset(func() { moved(); bumped = updatedAtOf(t, op.get(t)) }, false)
			out, err := op.update(meta)
			must(t, err)
			if n := s.writes.Load(); n != 2 {
				t.Fatalf("%d writes, want 2", n)
			}
			// Re-applied onto the fresh record: updated_at follows the
			// other write's, not the version first read.
			if got := updatedAtOf(t, out); !got.Equal(bumped.Add(time.Millisecond)) {
				t.Fatalf("updated_at %v, want %v", got, bumped.Add(time.Millisecond))
			}
			if service.ETag(out) != service.ETag(op.get(t)) {
				t.Fatal("the returned record is not the stored one")
			}
		})
	}
	t.Run("UpdateUser keeps the other change", func(t *testing.T) {
		u := w.register("eve@example.com")
		s.reset(func() {
			v, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
			must(t, err)
			v.EmailVerified, v.UpdatedAt = true, v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateUser(ctx, v, time.Time{}))
		}, false)
		got, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Name: ptr("Eve")}, meta)
		must(t, err)
		if got.Name != "Eve" || !got.EmailVerified {
			t.Fatalf("lost a change: %+v", got)
		}
	})
	t.Run("SetRolePermissions keeps the other change", func(t *testing.T) {
		_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "x:read", "", meta)
		must(t, err)
		r, err := w.Svc.CreateRole(ctx, w.tenant.ID, "auditor", "", nil, meta)
		must(t, err)
		s.reset(func() {
			v, err := inner.GetRole(ctx, w.tenant.ID, r.ID)
			must(t, err)
			v.Description, v.UpdatedAt = "changed", v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateRole(ctx, v, time.Time{}))
		}, false)
		got, err := w.Svc.SetRolePermissions(ctx, w.tenant.ID, r.ID, []string{"x:read"}, meta)
		must(t, err)
		if got.Description != "changed" || len(got.Permissions) != 1 {
			t.Fatalf("lost a change: %+v", got)
		}
	})
	t.Run("ChangePassword", func(t *testing.T) {
		u := w.register("fay@example.com")
		p, err := w.Svc.Authenticate(ctx, w.login(u.Email).AccessToken)
		must(t, err)
		s.reset(func() {
			v, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
			must(t, err)
			v.Name, v.UpdatedAt = "Fay", v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateUser(ctx, v, time.Time{}))
		}, false)
		must(t, w.Svc.ChangePassword(ctx, p, password, "another long password", meta))
		if n := s.writes.Load(); n != 2 {
			t.Fatalf("%d writes, want 2", n)
		}
		got, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if got.Name != "Fay" {
			t.Fatalf("lost the other change: %+v", got)
		}
		_, _, err = w.Svc.Login(ctx, w.app, u.Email, "another long password", meta)
		must(t, err)
	})
	t.Run("ChangePassword never overwrites another password", func(t *testing.T) {
		u := w.register("gil@example.com")
		p, err := w.Svc.Authenticate(ctx, w.login(u.Email).AccessToken)
		must(t, err)
		s.reset(func() {
			v, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
			must(t, err)
			v.PasswordHash, v.UpdatedAt = "set-elsewhere", v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateUser(ctx, v, time.Time{}))
		}, false)
		err = w.Svc.ChangePassword(ctx, p, password, "another long password", meta)
		wantConflict(t, err)
		got, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if got.PasswordHash != "set-elsewhere" {
			t.Fatal("the other password was overwritten")
		}
	})
}

func TestUnconditionalUpdateGivesUpAfterThreeTries(t *testing.T) {
	w, s, _ := newStaleWorld(t)
	for _, op := range conditionals(t, w) {
		t.Run(op.name, func(t *testing.T) {
			before := service.ETag(op.get(t))
			s.reset(nil, true)
			_, err := op.update(meta)
			s.always = false
			wantConflict(t, err)
			if n := s.writes.Load(); n != 3 {
				t.Fatalf("%d writes, want 3", n)
			}
			if service.ETag(op.get(t)) != before {
				t.Fatal("the record changed")
			}
			// With If-Match, a stale write is final: one write, 412.
			s.reset(nil, true)
			_, err = op.update(ifMatch(before))
			s.always = false
			wantPrecondition(t, err)
			if n := s.writes.Load(); n != 1 {
				t.Fatalf("%d writes with If-Match, want 1", n)
			}
		})
	}
	t.Run("ChangePassword", func(t *testing.T) {
		u := w.register("hal@example.com")
		p, err := w.Svc.Authenticate(ctx, w.login(u.Email).AccessToken)
		must(t, err)
		audits := w.events("user.password.changed")
		s.reset(nil, true)
		err = w.Svc.ChangePassword(ctx, p, password, "another long password", meta)
		s.always = false
		wantConflict(t, err)
		if n := s.writes.Load(); n != 3 {
			t.Fatalf("%d writes, want 3", n)
		}
		if w.events("user.password.changed") != audits {
			t.Fatal("a failed change was audited")
		}
		_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
		must(t, err)
	})
}

func wantConflict(t *testing.T, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Kind != domain.KindConflict || de.Code != "conflict" {
		t.Fatalf("got %v, want conflict", err)
	}
}

func updatedAtOf(t *testing.T, v any) time.Time {
	t.Helper()
	return updatedAt(t, func(service.Meta) (any, error) { return v, nil })
}

// renameUser changes a user's name directly in the store, moving updated_at
// on by a second, as another request would.
func renameUser(t *testing.T, st store.Store, tenantID, id, name string) func() {
	return func() {
		v, err := st.GetUser(ctx, tenantID, id)
		must(t, err)
		v.Name, v.UpdatedAt = name, v.UpdatedAt.Add(time.Second)
		must(t, st.UpdateUser(ctx, v, time.Time{}))
	}
}

// Each of these writes is a compare-and-swap: a change that lands between
// its read and its write makes it retry on the fresh record (the change is
// kept), or skip, never overwrite. A zero expect would write once over it.
func TestOtherWritesAreCompareAndSwap(t *testing.T) {
	t.Run("RotateApplicationSecret", func(t *testing.T) {
		w, s, inner := newStaleWorld(t)
		s.reset(func() {
			a, err := inner.GetApplication(ctx, w.tenant.ID, w.app.ID)
			must(t, err)
			a.Name, a.UpdatedAt = "renamed", a.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateApplication(ctx, a, time.Time{}))
		}, false)
		a, secret, err := w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, w.app.ID, meta)
		must(t, err)
		if n := s.writes.Load(); n != 2 || a.Name != "renamed" {
			t.Fatalf("%d writes, name %q; want 2 writes keeping the other change", n, a.Name)
		}
		_, err = w.Svc.AuthenticateClient(ctx, a.ClientID, secret, "", true)
		must(t, err)
	})
	t.Run("ConfirmEmail", func(t *testing.T) {
		inner := memory.New()
		s := &staleStore{Store: inner}
		w := &world{Env: testutil.NewEnv(t, s, func(o *service.Options) {
			o.RequireEmailVerification = true
			o.EmailVerificationURL = "https://app.test/verify?token={token}"
		}), t: t}
		w.tenant, w.app, w.secret = w.newTenant("acme")
		u := w.register("ada@example.com")
		msg, _ := w.Mail.Last(u.Email)
		token := strings.TrimSpace(msg.Body[strings.Index(msg.Body, "chv_"):])
		s.reset(renameUser(t, inner, w.tenant.ID, u.ID, "Renamed"), false)
		must(t, w.Svc.ConfirmEmail(ctx, token, meta))
		got, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if n := s.writes.Load(); n != 2 || got.Name != "Renamed" || !got.EmailVerified {
			t.Fatalf("%d writes, %+v; want 2 writes, verified, keeping the other change", n, got)
		}
	})
	t.Run("PasswordRehashSkipsOnStale", func(t *testing.T) {
		inner := memory.New()
		s := &staleStore{Store: inner}
		weak := testutil.NewEnv(t, s, func(o *service.Options) { o.PBKDF2Iterations = 1000 })
		slug := "acme"
		tn, err := weak.Svc.CreateTenant(ctx, service.TenantInput{Slug: &slug, Name: &slug}, meta)
		must(t, err)
		app, _, err := weak.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("web")}, meta)
		must(t, err)
		u, err := weak.Svc.Register(ctx, app.Application, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
		must(t, err)
		strong := testutil.NewEnv(t, s, func(o *service.Options) { o.PBKDF2Iterations = 4000; o.Clock = weak.Clock.Now })
		s.reset(renameUser(t, inner, tn.ID, u.ID, "Renamed"), false)
		_, _, err = strong.Svc.Login(ctx, app.Application, u.Email, password, meta)
		must(t, err) // the sign-in goes on
		got, err := inner.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		if n := s.writes.Load(); n != 1 || got.Name != "Renamed" || strings.Contains(got.PasswordHash, "$i=4000$") {
			t.Fatalf("%d writes, %+v; want the rehash skipped (1 write) and the other change kept", n, got)
		}
		// The next sign-in rehashes.
		_, _, err = strong.Svc.Login(ctx, app.Application, u.Email, password, meta)
		must(t, err)
		got, err = inner.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		if !strings.Contains(got.PasswordHash, "$i=4000$") || got.Name != "Renamed" {
			t.Fatalf("not rehashed later: %+v", got)
		}
	})
	t.Run("CreateRolePermissions", func(t *testing.T) {
		w, s, inner := newStaleWorld(t)
		_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "x:read", "", meta)
		must(t, err)
		var created string
		s.reset(func() {
			list, _, err := inner.ListRoles(ctx, w.tenant.ID, store.Page{})
			must(t, err)
			for _, r := range list {
				if r.Name == "auditor" {
					created = r.ID
					r.Description, r.UpdatedAt = "edited", r.UpdatedAt.Add(time.Second)
					must(t, inner.UpdateRole(ctx, r, time.Time{}))
				}
			}
		}, false)
		r, err := w.Svc.CreateRole(ctx, w.tenant.ID, "auditor", "", []string{"x:read"}, meta)
		must(t, err)
		if n := s.writes.Load(); n != 2 || r.ID != created || r.Description != "edited" || len(r.Permissions) != 1 {
			t.Fatalf("%d writes, %+v; want 2 writes keeping the other edit", n, r)
		}
		// When it keeps changing, the request fails with conflict, and a
		// role someone else has edited is not deleted.
		s.reset(func() {
			list, _, err := inner.ListRoles(ctx, w.tenant.ID, store.Page{})
			must(t, err)
			for _, r := range list {
				if r.Name == "watcher" {
					created = r.ID
					r.Description, r.UpdatedAt = "edited", r.UpdatedAt.Add(time.Second)
					must(t, inner.UpdateRole(ctx, r, time.Time{}))
				}
			}
			s.always = true
		}, false)
		_, err = w.Svc.CreateRole(ctx, w.tenant.ID, "watcher", "", []string{"x:read"}, meta)
		s.always = false
		wantConflict(t, err)
		if _, err := inner.GetRole(ctx, w.tenant.ID, created); err != nil {
			t.Fatalf("the edited role was deleted: %v", err)
		}
		// A role no one else touched is still removed when its permissions
		// are refused.
		_, err = w.Svc.CreateRole(ctx, w.tenant.ID, "lonely", "", []string{"no:such"}, meta)
		wantField(t, err, "permissions")
		list, _, err := inner.ListRoles(ctx, w.tenant.ID, store.Page{})
		must(t, err)
		for _, r := range list {
			if r.Name == "lonely" {
				t.Fatal("the refused role was kept")
			}
		}
	})
}

func newStaleOPAQUEWorld(t *testing.T) (*opaqueWorld, *staleStore, store.Store) {
	t.Helper()
	inner := memory.New()
	s := &staleStore{Store: inner}
	p, st := &stubPake{}, &countingStore{Store: s}
	env := testutil.NewEnv(t, st, func(o *service.Options) { o.OPAQUE, o.OPAQUEKey = p, opaqueKey })
	w := &opaqueWorld{world: &world{Env: env, t: t}, pake: p, st: st}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, s, inner
}

// The OPAQUE writes of a password are compare-and-swaps on the user: another
// change is kept, and another password is never overwritten.
func TestOPAQUEWritesAreCompareAndSwap(t *testing.T) {
	t.Run("reset verifies the email on a fresh read", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		u := w.register("ada@example.com")
		token := w.resetToken(u.Email)
		r := w.resetStart(token)
		s.reset(renameUser(t, inner, w.tenant.ID, u.ID, "Renamed"), false)
		must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		got := w.user(u.ID)
		// UpdateUser stale, UpdateUser, SetOPAQUERecord.
		if n := s.writes.Load(); n != 3 || got.Name != "Renamed" || !got.EmailVerified || got.PasswordHash != w.record(u.ID).PasswordHash() {
			t.Fatalf("%d writes, %+v; want 3 writes keeping the other change", n, got)
		}
	})
	t.Run("reset record write retries on a fresh read", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		u := w.register("ada@example.com")
		_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{EmailVerified: ptr(true)}, meta)
		must(t, err)
		token := w.resetToken(u.Email)
		r := w.resetStart(token)
		s.reset(renameUser(t, inner, w.tenant.ID, u.ID, "Renamed"), false)
		must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		got := w.user(u.ID)
		if n := s.writes.Load(); n != 2 || got.Name != "Renamed" || got.PasswordHash != w.record(u.ID).PasswordHash() {
			t.Fatalf("%d writes, %+v; want 2 writes keeping the other change", n, got)
		}
	})
	t.Run("reset never overwrites another password", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		u := w.register("ada@example.com")
		_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{EmailVerified: ptr(true)}, meta)
		must(t, err)
		token := w.resetToken(u.Email)
		r := w.resetStart(token)
		s.reset(func() {
			v, err := inner.GetUser(ctx, w.tenant.ID, u.ID)
			must(t, err)
			v.PasswordHash, v.UpdatedAt = "set-elsewhere", v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateUser(ctx, v, time.Time{}))
		}, false)
		wantConflict(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		if got := w.user(u.ID); got.PasswordHash != "set-elsewhere" {
			t.Fatalf("the other password was overwritten: %q", got.PasswordHash)
		}
	})
	t.Run("register finish retries on a fresh read", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		u, rec := w.registered("ada@example.com")
		p := w.principal(w.signIn(u.Email, rec))
		s.reset(renameUser(t, inner, w.tenant.ID, u.ID, "Renamed"), false)
		must(t, w.switchTo(p))
		got := w.user(u.ID)
		if n := s.writes.Load(); n != 2 || got.Name != "Renamed" || got.PasswordHash != w.record(u.ID).PasswordHash() {
			t.Fatalf("%d writes, %+v; want 2 writes keeping the other change", n, got)
		}
	})
	t.Run("sign-up retries on a fresh read", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Name: "Bob"}, reg1, meta)
		must(t, err)
		s.reset(func() {
			v, err := inner.GetUserByEmail(ctx, w.tenant.ID, "bob@example.com")
			must(t, err)
			renameUser(t, inner, w.tenant.ID, v.ID, "Renamed")()
		}, false)
		u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		must(t, err)
		got := w.user(u.ID)
		if n := s.writes.Load(); n != 2 || got.Name != "Renamed" || got.PasswordHash != w.record(u.ID).PasswordHash() {
			t.Fatalf("%d writes, %+v; want 2 writes keeping the other change", n, got)
		}
	})
	t.Run("sign-up deletes the user when the retries run out", func(t *testing.T) {
		// The hash sign-up set is still on the user, and names a record
		// that was never stored: that user could never sign in.
		w, s, _ := newStaleOPAQUEWorld(t)
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Name: "Bob"}, reg1, meta)
		must(t, err)
		s.reset(nil, true)
		_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		wantConflict(t, err)
		if n := s.writes.Load(); n != 3 {
			t.Fatalf("%d record writes, want 3", n)
		}
		if _, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, "bob@example.com"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("a user without a record was left behind: %v", err)
		}
		if w.events("user.registered") != 0 {
			t.Fatal("a failed sign-up was audited")
		}
		s.reset(nil, false)
		again, err := w.signUpFinish(r)
		wantUsed(t, "after a failed finish", again, err)
		u, err := w.signUpFinish(w.signUpStart("bob@example.com"))
		must(t, err)
		if got := w.user(u.ID); got.PasswordHash != w.record(u.ID).PasswordHash() {
			t.Fatalf("started again, %+v; want the record's hash", got)
		}
	})
	t.Run("sign-up keeps a user whose password another request set", func(t *testing.T) {
		w, s, inner := newStaleOPAQUEWorld(t)
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Name: "Bob"}, reg1, meta)
		must(t, err)
		s.reset(func() {
			v, err := inner.GetUserByEmail(ctx, w.tenant.ID, "bob@example.com")
			must(t, err)
			v.PasswordHash, v.UpdatedAt = "set-elsewhere", v.UpdatedAt.Add(time.Second)
			must(t, inner.UpdateUser(ctx, v, time.Time{}))
		}, false)
		_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		wantConflict(t, err)
		got, err := inner.GetUserByEmail(ctx, w.tenant.ID, "bob@example.com")
		if err != nil || got.PasswordHash != "set-elsewhere" {
			t.Fatalf("got %+v, %v; want the user kept with the other password", got, err)
		}
	})
}

// writeCAS retries only the store's stale signal, not the service's own
// precondition_failed, which has the same code.
func TestWriteCASRetriesOnlyTheStoreStale(t *testing.T) {
	calls := 0
	err := service.WriteCAS(false, func() error { calls++; return service.ErrPreconditionFailed })
	if calls != 1 || err != error(service.ErrPreconditionFailed) {
		t.Fatalf("%d calls, %v; want the precondition answer after 1 call", calls, err)
	}
	calls = 0
	err = service.WriteCAS(false, func() error { calls++; return fmt.Errorf("wrapped: %w", store.ErrStale) })
	if calls != 3 {
		t.Fatalf("%d calls, want 3", calls)
	}
	wantConflict(t, err)
	calls = 0
	err = service.WriteCAS(true, func() error { calls++; return store.ErrStale })
	if calls != 1 {
		t.Fatalf("%d calls with a precondition, want 1", calls)
	}
	wantPrecondition(t, err)
}

// TestProfileETagCoversRoles: the profile tag changes when the user gets a
// role or one of their roles a permission, and UpdateProfile refuses the
// tag from before; the user's own tag is untouched by either.
func TestProfileETagCoversRoles(t *testing.T) {
	w := newSocialWorld(t)
	tn := w.tenant
	u := w.register("ada@example.com")
	p := &service.Principal{TenantID: tn.ID, UserID: u.ID}
	profile := func() string {
		pr, err := w.Svc.GetProfile(ctx, p)
		must(t, err)
		return service.ProfileETag(pr)
	}
	userTag := func() string {
		got, err := w.Svc.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		return service.ETag(got)
	}
	t0, user0 := profile(), userTag()
	role, err := w.Svc.CreateRole(ctx, tn.ID, "editor", "", nil, meta)
	must(t, err)
	must(t, w.Svc.AssignRole(ctx, tn.ID, u.ID, role.ID, meta))
	t1 := profile()
	if t1 == t0 {
		t.Fatal("a role assigned did not change the profile tag")
	}
	_, err = w.Svc.CreatePermission(ctx, tn.ID, "docs:write", "", meta)
	must(t, err)
	_, err = w.Svc.SetRolePermissions(ctx, tn.ID, role.ID, []string{"docs:write"}, meta)
	must(t, err)
	t2 := profile()
	if t2 == t1 {
		t.Fatal("a permission added to the user's role did not change the profile tag")
	}
	if userTag() != user0 {
		t.Fatal("roles changed the user's own tag")
	}
	for _, stale := range []string{t0, t1, user0} {
		_, err := w.Svc.UpdateProfile(ctx, p, service.ProfileInput{Name: ptr("Ada R")}, ifMatch(stale))
		wantPrecondition(t, err)
	}
	pr, err := w.Svc.UpdateProfile(ctx, p, service.ProfileInput{Name: ptr("Ada R")}, ifMatch(t2))
	must(t, err)
	if service.ProfileETag(pr) != profile() || len(pr.Permissions) != 1 || pr.Permissions[0] != "docs:write" {
		t.Fatalf("UpdateProfile returned %+v, tag %s; a read gives %s", pr, service.ProfileETag(pr), profile())
	}
}
