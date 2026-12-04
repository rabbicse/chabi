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
	kind   string // the record kind the write reads: tenant, application, user, role, idp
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

// conditionals returns the seven writes that take If-Match, each on its own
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
		{"UpdateProfile", "user",
			func(t *testing.T) any { return got(w.Svc.GetUser(ctx, tn.ID, self.ID)) },
			func(m service.Meta) (any, error) {
				return w.Svc.UpdateProfile(ctx, &service.Principal{TenantID: tn.ID, UserID: self.ID}, next(), m)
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
	case *domain.Application:
		return v.UpdatedAt
	case *domain.User:
		return v.UpdatedAt
	case *domain.Role:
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
		u, err := weak.Svc.Register(ctx, app, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
		must(t, err)
		strong := testutil.NewEnv(t, st, func(o *service.Options) { o.PBKDF2Iterations = 4000; o.Clock = weak.Clock.Now })
		_, _, err = strong.Svc.Login(ctx, app, u.Email, password, meta)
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
		if !w.user(v.ID).UpdatedAt.Equal(v.UpdatedAt.Add(time.Millisecond)) || rec == nil {
			t.Fatalf("sign-up: updated_at %v, created %v, want +1ms", w.user(v.ID).UpdatedAt, v.UpdatedAt)
		}
	})
}
