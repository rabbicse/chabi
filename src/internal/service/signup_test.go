package service_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// closeSignUp sets the tenant's sign_up to invited.
func (w *world) closeSignUp() {
	w.t.Helper()
	w.setPolicy(w.tenant.ID, service.TenantPolicyInput{SignUp: ptr(domain.SignUpInvited)})
}

// wantClosed fails unless err is exactly the sign_up_closed answer, which is
// the same whoever asks: nothing in it may depend on the address.
func wantClosed(t *testing.T, what string, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatalf("%s: got %v, want sign_up_closed", what, err)
	}
	want := &domain.Error{Kind: domain.KindForbidden, Code: "sign_up_closed",
		Message: "sign-up is closed; if you have an account, sign in and link this provider"}
	if !reflect.DeepEqual(de, want) {
		t.Fatalf("%s: got %+v, want %+v", what, de, want)
	}
}

// untouched returns a check that no user, mail or registration event was
// added since it was called.
func (w *world) untouched() func(what string) {
	w.t.Helper()
	users, mails, registered, duplicates := w.userCount(), len(w.Mail.Messages), w.events("user.registered"), w.events("user.register.duplicate")
	return func(what string) {
		w.t.Helper()
		if n := w.userCount(); n != users {
			w.t.Fatalf("%s: %d users, want %d", what, n, users)
		}
		if n := len(w.Mail.Messages); n != mails {
			w.t.Fatalf("%s: %d mails, want %d", what, n, mails)
		}
		if w.events("user.registered") != registered || w.events("user.register.duplicate") != duplicates {
			w.t.Fatalf("%s: a registration was audited", what)
		}
	}
}

func (w *world) legacySignUp(username, email string) error {
	enc := base64.RawURLEncoding.EncodeToString
	_, err := w.Svc.LegacyRegister(ctx, w.app, username, email, enc(security.RandomBytes(16)), enc(security.RandomBytes(32)), meta)
	return err
}

// TestSignUpClosedRegister: the answer is the same for a new address, a taken
// one and input that is not valid, with and without required verification,
// where a taken address otherwise gets a mail.
func TestSignUpClosedRegister(t *testing.T) {
	for name, verify := range map[string]bool{"verification_off": false, "verification_required": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, func(o *service.Options) { o.RequireEmailVerification = verify })
			w.register("ada@example.com")
			w.closeSignUp()
			same := w.untouched()
			for what, in := range map[string]service.RegisterInput{
				"a new address":     {Email: "bob@example.com", Password: password, Name: "Bob"},
				"a taken address":   {Email: "ada@example.com", Password: password, Name: "Ada"},
				"a weak password":   {Email: "bob@example.com", Password: "x", Name: "Bob"},
				"an address not ok": {Email: "nobody", Password: password, Name: "Bob"},
				"a wrong field":     {Email: "bob@example.com", Password: password, Fields: sent("nothing", "5")},
			} {
				u, err := w.Svc.Register(ctx, w.app, in, meta)
				wantClosed(t, what, err)
				if u != nil {
					t.Fatalf("%s: a refusal returned a user", what)
				}
				same(what)
			}
		})
	}
}

func TestSignUpClosedOPAQUEStart(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.register("ada@example.com")
	w.closeSignUp()
	same := w.untouched()
	for _, email := range []string{"bob@example.com", "ada@example.com", "nobody"} {
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: "Bob"}, reg1, meta)
		wantClosed(t, email, err)
		if r != nil {
			t.Fatalf("%s: a refusal returned a registration", email)
		}
		same(email)
	}
	_, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Fields: sent("nothing", "5")}, reg1, meta)
	wantClosed(t, "a wrong field", err)
}

// TestSignUpClosedOPAQUEFinish: a sign-up started while sign-up was open
// cannot end after it was closed.
func TestSignUpClosedOPAQUEFinish(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.register("ada@example.com")
	start := func(email string) *service.OPAQUERegistration {
		t.Helper()
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: "Bob"}, reg1, meta)
		must(t, err)
		return r
	}
	fresh, taken := start("bob@example.com"), start("ada@example.com")
	w.closeSignUp()
	same := w.untouched()
	for what, r := range map[string]*service.OPAQUERegistration{"a new address": fresh, "a taken address": taken} {
		u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		wantClosed(t, what, err)
		if u != nil {
			t.Fatalf("%s: a refusal returned a user", what)
		}
		same(what)
	}
	_, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, "not-a-registration", []byte("garbage"), meta)
	wantClosed(t, "a registration that is not valid", err)
}

// TestSignUpClosedSocial: a provider account that is not linked gets one
// answer, whether or not its address has an account, and the address is not
// even looked up. A linked account still signs in.
func TestSignUpClosedSocial(t *testing.T) {
	for name, allowSignUp := range map[string]bool{"provider_allows_sign_up": true, "provider_does_not": false} {
		t.Run(name, func(t *testing.T) {
			st := &countingStore{Store: memory.New()}
			w := newSocialSignInWorldOn(t, st)
			w.configure(w.tenant.ID, "google", allowSignUp)
			w.configure(w.tenant.ID, "github", allowSignUp)
			ada := w.register("ada@example.com") // has an account, not linked
			carol := w.register("carol@example.com")
			w.link(carol.ID, "google", "g-carol")
			w.closeSignUp()
			same := w.untouched()
			for what, user := range map[string]any{"a taken address": googleAda, "a new address": githubGrace} {
				st.take()
				tok, u, err := w.signInWith(w.app, user)
				wantClosed(t, what, err)
				if tok != nil || u != nil {
					t.Fatalf("%s: a refusal returned a user", what)
				}
				if calls := st.take(); slices.Contains(calls, "GetUserByEmail") {
					t.Fatalf("%s: the address was looked up: %v", what, calls)
				}
				same(what)
			}
			if ids, err := w.Store.ListExternalIdentities(ctx, w.tenant.ID, ada.ID); err != nil || len(ids) != 0 {
				t.Fatalf("an identity was linked: %+v, %v", ids, err)
			}
			if n := w.failures(w.tenant.ID, "sign_up_closed"); n != 2 {
				t.Fatalf("%d sign_up_closed audits, want 2", n)
			}

			tok, u, err := w.signInWith(w.app, socialtest.GoogleUser{Sub: "g-carol", Email: "carol@example.com", Name: "Carol", EmailVerified: true})
			must(t, err)
			if tok == nil || u.ID != carol.ID {
				t.Fatalf("the linked account signed in %+v", u)
			}
		})
	}
}

// TestSignUpClosedGenericProvider: a provider that the tenant named gets the
// same answer as Google and GitHub, whatever its own sign-up settings, and
// for a new address as for one that has an account.
func TestSignUpClosedGenericProvider(t *testing.T) {
	for name, trust := range map[string]bool{"email_trusted": true, "email_not_trusted": false} {
		t.Run(name, func(t *testing.T) {
			w := newGenericWorld(t)
			w.configureOIDC("acme-sso", nil)
			// Written into the store: the service refuses sign-up without trust.
			p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
			must(t, err)
			p.AllowSignUp, p.TrustEmailVerified = true, trust
			must(t, w.Store.PutIdentityProvider(ctx, p, store.PutCondition{}))
			ada := w.register("ada@example.com") // has an account, not linked
			w.closeSignUp()
			same := w.untouched()
			for _, c := range []struct {
				what string
				user socialtest.OIDCUser
			}{
				{"a new address", socialtest.OIDCUser{Sub: "s-grace", Email: "grace@example.com", Name: "Grace", EmailVerified: true}},
				{"a new address, not verified", socialtest.OIDCUser{Sub: "s-alan", Email: "alan@example.com", Name: "Alan", EmailVerified: false}},
				{"a taken address", oidcAda},
			} {
				tok, u, err := w.signInAt(w.app, "acme-sso", c.user)
				wantClosed(t, c.what, err)
				if tok != nil || u != nil {
					t.Fatalf("%s: a refusal returned a user", c.what)
				}
				same(c.what)
			}
			if ids, err := w.Store.ListExternalIdentities(ctx, w.tenant.ID, ada.ID); err != nil || len(ids) != 0 {
				t.Fatalf("an identity was linked: %+v, %v", ids, err)
			}
			if n := w.failures(w.tenant.ID, "sign_up_closed"); n != 3 {
				t.Fatalf("%d sign_up_closed audits, want 3", n)
			}
		})
	}
}

func TestSignUpClosedLegacy(t *testing.T) {
	w := newWorld(t, nil)
	must(t, w.legacySignUp("ada", "ada@example.com"))
	w.closeSignUp()
	same := w.untouched()
	for what, in := range map[string][2]string{
		"a new user":       {"bob", "bob@example.com"},
		"a taken username": {"ada", "new@example.com"},
		"a taken address":  {"adb", "ada@example.com"},
		"a bad username":   {"!", "bob@example.com"},
	} {
		wantClosed(t, what, w.legacySignUp(in[0], in[1]))
		same(what)
	}
}

// TestSignUpClosedAllowsAdminCreate: closing sign-up leaves everything else:
// administrators create users, and existing users sign in.
func TestSignUpClosedAllowsAdminCreate(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	w.closeSignUp()
	u, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr("bob@example.com"), Password: ptr(password), Name: ptr("Bob")}, meta)
	must(t, err)
	if u.Email != "bob@example.com" {
		t.Fatalf("created %+v", u)
	}
	w.login("bob@example.com")
	w.login("ada@example.com")
}

// TestSignUpClosedIsPerTenant: another tenant's sign-up stays open.
func TestSignUpClosedIsPerTenant(t *testing.T) {
	w := newWorld(t, nil)
	_, other, _ := w.newTenant("beta")
	w.closeSignUp()
	_, err := w.Svc.Register(ctx, other, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
	must(t, err)
}

// signUpLookup is a shared cache that is out of date: it says signUp for
// every tenant.
type signUpLookup struct {
	store.Store
	signUp string
}

func (l signUpLookup) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	t, err := l.Store.GetTenant(c, id)
	if err != nil {
		return nil, err
	}
	cp := *t
	cp.SignUp = l.signUp
	return &cp, nil
}

// TestSignUpClosedIgnoresTheCache: the setting is read from the main
// database, so closing and opening both work at once, whatever a cached
// tenant says.
func TestSignUpClosedIgnoresTheCache(t *testing.T) {
	newCachedWorld := func(t *testing.T, cached string) *world {
		st := memory.New()
		return newWorldOn(t, st, func(o *service.Options) { o.Lookup = signUpLookup{st, cached} })
	}
	t.Run("closed", func(t *testing.T) {
		w := newCachedWorld(t, domain.SignUpOpen)
		w.closeSignUp()
		_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
		wantClosed(t, "the cache says open", err)
	})
	t.Run("open", func(t *testing.T) {
		w := newCachedWorld(t, domain.SignUpInvited)
		w.register("ada@example.com")
	})
}

// TestSignUpUnknownValueIsClosed: a value stored by a later version is not
// taken as open. An empty one, from before the setting, is.
func TestSignUpUnknownValueIsClosed(t *testing.T) {
	w := newWorld(t, nil)
	set := func(v string) {
		t.Helper()
		tn := w.storedTenant(w.tenant.ID)
		tn.SignUp = v
		must(t, w.Store.UpdateTenant(ctx, tn, tn.UpdatedAt))
	}
	set("something-new")
	_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
	wantClosed(t, "an unknown value", err)
	p, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	if p.SignUp != "something-new" || p.Effective.SignUp != domain.SignUpInvited {
		t.Fatalf("stored %q, effective %q; want something-new and invited", p.SignUp, p.Effective.SignUp)
	}
	set("")
	w.register("ada@example.com")
}

// failingTenants fails every read of a tenant while down is set.
type failingTenants struct {
	store.Store
	down bool
}

var errTenantRead = errors.New("the tenant cannot be read")

func (s *failingTenants) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	if s.down {
		return nil, errTenantRead
	}
	return s.Store.GetTenant(c, id)
}

// TestSignUpFailsClosed: if the tenant cannot be read, no path signs up.
func TestSignUpFailsClosed(t *testing.T) {
	t.Run("register_and_legacy", func(t *testing.T) {
		st := &failingTenants{Store: memory.New()}
		w := newWorldOn(t, st, nil)
		same := w.untouched()
		st.down = true
		_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password}, meta)
		wantErr(t, err, errTenantRead)
		wantErr(t, w.legacySignUp("ada", "ada@example.com"), errTenantRead)
		same("a failed read")
	})
	t.Run("opaque", func(t *testing.T) {
		st := &failingTenants{Store: memory.New()}
		w := newOPAQUEWorldOn(t, st)
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada"}, reg1, meta)
		must(t, err)
		same := w.untouched()
		st.down = true
		_, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Name: "Bob"}, reg1, meta)
		wantErr(t, err, errTenantRead)
		_, err = w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		wantErr(t, err, errTenantRead)
		same("a failed read")
	})
	t.Run("social", func(t *testing.T) {
		st := &failingTenants{Store: memory.New()}
		w := newSocialSignInWorldOn(t, st)
		w.configure(w.tenant.ID, "google", true)
		code, state := w.consent(w.start(w.app, "google"), googleAda)
		same := w.untouched()
		st.down = true
		_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
		wantErr(t, err, errTenantRead)
		same("a failed read")
	})
}

func TestTenantPolicySignUp(t *testing.T) {
	w := newWorld(t, policyServer)
	if w.tenant.SignUp != domain.SignUpOpen || service.ETag(w.tenant) != service.ETag(w.storedTenant(w.tenant.ID)) {
		t.Fatalf("a new tenant = %+v, stored %+v; want sign_up open and one ETag", w.tenant, w.storedTenant(w.tenant.ID))
	}
	check := func(what string, p *service.TenantPolicy, want string) {
		t.Helper()
		read, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
		must(t, err)
		tn := w.storedTenant(w.tenant.ID)
		if p.SignUp != want || p.Effective.SignUp != want || tn.SignUp != want || !reflect.DeepEqual(p, read) || p.ETag != service.ETag(tn) {
			t.Fatalf("%s: policy %+v, read %+v, tenant %+v; want sign_up %q", what, p, read, tn, want)
		}
	}
	p, err := w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	check("the default", p, "open")

	set := func(in service.TenantPolicyInput) *service.TenantPolicy {
		t.Helper()
		p, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, in, meta)
		must(t, err)
		return p
	}
	check("closed", set(service.TenantPolicyInput{SignUp: ptr("invited")}), "invited")
	check("another field", set(service.TenantPolicyInput{PasswordMinLength: ptr(12)}), "invited")

	for _, bad := range []string{"", "closed", "OPEN", "invited "} {
		_, err := w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{SignUp: ptr(bad)}, meta)
		wantField(t, err, "sign_up")
	}
	_, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{SignUp: ptr("open")}, ifMatch(`"not-the-tag"`))
	wantPrecondition(t, err)
	p, err = w.Svc.GetTenantPolicy(ctx, w.tenant.ID)
	must(t, err)
	check("after refused changes", p, "invited")
	check("opened again", set(service.TenantPolicyInput{SignUp: ptr("open")}), "open")
	w.register("ada@example.com")

	// Each change records the new and the old value.
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "tenant.policy.updated"}, store.Page{Limit: 10})
	must(t, err)
	var got [][2]string
	for _, e := range evs {
		got = append(got, [2]string{e.Metadata["sign_up_was"], e.Metadata["sign_up"]})
	}
	slices.SortFunc(got, func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	if want := [][2]string{{"invited", "invited"}, {"invited", "open"}, {"open", "invited"}}; !slices.Equal(got, want) {
		t.Fatalf("audited changes %v, want %v", got, want)
	}
}
