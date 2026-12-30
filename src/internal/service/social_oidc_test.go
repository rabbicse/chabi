package service_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/jwt"
)

var oidcAda = socialtest.OIDCUser{Sub: "s-1", Email: "ada@example.com", Name: "Ada", EmailVerified: true}

// signUpOn lets a provider sign users up.
func signUpOn(in *service.IdentityProviderInput) {
	in.AllowSignUp, in.TrustEmailVerified = ptr(true), ptr(true)
}

// issuedBy names another fake as the issuer, after mods.
func issuedBy(o *socialtest.OIDCFake, mods ...func(*service.IdentityProviderInput)) func(*service.IdentityProviderInput) {
	return func(in *service.IdentityProviderInput) {
		in.Issuer = ptr(o.Issuer)
		for _, mod := range mods {
			mod(in)
		}
	}
}

// signInAt runs a whole direct sign-in at app, at the generic provider name,
// played by the world's fake.
func (w *socialWorld) signInAt(app *domain.Application, name string, u socialtest.OIDCUser) (*service.Tokens, *service.UserView, error) {
	w.t.Helper()
	return w.signInFrom(w.oidc, app, name, u)
}

// signInFrom is signInAt with the provider played by o.
func (w *socialWorld) signInFrom(o *socialtest.OIDCFake, app *domain.Application, name string, u socialtest.OIDCUser) (*service.Tokens, *service.UserView, error) {
	w.t.Helper()
	code, state := o.Consent(w.start(app, name).AuthorizationURL, u)
	return w.Svc.FinishExternalLogin(ctx, app, name, state, code, meta)
}

// linkAt links the caller to an account at the generic provider name.
func (w *socialWorld) linkAt(p *service.Principal, name string, u socialtest.OIDCUser) (*service.ExternalIdentityView, error) {
	w.t.Helper()
	st, err := w.Svc.StartExternalLink(ctx, p, name, socialCallback, password, meta)
	must(w.t, err)
	code, state := w.oidc.Consent(st.AuthorizationURL, u)
	return w.Svc.FinishExternalLink(ctx, p, name, state, code, meta)
}

func (w *socialWorld) deleteProvider(name string) {
	w.t.Helper()
	must(w.t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, name, meta))
}

func TestGenericSignIn(t *testing.T) {
	t.Run("up_and_in", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", signUpOn)
		tok, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
		must(t, err)
		if p := w.principal(tok); p.UserID != u.ID || p.TenantID != w.tenant.ID {
			t.Fatalf("principal %+v", p)
		}
		stored, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if stored.Email != "ada@example.com" || !stored.EmailVerified || stored.PasswordHash != "" || stored.Name != "Ada" ||
			stored.Status != domain.StatusActive {
			t.Fatalf("new user %+v", stored)
		}
		ids, err := w.Store.ListExternalIdentities(ctx, w.tenant.ID, u.ID)
		must(t, err)
		if len(ids) != 1 || ids[0].Provider != "acme-sso" || ids[0].Subject != "s-1" || ids[0].Issuer != w.oidc.Issuer {
			t.Fatalf("identities %+v", ids)
		}
		evs := auditOf(w.world, "user.external.signed_up")
		if len(evs) != 1 || evs[0].TargetID != u.ID || evs[0].Metadata["provider"] != "acme-sso" || evs[0].Metadata["client_id"] != w.app.ClientID {
			t.Fatalf("events %+v", evs)
		}

		_, again, err := w.signInAt(w.app, "acme-sso", oidcAda)
		must(t, err)
		ids, _ = w.Store.ListExternalIdentities(ctx, w.tenant.ID, u.ID)
		if again.ID != u.ID || w.userCount() != 1 || len(ids) != 1 || ids[0].LastUsedAt == nil || w.events("user.external.signed_up") != 1 {
			t.Fatal("the second sign-in must use the link")
		}

		// Nothing of either sign-in is logged, audited or stored in the clear.
		reqs := w.oidc.TokenRequests()
		if len(reqs) != 2 {
			t.Fatalf("%d token requests, want 2", len(reqs))
		}
		all, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 100})
		must(t, err)
		seen := w.logs.String()
		for _, e := range all {
			for k, v := range e.Metadata {
				seen += k + v + "\n"
			}
		}
		secrets := append(w.oidc.Issued(), socialtest.DefaultClientSecret)
		for _, r := range reqs {
			secrets = append(secrets, r.Form.Get("code"), r.Form.Get("code_verifier"))
		}
		for _, s := range secrets {
			if s == "" || strings.Contains(seen, s) {
				t.Fatalf("logged or audited (or empty): %q", s)
			}
		}
	})

	t.Run("claim_mapping_and_scopes", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", func(in *service.IdentityProviderInput) {
			signUpOn(in)
			in.Scopes = &[]string{"directory"}
			in.ClaimMapping = &domain.ClaimMapping{Email: "upn", EmailVerified: "upn_ok", Name: "display"}
		})
		if st := w.start(w.app, "acme-sso"); !strings.Contains(st.AuthorizationURL, "scope=openid+directory&") {
			t.Fatalf("authorization URL %s", st.AuthorizationURL)
		}
		_, u, err := w.signInAt(w.app, "acme-sso", socialtest.OIDCUser{Sub: "s-2", Email: "decoy@example.com", Name: "Decoy", EmailVerified: false,
			Extra: map[string]any{"upn": "Grace@Example.com", "upn_ok": true, "display": "Grace"}})
		must(t, err)
		if u.Email != "grace@example.com" || u.Name != "Grace" {
			t.Fatalf("user %+v", u)
		}
	})

	t.Run("mfa", func(t *testing.T) {
		w := newGenericWorld(t, withMFA)
		w.configureOIDC("acme-sso", nil)
		mw := &mfaWorld{world: w.world}
		mw.user, mw.p = w.signedIn("ada@example.com")
		_, err := w.linkAt(mw.p, "acme-sso", oidcAda)
		must(t, err)
		mw.enrol()
		tok, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
		token := challengeFrom(t, tok == nil && u == nil, err)
		_, u, err = w.Svc.LoginMFA(ctx, w.app, token, mw.code(), meta)
		must(t, err)
		if u.ID != mw.user.ID {
			t.Fatalf("signed in %+v", u)
		}
	})

	t.Run("code_flow", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", signUpOn)
		req, verifier := authRequest(w.app)
		st, err := w.Svc.StartExternalAuthorize(ctx, req, "acme-sso", socialCallback, appOrigin, meta)
		must(t, err)
		code, state := w.oidc.Consent(st.AuthorizationURL, oidcAda)
		res, err := w.Svc.AuthorizeWithExternal(ctx, req, state, code, appOrigin, meta)
		must(t, err)
		tok, _, err := w.Svc.ExchangeCode(ctx, w.app, res.Code, oauthCallback, verifier, meta)
		must(t, err)
		if c := w.claims(tok.AccessToken); c.Email != "ada@example.com" {
			t.Fatalf("claims %+v", c)
		}
	})
}

func TestGenericSignUpNeedsTrustedVerifiedEmail(t *testing.T) {
	for name, c := range map[string]struct {
		signUp, trust bool
		verified      any
		reason        string // "" signs up
	}{
		"all":                    {true, true, true, ""},
		"says_false":             {true, true, false, "email_unverified"},
		"says_nothing":           {true, true, nil, "email_unverified"},
		"says_a_string":          {true, true, "true", "email_unverified"},
		"not_trusted":            {true, false, true, "email_not_trusted"},
		"not_trusted_unverified": {true, false, false, "email_not_trusted"},
		"sign_up_off":            {false, true, true, "sign_up_off"},
		"all_off":                {false, false, false, "sign_up_off"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenericWorld(t)
			w.configureOIDC("acme-sso", nil)
			// Written into the store: the service refuses sign-up without trust.
			p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
			must(t, err)
			p.AllowSignUp, p.TrustEmailVerified = c.signUp, c.trust
			must(t, w.Store.PutIdentityProvider(ctx, p, store.PutCondition{}))
			user := oidcAda
			user.EmailVerified = c.verified
			tok, u, err := w.signInAt(w.app, "acme-sso", user)
			if c.reason == "" {
				must(t, err)
				if w.userCount() != 1 {
					t.Fatal("want one user")
				}
				return
			}
			wantErr(t, err, domain.ErrExternalAccountNotLinked)
			if tok != nil || u != nil || w.userCount() != 0 || w.failures(w.tenant.ID, c.reason) != 1 || w.events("user.external.failed") != 1 {
				t.Fatalf("want no user and one %s audit", c.reason)
			}
			if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "acme-sso", "s-1"); !errors.Is(err, domain.ErrNotFound) {
				t.Fatal("an identity was stored")
			}
		})
	}
}

func TestGenericProviderNeverLinksByEmail(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	ada := w.register("ada@example.com")
	for i, email := range []string{"ada@example.com", "Ada@Example.COM", "  ada@example.com "} {
		user := oidcAda
		user.Email = email
		_, _, err := w.signInAt(w.app, "acme-sso", user)
		wantErr(t, err, domain.ErrExternalAccountNotLinked)
		if n := w.failures(w.tenant.ID, "email_in_use"); n != i+1 {
			t.Fatalf("%q: %d email_in_use audits, want %d", email, n, i+1)
		}
	}
	if ids, _ := w.Store.ListExternalIdentities(ctx, w.tenant.ID, ada.ID); len(ids) != 0 || w.sessionsOf(ada.ID) != 0 || w.userCount() != 1 {
		t.Fatal("want no link, no session and no new user")
	}
	w.login("ada@example.com")
}

func TestGenericLinking(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", func(in *service.IdentityProviderInput) { in.DisplayName = ptr("Acme SSO") })
	ada, p := w.signedIn("ada@example.com")
	bob, pb := w.signedIn("bob@example.com")

	unverified := oidcAda
	unverified.Email, unverified.EmailVerified = "Ada.L@Corp.example", false
	v, err := w.linkAt(p, "acme-sso", unverified)
	must(t, err)
	x, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "acme-sso", "s-1")
	must(t, err)
	if v.Provider != "acme-sso" || v.Email != "ada.l@corp.example" || x.UserID != ada.ID || x.Issuer != w.oidc.Issuer || x.Email != v.Email {
		t.Fatalf("view %+v, identity %+v", v, x)
	}
	if w.mails(ada.Email, "A Acme SSO account was linked to your account") != 1 {
		t.Fatalf("emails %+v", w.Mail.Messages)
	}

	_, err = w.linkAt(pb, "acme-sso", unverified)
	wantErr(t, err, domain.ErrExternalIdentityInUse)
	if ids, _ := w.Store.ListExternalIdentities(ctx, w.tenant.ID, bob.ID); len(ids) != 0 {
		t.Fatal("Bob got a link")
	}

	// Signs in with sign-up and trust off, whatever the provider's email says.
	_, u, err := w.signInAt(w.app, "acme-sso", unverified)
	must(t, err)
	if u.ID != ada.ID || u.Email != "ada@example.com" {
		t.Fatalf("signed in %+v", u)
	}

	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, v.ID, password, meta))
	if len(w.identities(p)) != 0 || w.mails(ada.Email, "A Acme SSO account was unlinked from your account") != 1 {
		t.Fatalf("unlink: %+v", w.Mail.Messages)
	}
	// Without its provider, the link has only the provider's name.
	v, err = w.linkAt(p, "acme-sso", unverified)
	must(t, err)
	w.deleteProvider("acme-sso")
	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, v.ID, password, meta))
	if w.mails(ada.Email, "A acme-sso account was unlinked from your account") != 1 {
		t.Fatalf("emails %+v", w.Mail.Messages)
	}

	w.configureOIDC("acme-sso", signUpOn)
	tok, _, err := w.signInAt(w.app, "acme-sso", socialtest.OIDCUser{Sub: "s-9", Email: "grace@example.com", EmailVerified: true})
	must(t, err)
	pg := w.principal(tok)
	wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, pg, w.identities(pg)[0].ID, "", meta), domain.ErrLastSignInMethod)
}

func TestGenericStateIsBoundToItsProvider(t *testing.T) {
	w := newGenericWorld(t)
	two := socialtest.NewOIDC(t)
	two.Now = w.Clock.Now
	w.configureOIDC("one", signUpOn)
	w.configureOIDC("two", issuedBy(two, signUpOn))
	w.configure(w.tenant.ID, "google", true)
	untouched := func(o *socialtest.OIDCFake) {
		t.Helper()
		if o.Hits("token") != 0 || w.userCount() != 0 {
			t.Fatal("the code went to a provider, or someone was signed up")
		}
	}

	for i, wrong := range []string{"two", "google", ""} {
		code, state := w.oidc.Consent(w.start(w.app, "one").AuthorizationURL, oidcAda)
		_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, wrong, state, code, meta)
		wantErr(t, err, domain.ErrInvalidExternalState)
		untouched(two)
		_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "one", state, code, meta)
		wantErr(t, err, domain.ErrInvalidExternalState) // used up
		untouched(w.oidc)
		if w.failures(w.tenant.ID, "state_mismatch") != i+1 {
			t.Fatal("the mismatch was not audited")
		}
	}

	// Another tenant with the same provider under the same name.
	tn2, app2, _ := w.newTenant("globex")
	w.allowRedirects(app2)
	in := w.oidcInput("one")
	signUpOn(&in)
	_, err := w.Svc.SetIdentityProvider(ctx, tn2.ID, "one", in, meta)
	must(t, err)
	code, state := w.oidc.Consent(w.start(w.app, "one").AuthorizationURL, oidcAda)
	_, _, err = w.Svc.FinishExternalLogin(ctx, app2, "one", state, code, meta)
	wantErr(t, err, domain.ErrInvalidExternalState)
	untouched(w.oidc)

	// The code flow has no provider in its finish: it is the state's.
	req, _ := authRequest(w.app)
	st, err := w.Svc.StartExternalAuthorize(ctx, req, "one", socialCallback, appOrigin, meta)
	must(t, err)
	code, state = w.oidc.Consent(st.AuthorizationURL, oidcAda)
	_, err = w.Svc.AuthorizeWithExternal(ctx, req, state, code, appOrigin, meta)
	must(t, err)
	if w.oidc.Hits("token") != 1 || two.Hits("token") != 0 {
		t.Fatal("the code must go to the provider it came from")
	}
	if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "one", "s-1"); err != nil {
		t.Fatal(err)
	}
}

// The name is not enough: a provider made again under it at another issuer must
// not be sent the code and the PKCE verifier of a sign-in started at the first.
func TestGenericStateIsBoundToTheIssuer(t *testing.T) {
	w := newGenericWorld(t)
	two := socialtest.NewOIDC(t)
	two.Now = w.Clock.Now
	hits := func() int { return two.Hits("discovery") + two.Hits("jwks") + two.Hits("token") }
	req, _ := authRequest(w.app)
	for i, finish := range []func(state, code string) error{
		func(state, code string) error {
			_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "acme-sso", state, code, meta)
			return err
		},
		func(state, code string) error {
			_, err := w.Svc.AuthorizeWithExternal(ctx, req, state, code, appOrigin, meta)
			return err
		},
	} {
		w.configureOIDC("acme-sso", signUpOn)
		start := func() (*service.ExternalStart, error) {
			if i == 0 {
				return w.Svc.StartExternalLogin(ctx, w.app, "acme-sso", socialCallback, meta)
			}
			return w.Svc.StartExternalAuthorize(ctx, req, "acme-sso", socialCallback, appOrigin, meta)
		}
		st, err := start()
		must(t, err)
		code, state := w.oidc.Consent(st.AuthorizationURL, oidcAda)

		w.deleteProvider("acme-sso")
		w.configureOIDC("acme-sso", issuedBy(two, signUpOn))
		// Creating it read the discovery document; the finish must not even need
		// that again.
		w.Clock.Advance(2 * time.Minute)
		before := hits()
		for range 2 { // refused, then used up
			wantErr(t, finish(state, code), domain.ErrInvalidExternalState)
		}
		if hits() != before || w.oidc.Hits("token") != 0 || w.userCount() != 0 {
			t.Fatalf("%d requests to the second provider, %d to the first token endpoint, %d users",
				hits()-before, w.oidc.Hits("token"), w.userCount())
		}
		if n := w.failures(w.tenant.ID, "state_mismatch"); n != i+1 {
			t.Fatalf("%d refusals audited, want %d", n, i+1)
		}
		w.deleteProvider("acme-sso")
	}

	// Made again at the same issuer, the state still holds.
	w.configureOIDC("acme-sso", signUpOn)
	code, state := w.oidc.Consent(w.start(w.app, "acme-sso").AuthorizationURL, oidcAda)
	w.deleteProvider("acme-sso")
	w.configureOIDC("acme-sso", signUpOn)
	_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "acme-sso", state, code, meta)
	must(t, err)
}

// Only the issuer part of a generic state reads as a mismatch. A state that does
// not open for another reason is the server's fault, as it is for Google, whose
// states are sealed as they always were.
func TestExternalStateThatDoesNotOpen(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	w.configure(w.tenant.ID, "google", true)
	for name, c := range map[string]struct {
		provider string
		edit     func(l *domain.ExternalLogin)
	}{
		"generic_verifier": {"acme-sso", func(l *domain.ExternalLogin) { l.Verifier = l.Nonce }},
		"google_verifier":  {"google", func(l *domain.ExternalLogin) { l.Verifier = l.Nonce }},
		"google_nonce":     {"google", func(l *domain.ExternalLogin) { l.Nonce = l.Verifier }},
	} {
		t.Run(name, func(t *testing.T) {
			w.rec.editLogin = c.edit
			st := w.start(w.app, c.provider)
			w.rec.editLogin = nil
			_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, c.provider, st.State, "code", meta)
			var de *domain.Error
			if err == nil || errors.As(err, &de) || !strings.Contains(err.Error(), "cannot be decrypted") {
				t.Fatalf("got %v, want the unseal error", err)
			}
			if w.failures(w.tenant.ID, "state_mismatch") != 0 {
				t.Fatal("audited as a mismatch")
			}
		})
	}

	w.start(w.app, "google")
	w.start(w.app, "acme-sso")
	logins := w.rec.stored()
	google, generic := logins[len(logins)-2], logins[len(logins)-1]
	if !w.Svc.ExternalNonceOpensWith(&google, google.ID) || w.Svc.ExternalNonceOpensWith(&generic, generic.ID) {
		t.Fatal("a Google nonce is sealed for the state alone, a generic one is not")
	}
}

// The session of a generic sign-in stores how it was made, and claims no more.
func TestGenericSignInMethods(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	f := newAMRFlow(w.world)
	st, err := w.Svc.StartExternalAuthorize(ctx, f.req, "acme-sso", socialCallback, appOrigin, meta)
	must(t, err)
	code, state := w.oidc.Consent(st.AuthorizationURL, oidcAda)
	tok, at := f.finish(externalInput(state, code), meta)
	wantAMR(t, w.world, w.app, tok, []string{domain.AuthExternal}, nil, at, true)
}

// A tenant that requires MFA requires it of a generic provider's users too.
func TestGenericSignInMustEnrol(t *testing.T) {
	w := newGenericWorld(t, policyServer)
	w.configureOIDC("acme-sso", signUpOn)
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	for range 2 { // up, then in
		tok, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
		enrollmentFrom(t, tok == nil && u == nil, err)
	}
	ada, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, oidcAda.Email)
	must(t, err)
	if w.sessionsOf(ada.ID) != 0 {
		t.Fatal("a session was started without MFA")
	}
	tok, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
	token := enrollmentFrom(t, tok == nil && u == nil, err)
	secret := w.enrolSetup(w.app, token)
	tok, _, err = w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), meta)
	must(t, err)
	if tok == nil || w.sessionsOf(ada.ID) != 1 {
		t.Fatal("enrolling must finish the sign-in")
	}
}

func TestRecreatedProviderDoesNotInheritLinks(t *testing.T) {
	w := newGenericWorld(t)
	two := socialtest.NewOIDC(t)
	two.Now = w.Clock.Now
	w.configureOIDC("acme-sso", signUpOn)
	grace := socialtest.OIDCUser{Sub: "s-2", Email: "grace@example.com", EmailVerified: true}
	_, signedUp, err := w.signInAt(w.app, "acme-sso", grace)
	must(t, err)
	linked, p := w.signedIn("ada@example.com")
	_, err = w.linkAt(p, "acme-sso", oidcAda)
	must(t, err)
	accounts := map[string]socialtest.OIDCUser{signedUp.ID: grace, linked.ID: oidcAda}

	w.deleteProvider("acme-sso")
	w.configureOIDC("acme-sso", issuedBy(two, signUpOn))
	users := w.userCount()
	for id, account := range accounts {
		sessions, before := w.sessionsOf(id), w.failures(w.tenant.ID, "link_issuer_changed")
		// Also when the email is one nobody has: this is no sign-up.
		for _, email := range []string{account.Email, "fresh@example.com"} {
			account.Email = email
			_, _, err := w.signInFrom(two, w.app, "acme-sso", account)
			wantErr(t, err, domain.ErrExternalAccountNotLinked)
		}
		if w.sessionsOf(id) != sessions || w.userCount() != users || w.failures(w.tenant.ID, "link_issuer_changed") != before+2 {
			t.Fatal("want no session, no user and the refusals audited")
		}
	}
	for _, e := range auditOf(w.world, "user.external.failed") {
		if _, ok := accounts[e.TargetID]; !ok {
			t.Fatalf("refusal audited for %q", e.TargetID)
		}
	}

	w.deleteProvider("acme-sso")
	w.configureOIDC("acme-sso", signUpOn)
	for id, account := range accounts {
		_, u, err := w.signInAt(w.app, "acme-sso", account)
		must(t, err)
		if u.ID != id {
			t.Fatalf("signed in %s, want %s", u.ID, id)
		}
	}
}

// A sign-up that loses to another at the same moment signs in as the winner,
// but only through a link of this provider's issuer.
func TestGenericConcurrentSignUpChecksTheIssuer(t *testing.T) {
	for name, issuer := range map[string]string{"same_issuer": "", "other_issuer": "https://other.example"} {
		t.Run(name, func(t *testing.T) {
			w := newGenericWorld(t)
			w.configureOIDC("acme-sso", signUpOn)
			if issuer == "" {
				issuer = w.oidc.Issuer
			}
			w.rec.beforeCreateUser = func(u *domain.User) {
				w.rec.beforeCreateUser = nil
				winner := &domain.User{ID: security.NewID(), TenantID: u.TenantID, Email: u.Email, Status: domain.StatusActive,
					CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
				must(t, w.rec.Store.CreateUser(ctx, winner))
				must(t, w.rec.Store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: security.NewID(), TenantID: u.TenantID,
					UserID: winner.ID, Provider: "acme-sso", Subject: "s-1", Issuer: issuer, Email: u.Email, CreatedAt: u.CreatedAt}))
			}
			_, _, err := w.signInAt(w.app, "acme-sso", oidcAda)
			if name == "same_issuer" {
				must(t, err)
				return
			}
			wantErr(t, err, domain.ErrExternalAccountNotLinked)
			if w.failures(w.tenant.ID, "link_issuer_changed") != 1 {
				t.Fatal("the refusal was not audited")
			}
		})
	}
}

func TestGenericProviderIsTenantScoped(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	_, ada, err := w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	tn2, app2, _ := w.newTenant("globex")
	w.allowRedirects(app2)
	n := len(w.rec.stored())
	_, err = w.Svc.StartExternalLogin(ctx, app2, "acme-sso", socialCallback, meta)
	wantErr(t, err, domain.ErrProviderNotConfigured)
	if len(w.rec.stored()) != n {
		t.Fatal("a refused start stored a login")
	}
	list, err := w.Svc.ListIdentityProviders(ctx, tn2.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("tenant B lists %+v", list)
	}

	in := w.oidcInput("acme-sso")
	signUpOn(&in)
	_, err = w.Svc.SetIdentityProvider(ctx, tn2.ID, "acme-sso", in, meta)
	must(t, err)
	_, other, err := w.signInAt(app2, "acme-sso", oidcAda)
	must(t, err)
	if other.ID == ada.ID || other.TenantID != tn2.ID {
		t.Fatalf("tenant B signed in %+v", other)
	}
	must(t, w.Svc.DeleteIdentityProvider(ctx, tn2.ID, "acme-sso", meta))
	_, again, err := w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	if again.ID != ada.ID {
		t.Fatalf("tenant A signed in %+v", again)
	}
}

func TestGenericProviderFailuresAreOneAnswer(t *testing.T) {
	claim := func(name string, v any) func(*socialtest.OIDCFake) {
		return func(o *socialtest.OIDCFake) {
			o.TamperIDToken = func(_, claims map[string]any) { claims[name] = v }
		}
	}
	for name, c := range map[string]struct {
		set    func(*socialtest.OIDCFake)
		reason string
	}{
		"token_endpoint": {func(o *socialtest.OIDCFake) { o.Fail["token"] = 400 }, "provider_status"},
		"keys":           {func(o *socialtest.OIDCFake) { o.Fail["jwks"] = 500 }, "provider_status"},
		"signature": {func(o *socialtest.OIDCFake) {
			// The published key is not the one that signs.
			other, err := rsa.GenerateKey(rand.Reader, 2048)
			must(t, err)
			o.TamperJWKS = func(set map[string]any) {
				set["keys"].([]any)[0].(map[string]any)["n"] = jwt.PublicJWK("", &other.PublicKey).N
			}
		}, "id_token_signature"},
		"nonce":  {claim("nonce", "another"), "nonce_mismatch"},
		"issuer": {claim("iss", "https://other.example"), "id_token_issuer"},
		"email":  {claim("email", "not an address"), "invalid_email"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenericWorld(t)
			w.configureOIDC("acme-sso", signUpOn)
			c.set(w.oidc)
			_, _, err := w.signInAt(w.app, "acme-sso", oidcAda)
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != "external_sign_in_failed" || de.Details != nil {
				t.Fatalf("got %#v", err)
			}
			if w.failures(w.tenant.ID, c.reason) != 1 || w.userCount() != 0 {
				t.Fatalf("want no user and reason %s, have %+v", c.reason, auditOf(w.world, "user.external.failed")[0].Metadata)
			}
		})
	}

	t.Run("discovery_at_a_start", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", signUpOn)
		w.register("ada@example.com")
		w.Clock.Advance(2 * time.Hour)
		w.oidc.Fail["discovery"] = 500
		req, _ := authRequest(w.app)
		p := w.principal(w.login("ada@example.com"))
		starts := []func() (*service.ExternalStart, error){
			func() (*service.ExternalStart, error) {
				return w.Svc.StartExternalLogin(ctx, w.app, "acme-sso", socialCallback, meta)
			},
			func() (*service.ExternalStart, error) {
				return w.Svc.StartExternalAuthorize(ctx, req, "acme-sso", socialCallback, appOrigin, meta)
			},
			func() (*service.ExternalStart, error) {
				return w.Svc.StartExternalLink(ctx, p, "acme-sso", socialCallback, password, meta)
			},
		}
		for i, start := range starts {
			st, err := start()
			wantErr(t, err, domain.ErrExternalSignInFailed)
			if st != nil || w.failures(w.tenant.ID, "provider_status") != i+1 {
				t.Fatal("want no answer and the refusal audited")
			}
		}
		if n := len(w.rec.stored()); n != 0 {
			t.Fatalf("a refused start stored %d logins", n)
		}
		for _, e := range auditOf(w.world, "user.external.failed") {
			if e.IP != meta.IP || e.Metadata["client_id"] != w.app.ClientID {
				t.Fatalf("event %+v", e)
			}
		}
	})
}

func TestStartChecksRedirectBeforeTheProvider(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", nil)
	w.Clock.Advance(2 * time.Hour) // so that a start would read the document again
	before := w.oidc.Hits("discovery")
	_, err := w.Svc.StartExternalLogin(ctx, w.app, "acme-sso", "https://evil.example/", meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	if w.oidc.Hits("discovery") != before {
		t.Fatal("a refused start contacted the provider")
	}
	w.start(w.app, "acme-sso")
	if w.oidc.Hits("discovery") != before+1 {
		t.Fatal("the cache was not cleared, so this test shows nothing")
	}
}

func TestGenericSignInDoesNotResetPasswordCount(t *testing.T) {
	w := newGenericWorld(t) // locks at 3
	w.configureOIDC("acme-sso", nil)
	ada, p := w.signedIn("ada@example.com")
	_, err := w.linkAt(p, "acme-sso", oidcAda)
	must(t, err)
	wrong := func() {
		t.Helper()
		_, _, err := w.Svc.Login(ctx, w.app, ada.Email, "wrong password guess", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	wrong()
	wrong()
	_, _, err = w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	if u, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID); u.FailedLogins != 2 {
		t.Fatalf("failed_logins=%d, want 2", u.FailedLogins)
	}
	wrong()
	_, _, err = w.signInAt(w.app, "acme-sso", oidcAda)
	wantErr(t, err, domain.ErrAccountLocked)
}
