package service_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// Shared sign-in through the sign-in app (SSOAuthorize) and shared logout
// (SSOLogout). The races are in sso_race_test.go.

func creds(u *domain.User) service.SSOInput {
	return service.SSOInput{SignIn: service.SignInInput{Email: u.Email, Password: password}}
}

func tokenOnly(token string) service.SSOInput { return service.SSOInput{SSOToken: token} }

// again is credentials together with the old token: signing in again.
func again(u *domain.User, token string) service.SSOInput {
	in := creds(u)
	in.SSOToken = token
	return in
}

func (w *ssoWorld) req() service.AuthorizeRequest { return ssoRequest(w.target, "openid") }

func (w *ssoWorld) sso(req service.AuthorizeRequest, in service.SSOInput) (*service.SSOAuthorization, error) {
	return w.Svc.SSOAuthorize(ctx, w.signIn, req, in, "", meta)
}

// start signs u in through the sign-in app and returns the answer, which
// carries the new sso_token.
func (w *ssoWorld) start(u *domain.User) *service.SSOAuthorization {
	w.t.Helper()
	a, err := w.sso(w.req(), creds(u))
	must(w.t, err)
	if a.SSOToken == "" || a.Code == "" {
		w.t.Fatalf("a sign-in returned no sso_token or code: %+v", a)
	}
	return a
}

// use opens the target app from the shared sign-in, with no password.
func (w *ssoWorld) use(token string) (*service.SSOAuthorization, error) {
	return w.sso(w.req(), tokenOnly(token))
}

// shared returns the stored shared sign-in that token names.
func (w *ssoWorld) shared(token string) *domain.SSOSession {
	w.t.Helper()
	x, err := w.Store.GetSSOSessionByHash(ctx, w.tenant.ID, security.HashToken(token))
	must(w.t, err)
	return x
}

// redeem exchanges a code for the target app's tokens.
func (w *ssoWorld) redeem(code string) *service.Tokens {
	w.t.Helper()
	tok, err := w.exchange(code)
	must(w.t, err)
	return tok
}

func (w *ssoWorld) logout(token string) error {
	return w.Svc.SSOLogout(ctx, w.signIn, token, "", meta)
}

// stillOpen reports whether the session behind tok can still refresh.
func (w *ssoWorld) stillOpen(tok *service.Tokens) bool {
	_, err := w.Svc.Refresh(ctx, w.target, tok.RefreshToken, meta)
	return err == nil
}

// auditMentions reports whether any audit event contains secret or its hash.
func (w *ssoWorld) auditMentions(secret string) bool {
	w.t.Helper()
	list, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{})
	must(w.t, err)
	for _, e := range list {
		s := fmt.Sprintf("%+v", *e)
		if strings.Contains(s, secret) || strings.Contains(s, security.HashToken(secret)) {
			return true
		}
	}
	return false
}

func wantSSOCode(t *testing.T, err error, code string) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

// A sign-in through the sign-in app starts a shared sign-in, and using it opens
// another session with no password, keeping its times.
func TestSSOStartAndUse(t *testing.T) {
	w := newSSOWorld(t)
	start := w.Clock.Now()
	a, err := w.sso(w.req(), creds(w.user))
	must(t, err)
	if !strings.HasPrefix(a.SSOToken, "chso_") || len(a.SSOToken) != len("chso_")+43 {
		t.Fatalf("the sso_token is not 256 random bits: %q", a.SSOToken)
	}
	if !a.AuthTime.Equal(start) || !a.ExpiresAt.Equal(start.Add(8*time.Hour)) {
		t.Fatalf("times %v and %v, want %v and 8 hours later", a.AuthTime, a.ExpiresAt, start)
	}
	if !strings.HasPrefix(a.RedirectTo, ssoRedirect+"?") || a.RedirectURI != ssoRedirect || a.Issuer == "" {
		t.Fatalf("unexpected redirect %+v", a.Authorization)
	}
	x := w.shared(a.SSOToken)
	if x.UserID != w.user.ID || x.ApplicationID != w.signIn.ID || x.SecurityStamp == "" || x.EndedAt != nil ||
		!x.LastUsedAt.Equal(start) {
		t.Fatalf("unexpected shared sign-in %+v", x)
	}
	first := w.redeem(a.Code)
	if s := w.session(first.SessionID); s.SSOSessionID != x.ID || !s.AuthTime.Equal(start) || s.ApplicationID != w.target.ID {
		t.Fatalf("the session is not opened from the shared sign-in: %+v", s)
	}

	w.Clock.Advance(10 * time.Minute)
	b, err := w.use(a.SSOToken)
	must(t, err)
	if b.SSOToken != "" || !b.AuthTime.Equal(start) || !b.ExpiresAt.Equal(a.ExpiresAt) {
		t.Fatalf("using it returned a token or new times: %+v", b)
	}
	second := w.redeem(b.Code)
	if s := w.session(second.SessionID); s.SSOSessionID != x.ID || !s.AuthTime.Equal(start) {
		t.Fatalf("the second session is not opened from the shared sign-in: %+v", s)
	}
	y := w.shared(a.SSOToken)
	if !y.LastUsedAt.Equal(start.Add(10*time.Minute)) || !y.ExpiresAt.Equal(x.ExpiresAt) || !y.AuthTime.Equal(start) ||
		y.TokenHash != x.TokenHash {
		t.Fatalf("using it changed more than the last use: %+v", y)
	}
	if w.events("sso.started") != 1 || w.events("sso.used") != 1 {
		t.Fatal("starting and using the shared sign-in were not audited")
	}
	if w.auditMentions(a.SSOToken) || w.auditMentions(password) || w.auditMentions(a.Code) {
		t.Fatal("a secret is in the audit trail")
	}
}

// Both calls refuse any request with an Origin, before looking at anything.
func TestSSORefusesBrowsers(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	const origin = "https://login.example.com"
	wrong := again(w.user, a.SSOToken)
	wrong.SignIn.Password = "wrong password!"
	for _, in := range []service.SSOInput{wrong, tokenOnly(a.SSOToken)} {
		_, err := w.Svc.SSOAuthorize(ctx, w.signIn, w.req(), in, origin, meta)
		wantErr(t, err, domain.ErrOriginNotAllowed)
	}
	wantErr(t, w.Svc.SSOLogout(ctx, w.signIn, a.SSOToken, origin, meta), domain.ErrOriginNotAllowed)
	if w.ended(w.shared(a.SSOToken)) || w.events("user.login.failed") != 0 || w.events("sso.used") != 0 {
		t.Fatal("a request with an Origin was acted on")
	}
}

// Only the tenant's current sign-in app, as stored in the database now, can
// call: a copy that is out of date is refused.
func TestSSOOnlyTheCurrentSignInApp(t *testing.T) {
	cases := map[string]struct {
		change func(w *ssoWorld) *domain.Application // returns the caller
		want   string
	}{
		"another confidential app": {func(w *ssoWorld) *domain.Application { return w.app }, "sso_not_allowed"},
		"sign-in app cleared": {func(w *ssoWorld) *domain.Application {
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
			return w.signIn
		}, "sso_not_allowed"},
		"the old sign-in app": {func(w *ssoWorld) *domain.Application {
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.app.ID, meta))
			return w.signIn
		}, "sso_not_allowed"},
		"secret changed since": {func(w *ssoWorld) *domain.Application {
			stale := *w.signIn
			_, _, err := w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, w.signIn.ID, meta)
			must(w.t, err)
			return &stale
		}, "invalid_client"},
		"sign-in app disabled": {func(w *ssoWorld) *domain.Application {
			stale := *w.signIn
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.signIn.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(w.t, err)
			return &stale
		}, "invalid_client"},
		"tenant suspended": {func(w *ssoWorld) *domain.Application {
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, meta)
			must(w.t, err)
			return w.signIn
		}, "invalid_client"},
		"sign-in app deleted": {func(w *ssoWorld) *domain.Application {
			must(w.t, w.Svc.DeleteApplication(ctx, w.tenant.ID, w.signIn.ID, meta))
			return w.signIn
		}, "invalid_client"},
		"another app's client_id": {func(w *ssoWorld) *domain.Application {
			// The right ID and secret hash, but not the sign-in app's client ID.
			odd := *w.signIn
			odd.ClientID = w.app.ClientID
			return &odd
		}, "invalid_client"},
		"public app": {func(w *ssoWorld) *domain.Application {
			// Stored as the sign-in app behind the service's back.
			must(w.t, w.Store.SetTenantSSOApplication(ctx, w.tenant.ID, w.target.ID, w.Clock.Now()))
			return w.target
		}, "invalid_client"},
		"made public since": {func(w *ssoWorld) *domain.Application {
			// The type changes behind the service's back; the secret hash stays.
			stale := *w.signIn
			a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.signIn.ID)
			must(w.t, err)
			a.Type = domain.AppPublic
			must(w.t, w.Store.UpdateApplication(ctx, a, a.UpdatedAt))
			return &stale
		}, "invalid_client"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			caller := c.change(w)
			for _, in := range []service.SSOInput{creds(w.user), tokenOnly(a.SSOToken), again(w.user, a.SSOToken)} {
				_, err := w.Svc.SSOAuthorize(ctx, caller, w.req(), in, "", meta)
				wantSSOCode(t, err, c.want)
			}
			wantSSOCode(t, w.Svc.SSOLogout(ctx, caller, a.SSOToken, "", meta), c.want)
			if n, _ := w.st.counts(); n != 1 || w.events("user.login.failed") != 0 {
				t.Fatal("a refused caller started a shared sign-in or had a password checked")
			}
		})
	}
}

// Every check of the request and the target application comes before any
// password is checked, so a refused request never counts a wrong password.
func TestSSOChecksTheRequestFirst(t *testing.T) {
	cases := map[string]struct {
		change func(w *ssoWorld, r *service.AuthorizeRequest)
		want   string
	}{
		"unknown client": {func(w *ssoWorld, r *service.AuthorizeRequest) { r.ClientID = "nope" }, "invalid_client"},
		"no client":      {func(w *ssoWorld, r *service.AuthorizeRequest) { r.ClientID = "" }, "invalid_client"},
		"target disabled": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.target.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(w.t, err)
		}, "invalid_client"},
		"target in another tenant": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			tn, _, _ := w.newTenant("other")
			other, _, err := w.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("b"),
				Type: ptr(domain.AppPublic), RedirectURIs: &[]string{ssoRedirect}}, meta)
			must(w.t, err)
			must(w.t, w.Svc.SetApplicationSSO(ctx, tn.ID, other.ID, true, meta))
			r.ClientID = other.ClientID
		}, "invalid_client"},
		"target not allowed": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			must(w.t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, false, meta))
		}, "sso_not_allowed"},
		"never allowed": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			r.ClientID, r.RedirectURI = w.app.ClientID, ""
		}, "invalid_redirect_uri"},
		"redirect not registered": {func(w *ssoWorld, r *service.AuthorizeRequest) { r.RedirectURI = "https://evil.example.com/cb" }, "invalid_redirect_uri"},
		"redirect not exact":      {func(w *ssoWorld, r *service.AuthorizeRequest) { r.RedirectURI = ssoRedirect + "/" }, "invalid_redirect_uri"},
		"redirect not https": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			w.storeRedirects("http://b.example.com/cb", ssoRedirect)
			r.RedirectURI = "http://b.example.com/cb"
		}, "sso_not_allowed"},
		"another redirect not https": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			w.storeRedirects(ssoRedirect, "com.example.app:/cb")
		}, "sso_not_allowed"},
		"another redirect without a host": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			w.storeRedirects(ssoRedirect, "https:///cb")
		}, "sso_not_allowed"},
		"another redirect with a fragment": {func(w *ssoWorld, r *service.AuthorizeRequest) {
			w.storeRedirects(ssoRedirect, ssoRedirect+"#x")
		}, "sso_not_allowed"},
		"no PKCE":           {func(w *ssoWorld, r *service.AuthorizeRequest) { r.CodeChallenge = "" }, "invalid_request"},
		"plain PKCE":        {func(w *ssoWorld, r *service.AuthorizeRequest) { r.CodeChallengeMethod = "plain" }, "invalid_request"},
		"token response":    {func(w *ssoWorld, r *service.AuthorizeRequest) { r.ResponseType = "token" }, "unsupported_response_type"},
		"consent":           {func(w *ssoWorld, r *service.AuthorizeRequest) { r.Prompt = "consent" }, "consent_required"},
		"login and consent": {func(w *ssoWorld, r *service.AuthorizeRequest) { r.Prompt = "login consent" }, "consent_required"},
		"none and another":  {func(w *ssoWorld, r *service.AuthorizeRequest) { r.Prompt = "none login" }, "invalid_request"},
		"negative max_age":  {func(w *ssoWorld, r *service.AuthorizeRequest) { r.MaxAge = ptr(int64(-1)) }, "invalid_request"},
		"long state":        {func(w *ssoWorld, r *service.AuthorizeRequest) { r.State = strings.Repeat("s", 513) }, "invalid_request"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			req := w.req()
			c.change(w, &req)
			wrong := creds(w.user)
			wrong.SignIn.Password = "wrong password!"
			for _, in := range []service.SSOInput{wrong, tokenOnly(a.SSOToken), again(w.user, a.SSOToken)} {
				before := w.sessionsOf(w.user.ID)
				_, err := w.sso(req, in)
				wantSSOCode(t, err, c.want)
				if w.sessionsOf(w.user.ID) != before {
					t.Fatal("a refused request opened a session")
				}
			}
			if w.events("user.login.failed") != 0 {
				t.Fatal("the password was checked before the request")
			}
			if x := w.shared(a.SSOToken); !x.LastUsedAt.Equal(a.AuthTime) {
				t.Fatal("a refused request used the shared sign-in")
			}
		})
	}
}

// storeRedirects sets the target's redirect URIs behind the service's back,
// as a change that raced turning single sign-on on could.
func (w *ssoWorld) storeRedirects(uris ...string) {
	w.t.Helper()
	a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.target.ID)
	must(w.t, err)
	a.RedirectURIs = uris
	must(w.t, w.Store.UpdateApplication(ctx, a, a.UpdatedAt))
}

// prompt and max_age follow OpenID Connect Core 3.1.2.1, for a shared sign-in
// that started 30 minutes ago.
func TestSSOPromptAndMaxAge(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	// max_age=0 needs a sign-in even at the instant of the last one.
	maxAge0 := w.req()
	maxAge0.MaxAge = ptr(int64(0))
	_, err := w.sso(maxAge0, tokenOnly(a.SSOToken))
	wantSSOCode(t, err, "login_required")
	w.Clock.Advance(30 * time.Minute)
	tok, signIn, none := tokenOnly(a.SSOToken), creds(w.user), service.SSOInput{}
	cases := []struct {
		prompt string
		maxAge *int64
		in     service.SSOInput
		want   string // "" for a code
	}{
		{"", nil, tok, ""},
		{"none", nil, tok, ""},
		{"none", ptr(int64(1800)), tok, ""},
		{"something-new", nil, tok, ""},
		{"login", nil, tok, "login_required"},
		{"select_account", nil, tok, "account_selection_required"},
		{"login select_account", nil, tok, "login_required"},
		{"select_account login", nil, tok, "login_required"},
		{"", nil, none, "login_required"},
		{"none", nil, none, "login_required"},
		{"select_account", nil, none, "account_selection_required"},
		{"none", nil, signIn, "login_required"},
		{"", ptr(int64(0)), tok, "login_required"},
		{"none", ptr(int64(0)), tok, "login_required"},
		{"", ptr(int64(1800)), tok, ""}, // exactly at the limit
		{"", ptr(int64(1799)), tok, "login_required"},
		{"", ptr(int64(math.MaxInt64)), tok, ""},
		{"login", nil, signIn, ""},
		{"select_account", nil, signIn, ""},
		{"login select_account", nil, signIn, ""},
		{"", ptr(int64(0)), signIn, ""},
	}
	for _, c := range cases {
		req := w.req()
		req.Prompt, req.MaxAge = c.prompt, c.maxAge
		before := w.sessionsOf(w.user.ID)
		got, err := w.sso(req, c.in)
		name := fmt.Sprintf("prompt=%q max_age=%v credentials=%v", c.prompt, c.maxAge, c.in.SignIn.Password != "")
		if c.maxAge != nil {
			name = fmt.Sprintf("prompt=%q max_age=%d credentials=%v", c.prompt, *c.maxAge, c.in.SignIn.Password != "")
		}
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want == "" && got.Code == "":
			t.Errorf("%s: no code", name)
		case c.want != "":
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != c.want {
				t.Errorf("%s: got %v, want %s", name, err, c.want)
			}
			if w.sessionsOf(w.user.ID) != before {
				t.Errorf("%s: a refused request opened a session", name)
			}
		}
	}
	if w.events("user.login.failed") != 0 {
		t.Fatal("a password was checked")
	}
}

// An sso_token that cannot be used gets login_required, however it fails, and
// opens nothing.
func TestSSOTokenRefusals(t *testing.T) {
	cases := map[string]func(w *ssoWorld, token string) string{ // returns the token to send
		"unknown": func(w *ssoWorld, token string) string { return security.NewToken("chso_") },
		"ended": func(w *ssoWorld, token string) string {
			_, err := w.Store.EndSSOSessions(ctx, w.tenant.ID, store.SSOFilter{ID: w.shared(token).ID}, w.Clock.Now())
			must(w.t, err)
			return token
		},
		"another tenant's": func(w *ssoWorld, token string) string {
			// The same token stored in another tenant does not exist here.
			other := newSSOWorld(w.t)
			return other.start(other.user).SSOToken
		},
		"user disabled": func(w *ssoWorld, token string) string {
			w.storeUser(func(u *domain.User) { u.Status = domain.StatusDisabled })
			return token
		},
		"user deleted": func(w *ssoWorld, token string) string {
			// The store deletes their shared sign-ins too; either way it fails.
			must(w.t, w.Svc.DeleteUser(ctx, w.tenant.ID, w.user.ID, meta))
			return token
		},
		// A server that does not know about single sign-on changes the
		// password: only the security stamp can notice.
		"password changed elsewhere": func(w *ssoWorld, token string) string {
			h, err := (&security.PasswordHasher{Iterations: 1000}).Hash("a new password 123")
			must(w.t, err)
			w.storeUser(func(u *domain.User) { u.PasswordHash = h })
			return token
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			send := change(w, a.SSOToken)
			before := w.sessionsOf(w.user.ID)
			for _, prompt := range []string{"", "none"} {
				req := w.req()
				req.Prompt = prompt
				_, err := w.sso(req, tokenOnly(send))
				wantSSOCode(t, err, "login_required")
			}
			if w.sessionsOf(w.user.ID) != before || w.events("sso.used") != 0 {
				t.Fatal("a refused sso_token opened a session")
			}
		})
	}
}

// storeUser changes the user behind the service's back.
func (w *ssoWorld) storeUser(change func(*domain.User)) {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	change(u)
	must(w.t, w.Store.UpdateUser(ctx, u, time.Time{}))
}

// The security stamp covers the password and the MFA record, and is compared
// on every use: putting the old values back makes the shared sign-in work
// again, which shows that nothing else refused it.
func TestSSOSecurityStamp(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		w := newSSOWorld(t)
		a := w.start(w.user)
		stored, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
		must(t, err)
		old := stored.PasswordHash
		h, err := (&security.PasswordHasher{Iterations: 1000}).Hash("a new password 123")
		must(t, err)
		w.storeUser(func(u *domain.User) { u.PasswordHash = h })
		_, err = w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
		w.storeUser(func(u *domain.User) { u.PasswordHash = old })
		_, err = w.use(a.SSOToken)
		must(t, err)
	})
	t.Run("MFA turned on", func(t *testing.T) {
		w := newSSOWorldWith(t, withMFA)
		a := w.start(w.user)
		x := w.shared(a.SSOToken)
		// Turning MFA on also ends shared sign-ins; make that step fail, so
		// that only the stamp is left to refuse it.
		w.st.failEnd = true
		secret := w.enrolMFA(w.user)
		w.st.failEnd = false
		if w.ended(x) {
			t.Fatal("the end step did not fail")
		}
		_, err := w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
		// Signing in again, with the code, renews it with the new stamp.
		b := w.signInWithMFA(w.req(), a.SSOToken, secret)
		if y := w.shared(b.SSOToken); y.ID != x.ID || y.SecurityStamp == x.SecurityStamp {
			t.Fatalf("want %s renewed with a new stamp, got %+v", x.ID, y)
		}
		_, err = w.use(b.SSOToken)
		must(t, err)
	})
	t.Run("MFA set up again", func(t *testing.T) {
		w := newSSOWorldWith(t, withMFA)
		secret := w.enrolMFA(w.user)
		a := w.signInWithMFA(w.req(), "", secret)
		_, err := w.use(a.SSOToken)
		must(t, err)
		// A new MFA record, as an older server could make without ending
		// anything: the stamp no longer matches.
		rec, err := w.Store.GetMFA(ctx, w.tenant.ID, w.user.ID)
		must(t, err)
		must(t, w.Store.DeleteMFA(ctx, rec))
		rec.ID = security.NewID()
		must(t, w.Store.CreateMFA(ctx, rec))
		_, err = w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
	})
}

// The idle and total limits end the shared sign-in at their exact edges.
// Using it never extends the total.
func TestSSOTimeLimits(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		w := newSSOWorld(t)
		a := w.start(w.user)
		for range 3 {
			w.Clock.Advance(time.Hour - time.Millisecond)
			_, err := w.use(a.SSOToken)
			must(t, err)
		}
		w.Clock.Advance(time.Hour)
		_, err := w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
	})
	t.Run("total", func(t *testing.T) {
		w := newSSOWorld(t)
		a := w.start(w.user)
		end := a.AuthTime.Add(8 * time.Hour)
		for w.Clock.Now().Add(50 * time.Minute).Before(end) {
			w.Clock.Advance(50 * time.Minute)
			b, err := w.use(a.SSOToken)
			must(t, err)
			if !b.ExpiresAt.Equal(end) || !w.shared(a.SSOToken).ExpiresAt.Equal(end) {
				t.Fatal("using the shared sign-in moved its expiry")
			}
		}
		w.Clock.Advance(end.Sub(w.Clock.Now()) - time.Millisecond)
		_, err := w.use(a.SSOToken)
		must(t, err)
		w.Clock.Advance(time.Millisecond)
		_, err = w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
	})
	t.Run("options", func(t *testing.T) {
		w := newSSOWorldWith(t, func(o *service.Options) { o.SSOTTL, o.SSOIdleTTL = 2*time.Hour, 30*time.Minute })
		a := w.start(w.user)
		if !a.ExpiresAt.Equal(a.AuthTime.Add(2 * time.Hour)) {
			t.Fatalf("expires at %v, want 2 hours after %v", a.ExpiresAt, a.AuthTime)
		}
		w.Clock.Advance(30 * time.Minute)
		_, err := w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
	})
}

// Signing in again with the old token keeps the shared sign-in for the same
// user (new token and times), and ends it for a different user.
func TestSSOSignInAgain(t *testing.T) {
	t.Run("same user", func(t *testing.T) {
		w := newSSOWorld(t)
		a := w.start(w.user)
		x := w.shared(a.SSOToken)
		first := w.redeem(a.Code)
		w.Clock.Advance(20 * time.Minute)
		req := w.req()
		req.Prompt = "login"
		b, err := w.sso(req, again(w.user, a.SSOToken))
		must(t, err)
		now := w.Clock.Now()
		if b.SSOToken == "" || b.SSOToken == a.SSOToken || !b.AuthTime.Equal(now) || !b.ExpiresAt.Equal(now.Add(8*time.Hour)) {
			t.Fatalf("want a new token and new times, got %+v", b)
		}
		y := w.shared(b.SSOToken)
		if y.ID != x.ID || !y.AuthTime.Equal(now) || y.SecurityStamp != x.SecurityStamp {
			t.Fatalf("the shared sign-in was not kept: %+v", y)
		}
		second := w.redeem(b.Code)
		if s := w.session(second.SessionID); s.SSOSessionID != x.ID || !s.AuthTime.Equal(now) {
			t.Fatalf("unexpected new session %+v", s)
		}
		if s := w.session(first.SessionID); !s.AuthTime.Equal(a.AuthTime) || !w.stillOpen(first) {
			t.Fatal("signing in again changed or ended the older session")
		}
		_, err = w.use(a.SSOToken)
		wantSSOCode(t, err, "login_required")
		if created, renewed := w.st.counts(); created != 1 || renewed != 1 || w.events("sso.renewed") != 1 {
			t.Fatalf("created %d and renewed %d, want 1 and 1", created, renewed)
		}
		// Shared logout ends the older sessions too.
		must(t, w.logout(b.SSOToken))
		if w.stillOpen(first) || w.stillOpen(second) {
			t.Fatal("shared logout missed a session")
		}
	})
	t.Run("different user", func(t *testing.T) {
		w := newSSOWorld(t)
		bob := w.register("bob@example.com")
		a := w.start(w.user)
		x := w.shared(a.SSOToken)
		first := w.redeem(a.Code)
		b, err := w.sso(w.req(), again(bob, a.SSOToken))
		must(t, err)
		y := w.shared(b.SSOToken)
		if y.ID == x.ID || y.UserID != bob.ID {
			t.Fatalf("want a new shared sign-in for bob, got %+v", y)
		}
		if !w.ended(x) || w.stillOpen(first) {
			t.Fatal("the old user's shared sign-in or its session was not ended")
		}
		if w.events("sso.ended") != 1 {
			t.Fatal("ending the old shared sign-in was not audited")
		}
	})
}

// TestSSOSignInAgainAfterExpiry checks the expired case on its own, since the
// old token stops naming the shared sign-in once it is renewed.
func TestSSOSignInAgainAfterExpiry(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	w.Clock.Advance(9 * time.Hour)
	_, err := w.use(a.SSOToken)
	wantSSOCode(t, err, "login_required")
	b, err := w.sso(w.req(), again(w.user, a.SSOToken))
	must(t, err)
	if y := w.shared(b.SSOToken); y.ID != x.ID || !y.ExpiresAt.Equal(w.Clock.Now().Add(8*time.Hour)) {
		t.Fatalf("an expired shared sign-in was not renewed: %+v", y)
	}
	if _, err := w.use(b.SSOToken); err != nil {
		t.Fatal(err)
	}
}

// An old token that is unknown, ended or another sign-in app's is ignored,
// and a new shared sign-in starts. The other app's is left as it was.
func TestSSOSignInAgainIgnoresUnusableTokens(t *testing.T) {
	cases := map[string]func(w *ssoWorld) (send string, keep *domain.SSOSession){
		"unknown": func(w *ssoWorld) (string, *domain.SSOSession) { return security.NewToken("chso_"), nil },
		"ended": func(w *ssoWorld) (string, *domain.SSOSession) {
			a := w.start(w.user)
			must(w.t, w.logout(a.SSOToken))
			return a.SSOToken, w.shared(a.SSOToken)
		},
		"another sign-in app's": func(w *ssoWorld) (string, *domain.SSOSession) {
			a := w.start(w.user)
			// The sign-in app changes behind the service's back, so the old
			// one is not ended.
			must(w.t, w.Store.SetTenantSSOApplication(ctx, w.tenant.ID, w.app.ID, w.Clock.Now()))
			w.signIn = w.app
			return a.SSOToken, w.shared(a.SSOToken)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w := newSSOWorld(t)
			send, keep := setup(w)
			b, err := w.sso(w.req(), again(w.user, send))
			must(t, err)
			y := w.shared(b.SSOToken)
			if keep != nil && y.ID == keep.ID {
				t.Fatal("an unusable old token was renewed")
			}
			if _, renewed := w.st.counts(); renewed != 0 {
				t.Fatal("something was renewed")
			}
			if keep != nil {
				if now := w.shared(send); now.TokenHash != keep.TokenHash || (now.EndedAt == nil) != (keep.EndedAt == nil) ||
					!now.LastUsedAt.Equal(keep.LastUsedAt) {
					t.Fatalf("the old shared sign-in changed: %+v", now)
				}
			}
			// The other app's token cannot be used here either.
			_, err = w.use(send)
			wantSSOCode(t, err, "login_required")
		})
	}
}

// A sign-in that fails changes nothing about the old shared sign-in.
func TestSSOFailedSignInKeepsTheOldOne(t *testing.T) {
	w := newSSOWorld(t)
	bob := w.register("bob@example.com")
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	first := w.redeem(a.Code)
	for _, u := range []*domain.User{w.user, bob} {
		in := again(u, a.SSOToken)
		in.SignIn.Password = "wrong password!"
		_, err := w.sso(w.req(), in)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	if y := w.shared(a.SSOToken); y.TokenHash != x.TokenHash || y.EndedAt != nil || !w.stillOpen(first) {
		t.Fatal("a failed sign-in changed the old shared sign-in")
	}
	if created, renewed := w.st.counts(); created != 1 || renewed != 0 {
		t.Fatalf("created %d and renewed %d after failed sign-ins", created, renewed)
	}
}

// With MFA, nothing is saved until the second step succeeds, and the second
// step applies the old-token rules.
func TestSSOWithMFA(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	bob := w.register("bob@example.com")
	a := w.start(bob) // bob has no MFA
	bobsFirst := w.redeem(a.Code)
	secret := w.enrolMFA(w.user)
	before := w.sessionsOf(w.user.ID)

	_, err := w.sso(w.req(), again(w.user, a.SSOToken))
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "mfa_required" || de.Details["mfa_token"] == "" {
		t.Fatalf("got %v, want mfa_required", err)
	}
	if created, renewed := w.st.counts(); created != 1 || renewed != 0 || w.ended(w.shared(a.SSOToken)) ||
		w.sessionsOf(w.user.ID) != before || !w.stillOpen(bobsFirst) {
		t.Fatal("the first step changed something")
	}
	mfaToken := de.Details["mfa_token"]

	// prompt=none with the second step is still a sign-in.
	req := w.req()
	req.Prompt = "none"
	_, err = w.sso(req, service.SSOInput{SignIn: service.SignInInput{MFAToken: mfaToken, MFACode: totp(secret, w)}})
	wantSSOCode(t, err, "login_required")

	// The second step, with bob's old token: bob's shared sign-in ends.
	b, err := w.sso(w.req(), service.SSOInput{SSOToken: a.SSOToken,
		SignIn: service.SignInInput{MFAToken: mfaToken, MFACode: totp(secret, w)}})
	must(t, err)
	if y := w.shared(b.SSOToken); y.UserID != w.user.ID || !w.ended(w.shared(a.SSOToken)) || w.stillOpen(bobsFirst) {
		t.Fatal("the second step did not apply the old-token rules")
	}
	if _, err := w.use(b.SSOToken); err != nil {
		t.Fatal(err)
	}

	// An mfa_token from another application's sign-in does not work here.
	w.Clock.Advance(time.Minute)
	_, err = w.Svc.AuthorizeWithPassword(ctx, ssoRequest(w.target, ""), w.user.Email, password, "", meta)
	other := challengeFrom(t, true, err)
	_, err = w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: other, MFACode: totp(secret, w)}})
	wantErr(t, err, domain.ErrInvalidMFAToken)
}

func totp(secret []byte, w *ssoWorld) string {
	return testutil.TOTP(w.Clock, secret)
}

// enrolMFA turns MFA on for u and returns the secret.
func (w *ssoWorld) enrolMFA(u *domain.User) []byte {
	w.t.Helper()
	p := w.principal(w.login(u.Email))
	setup, err := w.Svc.BeginTOTP(ctx, p, password, meta)
	must(w.t, err)
	secret := setupSecret(w.t, setup)
	_, err = w.Svc.ConfirmTOTP(ctx, p, totp(secret, w), meta)
	must(w.t, err)
	w.Clock.Advance(time.Minute)
	return secret
}

// signInWithMFA signs the user in through the sign-in app in two steps.
func (w *ssoWorld) signInWithMFA(req service.AuthorizeRequest, old string, secret []byte) *service.SSOAuthorization {
	w.t.Helper()
	_, err := w.sso(req, creds(w.user))
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "mfa_required" {
		w.t.Fatalf("got %v, want mfa_required", err)
	}
	a, err := w.sso(req, service.SSOInput{SSOToken: old,
		SignIn: service.SignInInput{MFAToken: de.Details["mfa_token"], MFACode: totp(secret, w)}})
	must(w.t, err)
	return a
}

// Only email and password, or mfa_token and mfa_code, can sign in here.
func TestSSOInputShape(t *testing.T) {
	w := newSSOWorld(t)
	cases := map[string]service.SignInInput{
		"email and mfa_token": {Email: w.user.Email, Password: password, MFAToken: "x"},
		"mfa_code alone":      {MFACode: "123456"},
		"OPAQUE":              {OPAQUELoginID: "x", KE3: []byte("x")},
		"WebAuthn":            {MFAToken: "x", WebAuthnChallengeID: "x", WebAuthnCredential: []byte("x")},
		"social":              {ExternalState: "x", ExternalCode: "x"},
		"password alone":      {Password: password},
		"password and OPAQUE": {Email: w.user.Email, Password: password, OPAQUELoginID: "x"},
		"password and social": {Email: w.user.Email, Password: password, ExternalCode: "x"},
		"password and key":    {Email: w.user.Email, Password: password, WebAuthnCredential: []byte("x")},
	}
	for name, in := range cases {
		_, err := w.sso(w.req(), service.SSOInput{SignIn: in})
		var de *domain.Error
		if !errors.As(err, &de) || de.Kind != domain.KindInvalid {
			t.Errorf("%s: got %v, want invalid input", name, err)
		}
	}
	if n, _ := w.st.counts(); n != 0 || w.sessionsOf(w.user.ID) != 0 {
		t.Fatal("refused input opened something")
	}
}

// Shared logout ends the shared sign-in first, then every session opened from
// it, and nothing else. It answers nil for a token it does not know, and works
// after the shared sign-in has expired.
func TestSSOLogout(t *testing.T) {
	w := newSSOWorld(t)
	bob := w.register("bob@example.com")
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	one := w.redeem(a.Code)
	b, err := w.use(a.SSOToken)
	must(t, err)
	two := w.redeem(b.Code)
	other := w.start(bob)
	bobs := w.redeem(other.Code)
	ordinary := w.linkedLogin(nil)
	w.st.takeCalls()

	w.Clock.Advance(9 * time.Hour) // expired, not ended
	must(t, w.logout(a.SSOToken))
	if got := w.st.takeCalls(); got != "end-some,revoke-some" {
		t.Fatalf("calls %q, want end then revoke", got)
	}
	if !w.ended(x) || !w.revoked(one.SessionID) || !w.revoked(two.SessionID) {
		t.Fatal("logout missed the shared sign-in or a session")
	}
	if w.ended(w.shared(other.SSOToken)) || w.revoked(bobs.SessionID) || w.revoked(ordinary.SessionID) {
		t.Fatal("logout ended something else")
	}
	if w.events("sso.ended") != 1 || w.auditMentions(a.SSOToken) {
		t.Fatal("logout was not audited, or the token was")
	}

	// Again, and with tokens it does not know: nil.
	must(t, w.logout(a.SSOToken))
	must(t, w.logout(security.NewToken("chso_")))
	must(t, w.logout(""))
	_, err = w.use(a.SSOToken)
	wantSSOCode(t, err, "login_required")
}

// A logout that could not revoke every session says so, so the sign-in app
// can try again; the sessions are already blocked because the shared sign-in
// ended first. If ending fails, nothing is revoked.
func TestSSOLogoutReportsFailures(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	tok := w.redeem(a.Code)

	w.st.failEnd = true
	if err := w.logout(a.SSOToken); err == nil {
		t.Fatal("a failed end was not reported")
	}
	if got := w.st.takeCalls(); got != "end-some" {
		t.Fatalf("calls %q, want only the end", got)
	}
	w.st.failEnd = false

	w.st.failRevoke = true
	if err := w.logout(a.SSOToken); err == nil {
		t.Fatal("a failed revoke was not reported")
	}
	w.st.failRevoke = false
	if w.revoked(tok.SessionID) || w.stillOpen(tok) {
		t.Fatal("the session is revoked although revoking failed, or it still works")
	}
	must(t, w.logout(a.SSOToken))
	if !w.revoked(tok.SessionID) {
		t.Fatal("trying again did not revoke the session")
	}
}

// Another sign-in app's token is not ended by this one.
func TestSSOLogoutOnlyItsOwnTokens(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	must(t, w.Store.SetTenantSSOApplication(ctx, w.tenant.ID, w.app.ID, w.Clock.Now()))
	must(t, w.Svc.SSOLogout(ctx, w.app, a.SSOToken, "", meta))
	if w.ended(w.shared(a.SSOToken)) {
		t.Fatal("a sign-in app ended another's shared sign-in")
	}
}

// The application, tenant and user are read from the database, never from the
// lookup that sign-in checks may use: an empty lookup changes nothing, and a
// stale copy that still allows single sign-on does not allow it.
func TestSSONeverUsesTheLookup(t *testing.T) {
	l := &staleLookup{tenants: map[string]domain.Tenant{}, apps: map[string]domain.Application{}}
	w := newSSOWorldWith(t, func(o *service.Options) { o.Lookup = l })
	a := w.start(w.user)
	_, err := w.use(a.SSOToken)
	must(t, err)

	tn, err := w.Store.GetTenant(ctx, w.tenant.ID)
	must(t, err)
	l.tenants[tn.ID] = *tn
	for _, app := range []*domain.Application{w.signIn, w.target} {
		stored, err := w.Store.GetApplication(ctx, w.tenant.ID, app.ID)
		must(t, err)
		l.apps[stored.ClientID] = *stored
	}
	must(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, false, meta))
	_, err = w.use(a.SSOToken)
	wantSSOCode(t, err, "sso_not_allowed")
	must(t, w.Svc.SetApplicationSSO(ctx, w.tenant.ID, w.target.ID, true, meta))
	must(t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
	_, err = w.sso(w.req(), creds(w.user))
	wantSSOCode(t, err, "sso_not_allowed")
}

// A remembered device never skips the MFA step of a sign-in through the
// sign-in app, even where it would skip it for the sign-in app's own login.
func TestSSORememberedDeviceDoesNotSkipMFA(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	signIn, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.signIn.ID, service.ApplicationInput{TrackDevices: ptr(true)}, meta)
	must(t, err)
	w.signIn = signIn.Application
	_, err = w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(30)}, meta)
	must(t, err)
	secret := w.enrolMFA(w.user)
	_, _, err = w.Svc.Login(ctx, w.signIn, w.user.Email, password, meta)
	remember := meta
	remember.RememberDevice = true
	tok, _, err := w.Svc.LoginMFA(ctx, w.signIn, challengeFrom(t, true, err), totp(secret, w), remember)
	must(t, err)
	device := withDevice(tok.Device.Token)
	// The device does skip the step for the sign-in app's own login.
	_, _, err = w.Svc.Login(ctx, w.signIn, w.user.Email, password, device)
	must(t, err)

	device.RememberDevice = true
	_, err = w.Svc.SSOAuthorize(ctx, w.signIn, w.req(), creds(w.user), "", device)
	wantErr(t, err, domain.ErrMFARequired)
}

// A passkey is not a way to start or renew a shared sign-in: its fields are
// refused, with or without an sso_token, and no challenge is used up.
func TestSSORefusesPasskeyFields(t *testing.T) {
	w := newSSOWorldWith(t, withPasskeys)
	w.setRP(w.signIn, rpID, rpOrigin)
	a := w.start(w.user)
	st, err := w.Svc.BeginPasskeyLogin(ctx, w.signIn, meta)
	must(t, err)
	var de *domain.Error
	for name, in := range map[string]service.SSOInput{
		"challenge and credential": {SignIn: service.SignInInput{PasskeyChallengeID: st.ChallengeID, PasskeyCredential: []byte("{}")}},
		"challenge alone":          {SignIn: service.SignInInput{PasskeyChallengeID: st.ChallengeID}},
		"credential alone":         {SignIn: service.SignInInput{PasskeyCredential: []byte("{}")}},
		"with an sso_token": {SSOToken: a.SSOToken,
			SignIn: service.SignInInput{PasskeyChallengeID: st.ChallengeID, PasskeyCredential: []byte("{}")}},
		"with a password": {SignIn: service.SignInInput{Email: w.user.Email, Password: password, PasskeyChallengeID: st.ChallengeID}},
	} {
		_, err := w.sso(w.req(), in)
		if !errors.As(err, &de) || de.Code != "invalid_request" {
			t.Errorf("%s: got %v, want invalid_request", name, err)
		}
	}
	// The challenge is still there to be used up.
	ch, err := w.Store.ConsumeWebAuthnChallenge(ctx, security.HashToken(st.ChallengeID), w.Clock.Now())
	if err != nil || ch.Kind != domain.PasskeyLogin {
		t.Fatalf("the challenge was used up: %v", err)
	}
}
