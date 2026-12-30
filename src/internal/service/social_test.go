package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

const (
	// socialCallback is the app's page the provider sends the browser back to.
	socialCallback = "https://app.example.com/social"
	// oauthCallback is the redirect_uri of the app's /oauth/authorize requests.
	oauthCallback = "https://app.example.com/cb"
	appOrigin     = "https://app.example.com"
)

var (
	googleAda = socialtest.GoogleUser{Sub: "g-123", Email: "ada@example.com", Name: "Ada Lovelace", EmailVerified: true}
	githubAda = socialtest.GitHubUser{ID: 12345, Login: "ada", Name: "Ada",
		Emails: []socialtest.GitHubEmail{{Email: "ada@other.example", Primary: false, Verified: true},
			{Email: "ada@example.com", Primary: true, Verified: true}}}
	// githubGrace is another person, for worlds where Ada signs up with Google.
	githubGrace = socialtest.GitHubUser{ID: 67890, Login: "grace",
		Emails: []socialtest.GitHubEmail{{Email: "grace@example.com", Primary: true, Verified: true}}}
)

// recordingStore keeps a copy of every external login stored.
type recordingStore struct {
	store.Store
	mu     sync.Mutex
	logins []domain.ExternalLogin
	// identityErr, when set, is what CreateExternalIdentity returns.
	identityErr error
	// editLogin, when set, changes a login before it is stored.
	editLogin func(l *domain.ExternalLogin)
	// beforeCreateUser, when set, runs before a user is created.
	beforeCreateUser func(u *domain.User)
	// afterList, when set, runs after ListExternalIdentities has read.
	afterList func()
	// listIdentitiesErr and deleteIdentityErr, when set, are what listing and
	// deleting external identities return.
	listIdentitiesErr, deleteIdentityErr error
	// beforeConsume runs before a verification token is used up, afterRevoke
	// after a user's sessions are revoked.
	beforeConsume, afterRevoke func()
	// beforeGetProvider and beforePutProvider, when set, run before a provider
	// is read or written; each clears itself first when it is to run once.
	beforeGetProvider, beforePutProvider func()
}

func (r *recordingStore) ListExternalIdentities(ctx context.Context, tenantID, userID string) ([]*domain.ExternalIdentity, error) {
	if r.listIdentitiesErr != nil {
		return nil, r.listIdentitiesErr
	}
	ids, err := r.Store.ListExternalIdentities(ctx, tenantID, userID)
	if r.afterList != nil {
		r.afterList()
	}
	return ids, err
}

func (r *recordingStore) DeleteExternalIdentity(ctx context.Context, tenantID, userID, id string) error {
	if r.deleteIdentityErr != nil {
		return r.deleteIdentityErr
	}
	return r.Store.DeleteExternalIdentity(ctx, tenantID, userID, id)
}

func (r *recordingStore) ConsumeVerificationToken(ctx context.Context, hash, purpose string, now time.Time) (*domain.VerificationToken, error) {
	if r.beforeConsume != nil {
		r.beforeConsume()
	}
	return r.Store.ConsumeVerificationToken(ctx, hash, purpose, now)
}

func (r *recordingStore) RevokeUserSessions(ctx context.Context, tenantID, userID, keep string, now time.Time) (int, error) {
	n, err := r.Store.RevokeUserSessions(ctx, tenantID, userID, keep, now)
	if err == nil && r.afterRevoke != nil {
		r.afterRevoke()
	}
	return n, err
}

func (r *recordingStore) GetIdentityProvider(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, error) {
	if r.beforeGetProvider != nil {
		r.beforeGetProvider()
	}
	return r.Store.GetIdentityProvider(ctx, tenantID, provider)
}

func (r *recordingStore) PutIdentityProvider(ctx context.Context, p *domain.IdentityProvider, cond store.PutCondition) error {
	if r.beforePutProvider != nil {
		r.beforePutProvider()
	}
	return r.Store.PutIdentityProvider(ctx, p, cond)
}

func (r *recordingStore) CreateUser(ctx context.Context, u *domain.User) error {
	if r.beforeCreateUser != nil {
		r.beforeCreateUser(u)
	}
	return r.Store.CreateUser(ctx, u)
}

func (r *recordingStore) CreateExternalIdentity(ctx context.Context, x *domain.ExternalIdentity) error {
	if r.identityErr != nil {
		return r.identityErr
	}
	return r.Store.CreateExternalIdentity(ctx, x)
}

func (r *recordingStore) CreateExternalLogin(ctx context.Context, l *domain.ExternalLogin) error {
	if r.editLogin != nil {
		r.editLogin(l)
	}
	r.mu.Lock()
	r.logins = append(r.logins, *l)
	r.mu.Unlock()
	return r.Store.CreateExternalLogin(ctx, l)
}

func (r *recordingStore) stored() []domain.ExternalLogin {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.ExternalLogin(nil), r.logins...)
}

// socialWorld has social sign-in on, talking to a fake Google and GitHub.
// Its application has the two callbacks registered.
type socialWorld struct {
	*world
	fake *socialtest.Fake
	rec  *recordingStore
	// Set in a generic world only.
	oidc *socialtest.OIDCFake
	logs *bytes.Buffer
}

// newGenericWorld is newSocialSignInWorld with generic providers on and a fake
// one, and with what the service logs in logs.
func newGenericWorld(t *testing.T, mods ...func(*service.Options)) *socialWorld {
	t.Helper()
	return newGenericWorldWith(t, func(f *socialtest.Fake, o *socialtest.OIDCFake) *social.Client {
		return f.ClientWith(o, 5*time.Second)
	}, mods...)
}

// newGenericWorldWith is newGenericWorld with another provider client.
func newGenericWorldWith(t *testing.T, client func(*socialtest.Fake, *socialtest.OIDCFake) *social.Client, mods ...func(*service.Options)) *socialWorld {
	t.Helper()
	fake, oidc := socialtest.New(t), socialtest.NewOIDC(t)
	rec := &recordingStore{Store: memory.New()}
	var opt service.Options
	env := testutil.NewEnv(t, rec, func(o *service.Options) {
		o.SocialKey, o.SocialOIDC, o.Social = socialKey, true, client(fake, oidc)
		for _, mod := range mods {
			mod(o)
		}
		opt = *o
	})
	// The same service again, with a log to read.
	logs := &bytes.Buffer{}
	svc, err := service.New(rec, testutil.KeyRing(t), env.Mail, opt, slog.New(slog.NewTextHandler(logs, nil)))
	must(t, err)
	env.Svc = svc
	fake.Now, oidc.Now = env.Clock.Now, env.Clock.Now
	w := &socialWorld{world: &world{Env: env, t: t}, fake: fake, rec: rec, oidc: oidc, logs: logs}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	return w
}

// oidcInput is what creating a provider at the world's fake needs.
func (w *socialWorld) oidcInput(name string) service.IdentityProviderInput {
	return service.IdentityProviderInput{ClientID: ptr("cid-" + name), ClientSecret: ptr(socialtest.DefaultClientSecret),
		Issuer: ptr(w.oidc.Issuer)}
}

// configureOIDC sets up the generic provider name for the tenant.
func (w *socialWorld) configureOIDC(name string, mod func(*service.IdentityProviderInput)) *service.IdentityProviderView {
	w.t.Helper()
	in := w.oidcInput(name)
	if mod != nil {
		mod(&in)
	}
	v, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, name, in, meta)
	must(w.t, err)
	return v
}

func newSocialSignInWorld(t *testing.T, mods ...func(*service.Options)) *socialWorld {
	t.Helper()
	return newSocialSignInWorldOn(t, memory.New(), mods...)
}

// newSocialSignInWorldOn is newSocialSignInWorld on base.
func newSocialSignInWorldOn(t *testing.T, base store.Store, mods ...func(*service.Options)) *socialWorld {
	t.Helper()
	fake := socialtest.New(t)
	rec := &recordingStore{Store: base}
	env := testutil.NewEnv(t, rec, func(o *service.Options) {
		for _, mod := range mods {
			mod(o)
		}
		o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
	})
	fake.Now = env.Clock.Now
	w := &socialWorld{world: &world{Env: env, t: t}, fake: fake, rec: rec}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	return w
}

// allowRedirects registers both callbacks and the app's origin.
func (w *world) allowRedirects(app *domain.Application) {
	w.t.Helper()
	a, err := w.Svc.UpdateApplication(ctx, app.TenantID, app.ID, service.ApplicationInput{
		RedirectURIs: &[]string{socialCallback, oauthCallback}, AllowedOrigins: &[]string{appOrigin}}, meta)
	must(w.t, err)
	*app = *a.Application
}

// configure sets up provider for the tenant with the fake's client secret.
func (w *world) configure(tenantID, provider string, allowSignUp bool) {
	w.t.Helper()
	_, err := w.Svc.SetIdentityProvider(ctx, tenantID, provider, service.IdentityProviderInput{
		ClientID: ptr("cid-" + provider), ClientSecret: ptr(socialtest.DefaultClientSecret),
		Enabled: ptr(true), AllowSignUp: ptr(allowSignUp)}, meta)
	must(w.t, err)
}

func (w *socialWorld) start(app *domain.Application, provider string) *service.ExternalStart {
	w.t.Helper()
	st, err := w.Svc.StartExternalLogin(ctx, app, provider, socialCallback, meta)
	must(w.t, err)
	return st
}

// consent plays the user approving at the provider (a GoogleUser or a
// GitHubUser) and returns what the provider sends the browser back with.
func (w *socialWorld) consent(st *service.ExternalStart, user any) (code, state string) {
	switch u := user.(type) {
	case socialtest.GoogleUser:
		return w.fake.ConsentGoogle(st.AuthorizationURL, u)
	case socialtest.GitHubUser:
		return w.fake.ConsentGitHub(st.AuthorizationURL, u)
	}
	panic("unknown provider user")
}

func providerOf(user any) string {
	if _, ok := user.(socialtest.GitHubUser); ok {
		return "github"
	}
	return "google"
}

// signInWith runs a whole direct sign-in at app.
func (w *socialWorld) signInWith(app *domain.Application, user any) (*service.Tokens, *service.UserView, error) {
	w.t.Helper()
	provider := providerOf(user)
	code, state := w.consent(w.start(app, provider), user)
	return w.Svc.FinishExternalLogin(ctx, app, provider, state, code, meta)
}

// failures counts user.external.failed events with reason in the tenant.
func (w *world) failures(tenantID, reason string) int {
	w.t.Helper()
	evs, _, err := w.Store.ListAuditEvents(ctx, tenantID, store.AuditFilter{Type: "user.external.failed"}, store.Page{Limit: 100})
	must(w.t, err)
	n := 0
	for _, e := range evs {
		if e.Metadata["reason"] == reason {
			n++
		}
	}
	return n
}

func (w *world) userCount() int {
	w.t.Helper()
	_, n, err := w.Store.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, store.Page{Limit: 1})
	must(w.t, err)
	return n
}

func (w *world) sessionsOf(userID string) int {
	w.t.Helper()
	_, n, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: userID}, store.Page{})
	must(w.t, err)
	return n
}

// link links userID to an account at provider, as the link flow will.
func (w *world) link(userID, provider, subject string) {
	w.t.Helper()
	must(w.t, w.Store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: security.NewID(), TenantID: w.tenant.ID,
		UserID: userID, Provider: provider, Subject: subject, Email: "old@example.com", CreatedAt: w.Clock.Now()}))
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authRequest(app *domain.Application) (service.AuthorizeRequest, string) {
	verifier, challenge := pkce()
	return service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: oauthCallback, State: "s", Scope: "openid",
		CodeChallenge: challenge, CodeChallengeMethod: "S256", Nonce: "n"}, verifier
}

func externalInput(state, code string) service.SignInInput {
	return service.SignInInput{ExternalState: state, ExternalCode: code}
}

func testSignInAndUp(t *testing.T, user any, subject, name string) {
	w := newSocialSignInWorld(t)
	provider := providerOf(user)
	w.configure(w.tenant.ID, provider, true)

	tok, u, err := w.signInWith(w.app, user)
	must(t, err)
	if tok.AccessToken == "" || tok.RefreshToken == "" || u.LastLoginAt == nil {
		t.Fatalf("want tokens and a signed-in user: %+v %+v", tok, u)
	}
	if c := w.claims(tok.AccessToken); c.Subject != u.ID || c.Email != "ada@example.com" {
		t.Fatalf("claims %+v", c)
	}
	stored, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	if stored.Status != domain.StatusActive || !stored.EmailVerified || stored.PasswordHash != "" ||
		stored.Email != "ada@example.com" || stored.Name != name {
		t.Fatalf("new user %+v", stored)
	}
	ids, err := w.Store.ListExternalIdentities(ctx, w.tenant.ID, u.ID)
	must(t, err)
	if len(ids) != 1 || ids[0].Provider != provider || ids[0].Subject != subject || ids[0].Email != "ada@example.com" ||
		ids[0].LastUsedAt != nil {
		t.Fatalf("identities %+v", ids)
	}
	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.external.signed_up"}, store.Page{Limit: 5})
	must(t, err)
	if n != 1 || evs[0].TargetID != u.ID || len(evs[0].Metadata) != 2 || evs[0].Metadata["provider"] != provider ||
		evs[0].Metadata["client_id"] != w.app.ClientID {
		t.Fatalf("signed_up events %+v", evs)
	}
	if w.events("user.login.succeeded") != 1 {
		t.Fatal("the sign-in was not audited")
	}

	// The second sign-in uses the link.
	w.Clock.Advance(time.Minute)
	_, again, err := w.signInWith(w.app, user)
	must(t, err)
	if again.ID != u.ID || w.userCount() != 1 || w.events("user.external.signed_up") != 1 {
		t.Fatal("the second sign-in must use the link")
	}
	ids, _ = w.Store.ListExternalIdentities(ctx, w.tenant.ID, u.ID)
	if len(ids) != 1 || ids[0].LastUsedAt == nil || !ids[0].LastUsedAt.Equal(w.Clock.Now()) {
		t.Fatalf("LastUsedAt not set: %+v", ids)
	}
}

func TestExternalSignInGoogle(t *testing.T) { testSignInAndUp(t, googleAda, "g-123", "Ada Lovelace") }

func TestExternalSignInGitHub(t *testing.T) { testSignInAndUp(t, githubAda, "12345", "Ada") }

func TestExternalStartURL(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)
	for provider, user := range map[string]any{"google": googleAda, "github": githubGrace} {
		t.Run(provider, func(t *testing.T) {
			before := len(w.rec.stored())
			st := w.start(w.app, provider)
			auth := w.fake.Endpoints.GoogleAuth
			if provider == "github" {
				auth = w.fake.Endpoints.GitHubAuth
			}
			got, err := url.Parse(st.AuthorizationURL)
			must(t, err)
			want, _ := url.Parse(auth)
			if got.Scheme != want.Scheme || got.Host != want.Host || got.Path != want.Path {
				t.Fatalf("authorization URL %s, want %s", st.AuthorizationURL, auth)
			}
			q := got.Query()
			if st.ExpiresIn != 600 || !strings.HasPrefix(st.State, "chx_") || q.Get("state") != st.State ||
				q.Get("client_id") != "cid-"+provider || q.Get("redirect_uri") != socialCallback ||
				q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
				t.Fatalf("start %+v, query %v", st, q)
			}
			nonce := q.Get("nonce")
			if (provider == "google") != strings.HasPrefix(nonce, "chn_") {
				t.Fatalf("nonce %q for %s", nonce, provider)
			}

			logins := w.rec.stored()
			if len(logins) != before+1 {
				t.Fatalf("want one stored login, have %d", len(logins)-before)
			}
			l := logins[len(logins)-1]
			if l.ID != security.HashToken(st.State) || strings.Contains(l.ID, st.State) || l.TenantID != w.tenant.ID ||
				l.ApplicationID != w.app.ID || l.Provider != provider || l.RedirectURI != socialCallback ||
				l.LinkUserID != "" || l.AuthorizeRequest != "" || !l.ExpiresAt.Equal(w.Clock.Now().Add(10*time.Minute)) || l.UsedAt != nil {
				t.Fatalf("stored login %+v", l)
			}
			if l.Nonce == "" || (nonce != "" && strings.Contains(l.Nonce, nonce)) {
				t.Fatalf("nonce not sealed: %q", l.Nonce)
			}

			// The verifier is only ever sent to the provider's token endpoint.
			requests := len(w.fake.TokenRequests())
			code, state := w.consent(st, user)
			_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, provider, state, code, meta)
			must(t, err)
			form := w.fake.TokenRequests()[requests]
			v := form.Get("code_verifier")
			sum := sha256.Sum256([]byte(v))
			if len(v) != 43 || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
				t.Fatalf("verifier %q does not match the challenge", v)
			}
			if l.Verifier == "" || strings.Contains(l.Verifier, v) {
				t.Fatalf("verifier not sealed: %q", l.Verifier)
			}
		})
	}
}

func TestExternalStateIsSingleUse(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	code, state := w.consent(w.start(w.app, "google"), googleAda)
	_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	must(t, err)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	wantErr(t, err, domain.ErrInvalidExternalState)

	// A finish that failed at the provider still used the state up, although
	// the provider never saw the code.
	code, state = w.consent(w.start(w.app, "google"), googleAda)
	w.fake.Fail["google_token"] = 400
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	wantErr(t, err, domain.ErrExternalSignInFailed)
	delete(w.fake.Fail, "google_token")
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	wantErr(t, err, domain.ErrInvalidExternalState)

	// Finishes sent at the same moment: exactly one gets through.
	code, state = w.consent(w.start(w.app, "google"), googleAda)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
			if err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, domain.ErrInvalidExternalState) {
				t.Errorf("concurrent finish: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent finishes succeeded, want 1", ok)
	}
}

func TestExternalStateExpires(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	code, state := w.consent(w.start(w.app, "google"), googleAda)
	w.Clock.Advance(10*time.Minute - time.Second)
	_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	must(t, err)

	code, state = w.consent(w.start(w.app, "google"), googleAda)
	w.Clock.Advance(10 * time.Minute)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	wantErr(t, err, domain.ErrInvalidExternalState)
}

func TestExternalStateIsBound(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	w.allowRedirects(other.Application)
	tn2, app2, _ := w.newTenant("globex")
	w.allowRedirects(app2)
	w.configure(tn2.ID, "google", true)
	_, ada := w.signedIn("ada@example.com")
	req, _ := authRequest(w.app)

	direct := func() (code, state string) { return w.consent(w.start(w.app, "google"), googleAda) }
	authorized := func() (code, state string) {
		st, err := w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
		must(t, err)
		return w.consent(st, googleAda)
	}
	finish := func(app *domain.Application, provider string) func(state, code string) error {
		return func(state, code string) error {
			_, _, err := w.Svc.FinishExternalLogin(ctx, app, provider, state, code, meta)
			return err
		}
	}
	authorize := func(r service.AuthorizeRequest) func(state, code string) error {
		return func(state, code string) error {
			_, err := w.Svc.AuthorizeUser(ctx, r, externalInput(state, code), appOrigin, meta)
			return err
		}
	}
	changed := req
	changed.State = "other"

	for name, c := range map[string]struct {
		start      func() (code, state string)
		wrong, use func(state, code string) error
	}{
		"other_app":      {direct, finish(other.Application, "google"), finish(w.app, "google")},
		"other_tenant":   {direct, finish(app2, "google"), finish(w.app, "google")},
		"other_provider": {direct, finish(w.app, "github"), finish(w.app, "google")},
		"link_state_at_sign_in": {func() (string, string) {
			return w.startLink(ada, googleAda)
		}, finish(w.app, "google"), nil},
		"authorize_state_direct":    {authorized, finish(w.app, "google"), authorize(req)},
		"direct_state_authorize":    {direct, authorize(req), finish(w.app, "google")},
		"changed_authorize_request": {authorized, authorize(changed), authorize(req)},
	} {
		t.Run(name, func(t *testing.T) {
			// The refusal is audited in the tenant of the application that finished.
			mismatches := func() int {
				return w.failures(w.tenant.ID, "state_mismatch") + w.failures(tn2.ID, "state_mismatch")
			}
			users, before := w.userCount(), mismatches()
			code, state := c.start()
			wantErr(t, c.wrong(state, code), domain.ErrInvalidExternalState)
			if mismatches() != before+1 {
				t.Error("the mismatch was not audited")
			}
			// The state is used up: the right finish no longer works either.
			if c.use != nil {
				wantErr(t, c.use(state, code), domain.ErrInvalidExternalState)
			}
			if w.userCount() != users {
				t.Error("a refused finish created a user")
			}
		})
	}
}

func TestExternalRedirectMustBeRegistered(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	req, _ := authRequest(w.app)
	for _, bad := range []string{"https://evil.example/social", socialCallback + "/x", socialCallback + "x",
		socialCallback + "/", socialCallback + "?next=1", "HTTPS://app.example.com/social", ""} {
		_, err := w.Svc.StartExternalLogin(ctx, w.app, "google", bad, meta)
		wantErr(t, err, domain.ErrInvalidRedirectURI)
		_, err = w.Svc.StartExternalAuthorize(ctx, req, "google", bad, appOrigin, meta)
		wantErr(t, err, domain.ErrInvalidRedirectURI)
	}
	if n := len(w.rec.stored()); n != 0 {
		t.Fatalf("a refused start stored %d logins", n)
	}
}

func TestExternalNoTakeoverByEmail(t *testing.T) {
	for name, c := range map[string]struct {
		allowSignUp bool
		email       string
	}{
		"existing_user":            {false, "ada@example.com"},
		"case_variant":             {true, " Ada@Example.COM"},
		"sign_up_on_existing_user": {true, "ada@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSocialSignInWorld(t)
			w.configure(w.tenant.ID, "google", c.allowSignUp)
			w.configure(w.tenant.ID, "github", c.allowSignUp)
			ada := w.register("ada@example.com")
			g := googleAda
			g.Email = strings.TrimSpace(c.email)
			gh := githubAda
			gh.Emails = []socialtest.GitHubEmail{{Email: g.Email, Primary: true, Verified: true}}
			for _, user := range []any{g, gh} {
				tok, u, err := w.signInWith(w.app, user)
				wantErr(t, err, domain.ErrExternalAccountNotLinked)
				if tok != nil || u != nil {
					t.Fatal("a refusal returned a user")
				}
			}
			if ids, _ := w.Store.ListExternalIdentities(ctx, w.tenant.ID, ada.ID); len(ids) != 0 {
				t.Fatalf("an identity was linked: %+v", ids)
			}
			if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "google", g.Sub); !errors.Is(err, domain.ErrNotFound) {
				t.Fatal("the provider account was linked")
			}
			if w.sessionsOf(ada.ID) != 0 || w.userCount() != 1 || w.failures(w.tenant.ID, "email_in_use") != 2 {
				t.Fatal("want no session, no new user and two email_in_use audits")
			}
			w.login("ada@example.com") // the account is unchanged
		})
	}
}

func TestExternalSignUpOffByDefault(t *testing.T) {
	w := newSocialSignInWorld(t)
	// Configured with only the required fields.
	_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "google", service.IdentityProviderInput{
		ClientID: ptr("cid-google"), ClientSecret: ptr(socialtest.DefaultClientSecret)}, meta)
	must(t, err)
	_, _, err = w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)
	if w.userCount() != 0 || w.failures(w.tenant.ID, "sign_up_off") != 1 {
		t.Fatal("want no user and one sign_up_off audit")
	}
	if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "google", googleAda.Sub); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("an identity was created")
	}
}

// Ruling 15: a sign-up whose link cannot be stored leaves no user behind.
func TestExternalSignUpLinkFails(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.rec.identityErr = domain.ErrConflict // linked by a sign-up at the same moment
	_, _, err := w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalIdentityInUse)
	if w.userCount() != 0 || w.events("user.external.signed_up") != 0 || w.failures(w.tenant.ID, "identity_in_use") != 1 {
		t.Fatal("want the new user deleted, no sign-up audited and the refusal audited")
	}
	w.rec.identityErr = errors.New("database down")
	_, _, err = w.signInWith(w.app, googleAda)
	if err == nil || errors.Is(err, domain.ErrExternalIdentityInUse) || w.userCount() != 0 {
		t.Fatalf("got %v with %d users, want the store's error and no user", err, w.userCount())
	}
	w.rec.identityErr = nil
	_, _, err = w.signInWith(w.app, googleAda)
	must(t, err)
}

// A sign-up that loses the race for its email to another sign-up is refused
// like any address that has an account.
func TestExternalSignUpEmailTakenMeanwhile(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	var other *domain.User
	w.rec.beforeCreateUser = func(u *domain.User) {
		w.rec.beforeCreateUser = nil
		other = &domain.User{ID: security.NewID(), TenantID: u.TenantID, Email: u.Email, PasswordHash: "x",
			Status: domain.StatusActive, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
		must(t, w.rec.Store.CreateUser(ctx, other))
	}
	_, _, err := w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)
	if other == nil || w.userCount() != 1 || w.failures(w.tenant.ID, "email_in_use") != 1 || w.sessionsOf(other.ID) != 0 {
		t.Fatal("want only the other user, no session and an email_in_use audit")
	}
	if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "google", googleAda.Sub); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("the provider account was linked")
	}
}

// Two finishes for the same new provider account: the loser finds the address
// taken, but the account is now linked, so it signs in as that user.
func TestExternalConcurrentFirstSignUp(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	var winner *domain.User
	w.rec.beforeCreateUser = func(u *domain.User) {
		w.rec.beforeCreateUser = nil
		winner = &domain.User{ID: security.NewID(), TenantID: u.TenantID, Email: u.Email, Status: domain.StatusActive,
			CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
		must(t, w.rec.Store.CreateUser(ctx, winner))
		w.link(winner.ID, "google", googleAda.Sub)
	}
	tok, u, err := w.signInWith(w.app, googleAda)
	must(t, err)
	if winner == nil || tok == nil || u == nil || u.ID != winner.ID || w.userCount() != 1 {
		t.Fatalf("want a sign-in as the user that won, got %+v", u)
	}
}

// A redirect URI removed from the application between start and finish is
// not used: the code is not redeemed.
func TestExternalRedirectRemovedBeforeFinish(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	req, _ := authRequest(w.app)
	direct := w.start(w.app, "google")
	authorized, err := w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
	must(t, err)
	a, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{RedirectURIs: &[]string{oauthCallback}}, meta)
	must(t, err)
	*w.app = *a.Application

	code, state := w.consent(direct, googleAda)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	code, state = w.consent(authorized, googleAda)
	_, err = w.Svc.AuthorizeUser(ctx, req, externalInput(state, code), appOrigin, meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	if len(w.fake.TokenRequests()) != 0 || w.userCount() != 0 || w.failures(w.tenant.ID, "redirect_uri_removed") != 2 {
		t.Fatal("want no code redeemed, no user and two redirect_uri_removed audits")
	}
}

// A social sign-in proves the provider account, not the password, so it must
// not reset the count of wrong passwords: whoever holds the provider account
// could otherwise guess passwords forever, one short of the lock each time.
func TestExternalSignInKeepsPasswordCount(t *testing.T) {
	wrong := func(w *world, email string) {
		w.t.Helper()
		_, _, err := w.Svc.Login(ctx, w.app, email, "wrong password guess", meta)
		wantErr(w.t, err, domain.ErrInvalidCredentials)
	}
	count := func(w *world, userID string) int {
		w.t.Helper()
		u, err := w.Store.GetUser(ctx, w.tenant.ID, userID)
		must(w.t, err)
		return u.FailedLogins
	}

	t.Run("without_mfa", func(t *testing.T) {
		w := newSocialSignInWorld(t) // locks at 3
		w.configure(w.tenant.ID, "google", false)
		ada := w.register("ada@example.com")
		w.link(ada.ID, "google", googleAda.Sub)
		wrong(w.world, ada.Email)
		wrong(w.world, ada.Email)
		w.Clock.Advance(time.Minute)
		_, _, err := w.signInWith(w.app, googleAda)
		must(t, err)
		stored, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)
		if stored.FailedLogins != 2 || stored.LastLoginAt == nil || !stored.LastLoginAt.Equal(w.Clock.Now()) {
			t.Fatalf("want the count kept and the sign-in recorded: %+v", stored)
		}
		wrong(w.world, ada.Email)
		_, _, err = w.Svc.Login(ctx, w.app, ada.Email, password, meta)
		wantErr(t, err, domain.ErrAccountLocked)
	})

	t.Run("with_mfa", func(t *testing.T) {
		fake := socialtest.New(t)
		ww := newWebAuthnWorldWith(t, memory.New(), func(o *service.Options) {
			withWebAuthn(o)
			o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
		})
		fake.Now = ww.Clock.Now
		w := &socialWorld{world: ww.world, fake: fake}
		w.allowRedirects(w.app)
		w.configure(w.tenant.ID, "google", false)
		w.link(ww.user.ID, "google", googleAda.Sub)
		ww.addKey("YubiKey", "key-1") // locks at 5
		for range 4 {
			wrong(w.world, ww.user.Email)
		}

		// The first step and a code.
		ww.Clock.Advance(time.Minute)
		_, _, err := w.signInWith(w.app, googleAda)
		token := challengeFrom(t, true, err)
		_, _, err = w.Svc.LoginMFA(ctx, w.app, token, ww.code(), meta)
		must(t, err)
		// The first step and a security key.
		ww.Clock.Advance(time.Minute)
		_, _, err = w.signInWith(w.app, googleAda)
		token = challengeFrom(t, true, err)
		st := ww.startLogin(w.app, token)
		_, _, err = ww.finishLogin(token, st, assertion(st, "key-1", 1))
		must(t, err)
		if n := count(w.world, ww.user.ID); n != 4 {
			t.Fatalf("failed_logins=%d after social sign-ins, want 4", n)
		}
		wrong(w.world, ww.user.Email)
		_, _, err = w.Svc.Login(ctx, w.app, ww.user.Email, password, meta)
		wantErr(t, err, domain.ErrAccountLocked)
	})
}

func TestExternalSignInRequiresMFA(t *testing.T) {
	fake := socialtest.New(t)
	ww := newWebAuthnWorldWith(t, memory.New(), func(o *service.Options) {
		withWebAuthn(o)
		o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
	})
	fake.Now = ww.Clock.Now
	w := &socialWorld{world: ww.world, fake: fake}
	w.allowRedirects(w.app)
	w.configure(w.tenant.ID, "google", false)
	w.link(ww.user.ID, "google", googleAda.Sub)

	// With a code.
	before := ww.sessions()
	tok, u, err := w.signInWith(w.app, googleAda)
	token := challengeFrom(t, tok == nil && u == nil, err)
	if ww.sessions() != before {
		t.Fatal("the provider alone opened a session")
	}
	ww.Clock.Advance(time.Minute)
	tok, u, err = w.Svc.LoginMFA(ctx, w.app, token, ww.code(), meta)
	must(t, err)
	if u.ID != ww.user.ID || tok.AccessToken == "" || ww.sessions() != before+1 {
		t.Fatal("the code must finish the sign-in")
	}

	// With a security key.
	ww.addKey("YubiKey", "key-1")
	ww.Clock.Advance(time.Minute)
	_, _, err = w.signInWith(w.app, googleAda)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["webauthn"] != "true" {
		t.Fatalf("want the security key hint: %v", err)
	}
	token = challengeFrom(t, true, err)
	st := ww.startLogin(w.app, token)
	_, u, err = ww.finishLogin(token, st, assertion(st, "key-1", 1))
	must(t, err)
	if u.ID != ww.user.ID {
		t.Fatal("the key must finish the sign-in")
	}

	// In the code flow.
	req, verifier := authRequest(w.app)
	start, err := w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
	must(t, err)
	code, state := w.consent(start, googleAda)
	res, err := w.Svc.AuthorizeUser(ctx, req, externalInput(state, code), appOrigin, meta)
	token = challengeFrom(t, res == nil, err)
	ww.Clock.Advance(time.Minute)
	res, err = w.Svc.AuthorizeUser(ctx, req, service.SignInInput{MFAToken: token, MFACode: ww.code()}, appOrigin, meta)
	must(t, err)
	tok, _, err = w.Svc.ExchangeCode(ctx, w.app, res.Code, oauthCallback, verifier, meta)
	must(t, err)
	if w.claims(tok.AccessToken).Subject != ww.user.ID {
		t.Fatal("the code must belong to the user")
	}
}

func TestExternalSignInLockedOrDisabled(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	ada := w.register("ada@example.com")
	w.link(ada.ID, "google", googleAda.Sub)

	must(t, w.Store.LockUser(ctx, w.tenant.ID, ada.ID, w.Clock.Now().Add(5*time.Minute)))
	_, _, err := w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrAccountLocked)
	if w.sessionsOf(ada.ID) != 0 || w.failures(w.tenant.ID, "account_locked") != 1 {
		t.Fatal("a locked user must get no session, and the refusal must be audited")
	}
	w.Clock.Advance(6 * time.Minute)
	_, _, err = w.signInWith(w.app, googleAda)
	must(t, err)

	_, err = w.Svc.UpdateUser(ctx, w.tenant.ID, ada.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
	must(t, err)
	sessions := w.sessionsOf(ada.ID)
	_, _, err = w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrAccountDisabled)
	if w.sessionsOf(ada.ID) != sessions || w.failures(w.tenant.ID, "account_disabled") != 1 {
		t.Fatal("a disabled user must get no session, and the refusal must be audited")
	}
}

// Review Focus 2: a linked user signs in by subject whatever email the
// provider now reports; only the identity's email follows it.
func TestExternalSignInEmailChanged(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	_, ada, err := w.signInWith(w.app, googleAda)
	must(t, err)
	bob := w.register("bob@example.com")

	for _, c := range []struct{ email, stored string }{
		{"Ada.Lovelace@Example.ORG", "ada.lovelace@example.org"},
		{"ADA@EXAMPLE.COM", "ada@example.com"},
		{"bob@example.com", "bob@example.com"}, // another user's address
	} {
		g := googleAda
		g.Email = c.email
		_, u, err := w.signInWith(w.app, g)
		must(t, err)
		if u.ID != ada.ID {
			t.Fatalf("%s signed in as %s, want Ada", c.email, u.Email)
		}
		x, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "google", googleAda.Sub)
		must(t, err)
		stored, err := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)
		must(t, err)
		if x.Email != c.stored || stored.Email != "ada@example.com" || !stored.EmailVerified {
			t.Fatalf("%s: identity email %q, user %+v", c.email, x.Email, stored)
		}
	}
	if w.sessionsOf(bob.ID) != 0 {
		t.Fatal("Bob was signed in")
	}
}

// Review Focus 3: a provider that is turned off or deleted refuses sign-ins,
// also ones started before, and works again once configured.
func TestExternalProviderRemoved(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	_, ada, err := w.signInWith(w.app, googleAda)
	must(t, err)

	disable := func() {
		_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "google", service.IdentityProviderInput{Enabled: ptr(false)}, meta)
		must(t, err)
	}
	remove := func() { must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "google", meta)) }
	for name, off := range map[string]func(){"disabled": disable, "deleted": remove} {
		t.Run(name, func(t *testing.T) {
			audits := w.failures(w.tenant.ID, "provider_not_configured")
			off()
			_, err := w.Svc.StartExternalLogin(ctx, w.app, "google", socialCallback, meta)
			wantErr(t, err, domain.ErrProviderNotConfigured)

			w.configure(w.tenant.ID, "google", true)
			code, state := w.consent(w.start(w.app, "google"), googleAda)
			off()
			_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
			wantErr(t, err, domain.ErrProviderNotConfigured)
			if w.failures(w.tenant.ID, "provider_not_configured") != audits+1 {
				t.Fatal("the refusal was not audited")
			}

			w.configure(w.tenant.ID, "google", false)
			_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
			wantErr(t, err, domain.ErrInvalidExternalState)
			_, u, err := w.signInWith(w.app, googleAda)
			must(t, err)
			if u.ID != ada.ID {
				t.Fatal("the link must work again")
			}
		})
	}
}

func TestExternalProviderFailure(t *testing.T) {
	for _, c := range []struct {
		user     any
		endpoint string
	}{{googleAda, "google_token"}, {githubAda, "github_emails"}} {
		t.Run(c.endpoint, func(t *testing.T) {
			w := newSocialSignInWorld(t)
			w.configure(w.tenant.ID, providerOf(c.user), true)
			w.fake.Fail[c.endpoint] = 400
			_, _, err := w.signInWith(w.app, c.user)
			wantErr(t, err, domain.ErrExternalSignInFailed)
			if w.userCount() != 0 || w.failures(w.tenant.ID, "provider_status") != 1 {
				t.Fatal("want no user and the provider's reason in the audit trail")
			}
		})
	}
}

func TestExternalAuthorize(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	spa, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"),
		Type: ptr(domain.AppPublic)}, meta)
	must(t, err)
	w.allowRedirects(spa.Application)
	req, verifier := authRequest(spa.Application)

	// The start checks the request as /oauth/authorize does, before storing anything.
	_, err = w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, "https://evil.example", meta)
	wantErr(t, err, domain.ErrOriginNotAllowed)
	noPKCE := req
	noPKCE.CodeChallenge = ""
	_, err = w.Svc.StartExternalAuthorize(ctx, noPKCE, "google", socialCallback, appOrigin, meta)
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "invalid_request" {
		t.Fatalf("got %v, want invalid_request", err)
	}
	badClient := req
	badClient.RedirectURI = "https://evil.example/cb"
	_, err = w.Svc.StartExternalAuthorize(ctx, badClient, "google", socialCallback, appOrigin, meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	if len(w.rec.stored()) != 0 {
		t.Fatal("a refused start stored a login")
	}

	st, err := w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
	must(t, err)
	code, state := w.consent(st, googleAda)
	// The finish checks the origin again, before using the state.
	_, err = w.Svc.AuthorizeUser(ctx, req, externalInput(state, code), "https://evil.example", meta)
	wantErr(t, err, domain.ErrOriginNotAllowed)
	// response_type defaults to code, so sending it explicitly is the same request.
	withType := req
	withType.ResponseType = "code"
	res, err := w.Svc.AuthorizeUser(ctx, withType, externalInput(state, code), appOrigin, meta)
	must(t, err)
	if res.State != "s" || res.RedirectURI != oauthCallback {
		t.Fatalf("authorization %+v", res)
	}
	tok, scope, err := w.Svc.ExchangeCode(ctx, spa.Application, res.Code, oauthCallback, verifier, meta)
	must(t, err)
	c, err := jwt.Verify(tok.AccessToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test", Audience: spa.ClientID, Now: w.Clock.Now})
	must(t, err)
	if tok.IDToken == "" || scope != "openid" || c.Email != "ada@example.com" {
		t.Fatalf("tokens %+v %q", tok, scope)
	}
}

func TestAuthorizeNeverMixesExternal(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	const state, code = "chx_state", "provider-code"
	others := map[string]func(*service.SignInInput){
		"email":                 func(in *service.SignInInput) { in.Email = "ada@example.com" },
		"password":              func(in *service.SignInInput) { in.Password = password },
		"mfa_token":             func(in *service.SignInInput) { in.MFAToken = "token" },
		"mfa_code":              func(in *service.SignInInput) { in.MFACode = "123456" },
		"opaque_login_id":       func(in *service.SignInInput) { in.OPAQUELoginID = "chl_x" },
		"ke3":                   func(in *service.SignInInput) { in.KE3 = []byte("ke3") },
		"webauthn_challenge_id": func(in *service.SignInInput) { in.WebAuthnChallengeID = "wch_x" },
		"webauthn_credential":   func(in *service.SignInInput) { in.WebAuthnCredential = []byte("{}") },
	}
	external := map[string]service.SignInInput{
		"state":          {ExternalState: state},
		"code":           {ExternalCode: code},
		"state and code": externalInput(state, code),
	}
	cases := map[string]service.SignInInput{"only a state": external["state"], "only a code": external["code"]}
	for en, ein := range external {
		for on, set := range others {
			in := ein
			set(&in)
			cases[en+" with "+on] = in
		}
	}
	req, _ := authRequest(w.app)
	const secondStep = "send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else"
	for name, in := range cases {
		_, err := w.Svc.AuthorizeUser(ctx, req, in, appOrigin, meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" || !strings.Contains(de.Message, "external_state") {
			t.Errorf("AuthorizeUser, %s: got %v, want invalid_request", name, err)
		}
		_, _, err = w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		if !errors.As(err, &de) || de.Code != "invalid_request" || de.Message != secondStep {
			t.Errorf("LoginSecondStep, %s: got %v, want invalid_request", name, err)
		}
	}
	_, _, err := w.Svc.LoginSecondStep(ctx, w.app, external["state and code"], meta)
	var de *domain.Error
	if !errors.As(err, &de) || de.Message != secondStep {
		t.Errorf("LoginSecondStep with both external fields: got %v", err)
	}
}

// While social sign-in is off, the external fields and methods do not exist.
func TestExternalOff(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	req, _ := authRequest(w.app)
	for name, in := range map[string]service.SignInInput{
		"state and code":      externalInput("chx_x", "c"),
		"only a state":        {ExternalState: "chx_x"},
		"code with password":  {ExternalCode: "c", Email: "ada@example.com", Password: password},
		"state with mfa_code": {ExternalState: "chx_x", MFAToken: "t", MFACode: "123456"},
	} {
		_, err := w.Svc.AuthorizeUser(ctx, req, in, "", meta)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("AuthorizeUser, %s: got %v, want not_found", name, err)
		}
		_, _, err = w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("LoginSecondStep, %s: got %v, want not_found", name, err)
		}
	}
	_, err := w.Svc.StartExternalLogin(ctx, w.app, "google", socialCallback, meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.StartExternalAuthorize(ctx, req, "google", socialCallback, "", meta)
	wantErr(t, err, domain.ErrNotFound)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "google", "chx_x", "c", meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.AuthorizeWithExternal(ctx, req, "chx_x", "c", "", meta)
	wantErr(t, err, domain.ErrNotFound)
}

func TestExternalFailuresAreAudited(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", false)
	w.register("ada@example.com")

	// Unknown state: no user or tenant can be blamed, so nothing is audited.
	_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", "chx_unknown", "c", meta)
	wantErr(t, err, domain.ErrInvalidExternalState)
	if w.events("user.external.failed") != 0 {
		t.Fatal("an unknown state was audited")
	}

	code, state := w.consent(w.start(w.app, "google"), googleAda)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "github", state, code, meta)
	wantErr(t, err, domain.ErrInvalidExternalState)

	code, state = w.consent(w.start(w.app, "github"), githubAda)
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "github", service.IdentityProviderInput{Enabled: ptr(false)}, meta)
	must(t, err)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "github", state, code, meta)
	wantErr(t, err, domain.ErrProviderNotConfigured)
	w.configure(w.tenant.ID, "github", false)

	w.fake.Fail["google_token"] = 500
	_, _, err = w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalSignInFailed)
	delete(w.fake.Fail, "google_token")

	_, _, err = w.signInWith(w.app, googleAda) // ada@example.com has an account
	wantErr(t, err, domain.ErrExternalAccountNotLinked)

	stranger := githubAda
	stranger.Emails = []socialtest.GitHubEmail{{Email: "eve@example.com", Primary: true, Verified: true}}
	_, _, err = w.signInWith(w.app, stranger)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)

	odd := googleAda
	odd.Sub, odd.Email = "g-odd", "not an address"
	_, _, err = w.signInWith(w.app, odd)
	wantErr(t, err, domain.ErrExternalSignInFailed)

	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.external.failed"}, store.Page{Limit: 100})
	must(t, err)
	got := map[string]int{}
	for _, e := range evs {
		if len(e.Metadata) != 2 || e.Metadata["client_id"] != w.app.ClientID || e.IP != meta.IP {
			t.Errorf("event %+v", e)
		}
		got[e.Metadata["reason"]]++
	}
	want := map[string]int{"state_mismatch": 1, "provider_not_configured": 1, "provider_status": 1, "email_in_use": 1,
		"sign_up_off": 1, "invalid_email": 1}
	if n != 6 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audited reasons %v, want %v", got, want)
	}
}

func TestSocialNeverLogsSecrets(t *testing.T) {
	var logs bytes.Buffer
	var logMu sync.Mutex
	fake := socialtest.New(t)
	st := memory.New()
	clock := testutil.NewClock()
	svc, err := service.New(st, testutil.KeyRing(t), &mailer.Recorder{}, service.Options{Issuer: "https://id.test",
		PBKDF2Iterations: 1000, SocialKey: socialKey, Social: fake.Client(5 * time.Second), Clock: clock.Now, MFAKey: mfaKey,
		SynchronousMail: true}, slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must(t, err)
	fake.Now = clock.Now
	w := &socialWorld{world: &world{Env: &testutil.Env{Svc: svc, Store: st, Mail: &mailer.Recorder{}, Clock: clock}, t: t}, fake: fake}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.allowRedirects(w.app)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)

	var secrets []string
	// consent approves at the provider and collects what the browser holds.
	consent := func(s *service.ExternalStart, user any) (code, state string) {
		code, state = w.consent(s, user)
		q, _ := url.Parse(s.AuthorizationURL)
		secrets = append(secrets, code, state, q.Query().Get("code_challenge"))
		if n := q.Query().Get("nonce"); n != "" {
			secrets = append(secrets, n)
		}
		return code, state
	}
	finishAt := func(provider, startedAt string, user any) error {
		code, state := consent(w.start(w.app, startedAt), user)
		_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, provider, state, code, meta)
		return err
	}
	run := func(provider string, user any) error { return finishAt(provider, provider, user) }
	must(t, run("google", googleAda))
	must(t, run("github", githubGrace))
	w.Clock.Advance(time.Minute)
	must(t, run("google", googleAda))
	fake.Fail["google_token"] = 400
	wantErr(t, run("google", googleAda), domain.ErrExternalSignInFailed)
	delete(fake.Fail, "google_token")
	w.register("bob@example.com")
	bob := googleAda
	bob.Sub, bob.Email = "g-bob", "bob@example.com"
	wantErr(t, run("google", bob), domain.ErrExternalAccountNotLinked)
	// A state finished at the wrong provider.
	wantErr(t, finishAt("github", "google", googleAda), domain.ErrInvalidExternalState)

	// The code flow.
	req, verifier := authRequest(w.app)
	started, err := svc.StartExternalAuthorize(ctx, req, "google", socialCallback, appOrigin, meta)
	must(t, err)
	code, state := consent(started, googleAda)
	res, err := svc.AuthorizeUser(ctx, req, externalInput(state, code), appOrigin, meta)
	must(t, err)
	secrets = append(secrets, res.Code)
	_, _, err = svc.ExchangeCode(ctx, w.app, res.Code, oauthCallback, verifier, meta)
	must(t, err)

	// A user with MFA: mfa_required, then a code.
	mfaUser := w.register("mfa@example.com")
	p := w.principal(w.login("mfa@example.com"))
	setup, err := svc.BeginTOTP(ctx, p, password, meta)
	must(t, err)
	secret := setupSecret(t, setup)
	_, err = svc.ConfirmTOTP(ctx, p, testutil.TOTP(clock, secret), meta)
	must(t, err)
	w.link(mfaUser.ID, "google", "g-mfa")
	clock.Advance(time.Minute)
	mfaGoogle := googleAda
	mfaGoogle.Sub, mfaGoogle.Email = "g-mfa", "mfa@example.com"
	err = run("google", mfaGoogle)
	token := challengeFrom(t, true, err)
	secrets = append(secrets, token)
	_, _, err = svc.LoginMFA(ctx, w.app, token, testutil.TOTP(clock, secret), meta)
	must(t, err)

	// Links: one that works, one refused after the provider, an unlink.
	link := func(p *service.Principal, user any) error {
		started, err := svc.StartExternalLink(ctx, p, providerOf(user), socialCallback, password, meta)
		must(t, err)
		code, state := consent(started, user)
		_, err = svc.FinishExternalLink(ctx, p, providerOf(user), state, code, meta)
		return err
	}
	_, linker := w.signedIn("link@example.com")
	linkerGitHub := githubGrace
	linkerGitHub.ID, linkerGitHub.Login = 424242, "linker"
	must(t, link(linker, linkerGitHub))
	wantErr(t, link(linker, googleAda), domain.ErrExternalIdentityInUse)
	ids, err := svc.ListExternalIdentities(ctx, linker)
	must(t, err)
	must(t, svc.UnlinkExternalIdentity(ctx, linker, ids[0].ID, password, meta))
	secrets = append(secrets, password)

	for _, form := range fake.TokenRequests() {
		secrets = append(secrets, form.Get("code_verifier"))
	}
	secrets = append(secrets, fake.Issued()...)
	secrets = append(secrets, socialtest.DefaultClientSecret)
	if len(fake.Issued()) < 4 {
		t.Fatalf("only %d provider tokens issued", len(fake.Issued()))
	}

	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if !strings.Contains(out, "provider_status") {
		t.Fatalf("the provider failure was not logged: %s", out)
	}
	evs, _, err := st.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 200})
	must(t, err)
	for _, s := range secrets {
		if s == "" {
			t.Fatal("empty secret collected")
		}
		if strings.Contains(out, s) {
			t.Errorf("the log contains a secret: %q", s)
		}
		for _, e := range evs {
			if strings.Contains(fmt.Sprintf("%+v", *e), s) {
				t.Errorf("audit event %s contains a secret: %q", e.Type, s)
			}
		}
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
