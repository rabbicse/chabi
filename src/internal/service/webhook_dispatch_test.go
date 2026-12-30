package service_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// newHookWorldOn is a world with webhooks on, over st.
func newHookWorldOn(t *testing.T, st store.Store) (*world, *fakeSender) {
	t.Helper()
	f := &fakeSender{}
	w := &world{Env: testutil.NewEnv(t, st, hookOptions(f)), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, f
}

// second is another service on w's store and clock, as another instance is.
func (w *world) second() (*service.Service, *fakeSender) {
	w.t.Helper()
	f := &fakeSender{}
	env := testutil.NewEnv(w.t, w.Store, func(o *service.Options) {
		hookOptions(f)(o)
		o.Clock = w.Clock.Now
	})
	return env.Svc, f
}

// dispatchAll fans out until nothing is left, and returns how many events.
func (w *world) dispatchAll() int {
	w.t.Helper()
	total := 0
	for {
		n, err := w.Svc.DispatchWebhooks(ctx)
		must(w.t, err)
		if n == 0 {
			return total
		}
		total += n
	}
}

// outbox returns every waiting event. It takes their leases, so it must not
// run during a pass.
func (w *world) outbox() []*domain.WebhookEvent {
	w.t.Helper()
	list, err := w.Store.ClaimWebhookEvents(ctx, w.Clock.Now().Add(1000*time.Hour), time.Time{}, "peek", 1<<20)
	must(w.t, err)
	return list
}

func (w *world) deliveriesOf(e *domain.WebhookEndpoint) []*domain.WebhookDelivery {
	w.t.Helper()
	list, _, err := w.Store.ListWebhookDeliveries(ctx, e.TenantID, e.ID, store.WebhookDeliveryFilter{}, store.Page{})
	must(w.t, err)
	return list
}

// trail returns the tenant's audit events by ID.
func (w *world) trail(tenantID string) map[string]*domain.AuditEvent {
	w.t.Helper()
	list, _, err := w.Store.ListAuditEvents(ctx, tenantID, store.AuditFilter{}, store.Page{})
	must(w.t, err)
	out := map[string]*domain.AuditEvent{}
	for _, e := range list {
		out[e.ID] = e
	}
	return out
}

func deliveryID(eventID, endpointID string) string {
	sum := sha256.Sum256([]byte(eventID + "\x00" + endpointID))
	return hex.EncodeToString(sum[:])[:32]
}

func TestEventsAreFannedOut(t *testing.T) {
	w, _ := newHookWorld(t)
	other, _, _ := w.newTenant("globex")
	hook := func(tenantID, filter string, enabled bool) *domain.WebhookEndpoint {
		t.Helper()
		e, _, err := w.Svc.CreateWebhook(ctx, tenantID, service.WebhookInput{
			URL: ptr("https://hooks.example/"), EventTypes: &[]string{filter}, Enabled: &enabled}, meta)
		must(t, err)
		return e
	}
	all := hook(w.tenant.ID, "*", true)
	logins := hook(w.tenant.ID, "user.login.*", true)
	roles := hook(w.tenant.ID, "role.*", true)
	off := hook(w.tenant.ID, "*", false)
	server := hook("", "*", true)
	elsewhere := hook(other.ID, "*", true)
	w.register("ada@example.com")
	w.login("ada@example.com")

	mine, theirs := w.trail(w.tenant.ID), w.trail(other.ID)
	if n := w.dispatchAll(); n != len(mine)+len(theirs) {
		t.Errorf("handled %d events, want %d", n, len(mine)+len(theirs))
	}
	now := w.Clock.Now()
	check := func(name string, e *domain.WebhookEndpoint, want func(*domain.AuditEvent) bool) {
		t.Helper()
		got := map[string]bool{}
		for _, d := range w.deliveriesOf(e) {
			got[d.EventID] = true
			ev := mine[d.EventID]
			if ev == nil {
				ev = theirs[d.EventID]
			}
			if ev == nil || !want(ev) {
				t.Errorf("%s got %s", name, d.EventType)
				continue
			}
			if d.ID != deliveryID(ev.ID, e.ID) || d.EndpointID != e.ID || d.TenantID != e.TenantID || d.EventType != ev.Type ||
				d.State != domain.DeliveryPending || d.Attempts != 0 || !d.NextAttemptAt.Equal(now) || !d.CreatedAt.Equal(now) ||
				!d.ExpiresAt.Equal(now.Add(7*24*time.Hour)) || d.LastError != "" || d.LastStatus != 0 || d.FinishedAt != nil {
				t.Errorf("%s: delivery %+v", name, d)
			}
		}
		for _, trail := range []map[string]*domain.AuditEvent{mine, theirs} {
			for id, ev := range trail {
				if want(ev) && !got[id] {
					t.Errorf("%s lacks %s", name, ev.Type)
				}
			}
		}
	}
	counts := func() (n int) {
		for _, e := range []*domain.WebhookEndpoint{all, logins, roles, off, server, elsewhere} {
			n += len(w.deliveriesOf(e))
		}
		return n
	}
	check("all", all, func(e *domain.AuditEvent) bool { return e.TenantID == w.tenant.ID })
	check("logins", logins, func(e *domain.AuditEvent) bool {
		return e.TenantID == w.tenant.ID && e.Type == "user.login.succeeded"
	})
	check("roles", roles, func(*domain.AuditEvent) bool { return false })
	check("off", off, func(*domain.AuditEvent) bool { return false })
	check("server", server, func(*domain.AuditEvent) bool { return true })
	check("elsewhere", elsewhere, func(e *domain.AuditEvent) bool { return e.TenantID == other.ID })
	if left := w.outbox(); len(left) != 0 {
		t.Errorf("%d events left in the outbox", len(left))
	}
	before := counts()
	if n, err := w.Svc.DispatchWebhooks(ctx); n != 0 || err != nil || counts() != before {
		t.Errorf("a second pass: %d, %v, %d deliveries, want %d", n, err, counts(), before)
	}
}

func TestGroupEventsReachWebhooks(t *testing.T) {
	w, _ := newHookWorld(t)
	g, u := w.group(w.tenant.ID, "staff"), w.register("ada@example.com")
	w.dispatchAll()
	hooks := map[string]*domain.WebhookEndpoint{}
	for _, filter := range []string{"group.*", "group.member.*", "role.*"} {
		e, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, service.WebhookInput{
			URL: ptr("https://hooks.example/"), EventTypes: &[]string{filter}}, meta)
		must(t, err)
		hooks[filter] = e
	}
	must(t, w.Svc.AddGroupMember(ctx, w.tenant.ID, g.ID, u.ID, meta))
	w.dispatchAll()
	for filter, want := range map[string]int{"group.*": 1, "group.member.*": 1, "role.*": 0} {
		list := w.deliveriesOf(hooks[filter])
		if len(list) != want {
			t.Errorf("%s got %d deliveries, want %d", filter, len(list), want)
		}
		for _, d := range list {
			if d.EventType != "group.member.added" {
				t.Errorf("%s got %s", filter, d.EventType)
			}
		}
	}
}

func TestWebhookPayloadShape(t *testing.T) {
	w, _ := newHookWorld(t)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	w.register("ada@example.com")
	m := meta
	m.UserAgent, m.DeviceToken = "<agent> & \"quotes\" \xff", "chd_not-a-real-device"
	_, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, m)
	must(t, err)
	w.dispatchAll()
	trail, list := w.trail(w.tenant.ID), w.deliveriesOf(e)
	if len(list) != len(trail) || len(list) < 3 {
		t.Fatalf("%d deliveries of %d events", len(list), len(trail))
	}
	for _, d := range list {
		want, err := json.Marshal(service.NewAuditLine(trail[d.EventID]))
		must(t, err)
		if d.Payload != string(want) {
			t.Errorf("%s:\n got %s\nwant %s", d.EventType, d.Payload, want)
		}
	}
}

// Nothing that a full sign-in scenario handed out or was given as a credential
// is in a payload, in plain or as the hash that is stored.
func TestWebhookPayloadsHoldNoSecrets(t *testing.T) {
	f := &fakeSender{}
	w := &mfaWorld{world: newWorld(t, func(o *service.Options) { hookOptions(f)(o); withMFA(o) })}
	var secrets []string
	note := func(what string, values ...string) {
		t.Helper()
		for _, v := range values {
			if len(v) < 8 {
				t.Fatalf("the scenario gave no %s: %q", what, v)
			}
			secrets = append(secrets, v, security.HashToken(v))
		}
	}
	noteTokens := func(tok *service.Tokens) *service.Tokens {
		t.Helper()
		note("tokens", tok.AccessToken, tok.RefreshToken)
		if tok.Device != nil && tok.Device.Token != "" {
			note("device token", tok.Device.Token)
		}
		return tok
	}
	const next, wrong = "a second good passphrase", "not the right passphrase"
	note("password", password, next, wrong)
	e, hookSecret := w.hook(w.tenant.ID, "https://hooks.example/")
	note("webhook secret", hookSecret, w.storedHook(w.tenant.ID, e.ID).Secret)

	w.user = w.register("ada@example.com")
	stored, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(t, err)
	note("password hash", stored.PasswordHash)
	verify := w.lastToken("chv_")
	note("verification token", verify)
	must(t, w.Svc.ConfirmEmail(ctx, verify, meta))

	first := noteTokens(w.login(w.user.Email))
	if first.Device == nil || first.Device.Token == "" {
		t.Fatal("no device token")
	}
	m := meta
	m.DeviceToken = first.Device.Token
	_, _, err = w.Svc.Login(ctx, w.app, w.user.Email, wrong, m)
	wantErr(t, err, domain.ErrInvalidCredentials)
	tok, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, m)
	must(t, err)
	noteTokens(tok)
	tok, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, m)
	must(t, err)
	noteTokens(tok)
	must(t, w.Svc.ChangePassword(ctx, w.principal(tok), password, next, m))
	must(t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, m))
	reset := w.lastToken("chp_")
	note("reset token", reset)
	must(t, w.Svc.ResetPassword(ctx, reset, password, m))

	w.p = w.principal(noteTokens(w.login(w.user.Email)))
	w.enrol()
	note("TOTP secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(w.secret), string(w.secret))
	for _, code := range w.recovery {
		plain, ok := security.NormalizeRecoveryCode(code)
		if !ok {
			t.Fatalf("recovery code %q", code)
		}
		note("recovery code", code, plain)
	}
	for _, code := range []string{"", w.recovery[0]} {
		challenge := w.challenge()
		note("MFA token", challenge)
		w.Clock.Advance(time.Minute)
		if code == "" {
			code = w.code()
		}
		tok, _, err = w.Svc.LoginMFA(ctx, w.app, challenge, code, m)
		must(t, err)
		noteTokens(tok)
	}

	app, clientSecret, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("machine")}, m)
	must(t, err)
	app, rotated, err := w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, app.ID, m)
	must(t, err)
	note("client secret", clientSecret, rotated, w.world.secret)
	machine, err := w.Svc.ClientCredentials(ctx, app.Application, m)
	must(t, err)
	note("machine token", machine.AccessToken)
	_, hookSecret, err = w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, m)
	must(t, err)
	note("webhook secret", hookSecret, w.storedHook(w.tenant.ID, e.ID).Secret)
	must(t, w.Svc.Logout(ctx, w.app, tok.RefreshToken, m))

	seen := map[string]bool{}
	clean := func(typ, payload string) {
		t.Helper()
		seen[typ] = true
		for _, s := range secrets {
			if strings.Contains(payload, s) {
				t.Errorf("the payload of %s holds a credential", typ)
			}
		}
	}
	for _, o := range w.outbox() {
		clean(o.Type, o.Payload)
	}
	for _, typ := range []string{"user.registered", "user.email.verified", "user.login.failed", "user.login.succeeded",
		"token.refreshed", "user.password.changed", "user.password.reset_requested", "user.password.reset", "user.mfa.enabled",
		"user.mfa.recovery_code_used", "application.created", "application.secret_rotated", "token.client_credentials",
		"webhook.created", "webhook.secret_rotated", "user.logout"} {
		if !seen[typ] {
			t.Errorf("the scenario made no %s", typ)
		}
	}
	w.Clock.Advance(time.Second)
	if n := w.dispatchAll(); n < len(seen) {
		t.Errorf("%d events fanned out", n)
	}
	list := w.deliveriesOf(e)
	if len(list) < len(seen) {
		t.Errorf("%d deliveries", len(list))
	}
	for _, d := range list {
		clean(d.EventType, d.Payload)
	}
}

// The events of DPoP and of a tenant's own OpenID Connect provider reach an
// endpoint like any other, without the credentials behind them.
func TestWebhookPayloadsHoldNoProofOrProviderSecret(t *testing.T) {
	f := &fakeSender{}
	w := newGenericWorld(t, hookOptions(f))
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	var secrets []string
	note := func(what string, values ...string) {
		t.Helper()
		for _, v := range values {
			if len(v) < 8 {
				t.Fatalf("the scenario gave no %s: %q", what, v)
			}
			secrets = append(secrets, v, security.HashToken(v))
		}
	}

	// DPoP: every grant that names the key, and a replayed proof.
	key := dpopKey(t)
	bound := func() service.Meta {
		jti := "jti-" + rand.Text()
		raw := w.rawProof(key, jti, "POST", proofURL, 0)
		note("proof", raw, jti)
		note("part of the proof", strings.Split(raw, ".")...)
		m := meta
		m.DPoP = oneProof(raw)
		return m
	}
	w.register("ada@example.com")
	proof := bound()
	tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, proof)
	must(t, err)
	note("tokens", tok.AccessToken, tok.RefreshToken)
	proof.DPoP = oneProof(secrets[0])
	if _, _, err = w.Svc.Login(ctx, w.app, "ada@example.com", password, proof); err == nil {
		t.Fatal("a replayed proof was accepted")
	}
	code, verifier := w.authCode(w.app, "ada@example.com")
	note("code", code, verifier)
	_, _, err = w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, bound())
	must(t, err)
	tok, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, bound())
	must(t, err)
	note("tokens", tok.AccessToken, tok.RefreshToken)
	machine, err := w.Svc.ClientCredentials(ctx, w.app, bound())
	must(t, err)
	note("machine token", machine.AccessToken)

	// The provider: set up, sign-up, a refusal, link, unlink, removal.
	w.configureOIDC("okta", signUpOn)
	stored, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "okta")
	must(t, err)
	note("provider's client secret", socialtest.DefaultClientSecret, stored.ClientSecret)
	consent := func(st *service.ExternalStart, u socialtest.OIDCUser) (code, state string) {
		t.Helper()
		code, state = w.oidc.Consent(st.AuthorizationURL, u)
		q, err := url.Parse(st.AuthorizationURL)
		must(t, err)
		note("sign-in at the provider", code, state, q.Query().Get("nonce"), q.Query().Get("code_challenge"))
		return code, state
	}
	eve := socialtest.OIDCUser{Sub: "sub-eve", Email: "eve@example.com", Name: "Eve", EmailVerified: true}
	code, state := consent(w.start(w.app, "okta"), eve)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "okta", state, code, meta)
	must(t, err)
	ada := socialtest.OIDCUser{Sub: "sub-ada", Email: "ada@example.com", Name: "Ada", EmailVerified: true}
	code, state = consent(w.start(w.app, "okta"), ada)
	_, _, err = w.Svc.FinishExternalLogin(ctx, w.app, "okta", state, code, meta)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)
	p := w.principal(w.login("ada@example.com"))
	st, err := w.Svc.StartExternalLink(ctx, p, "okta", socialCallback, password, meta)
	must(t, err)
	code, state = consent(st, ada)
	linked, err := w.Svc.FinishExternalLink(ctx, p, "okta", state, code, meta)
	must(t, err)
	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, linked.ID, password, meta))
	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "okta", meta))
	note("provider's tokens", w.oidc.Issued()...)
	for _, r := range w.oidc.TokenRequests() {
		note("code verifier", r.Form.Get("code_verifier"))
	}

	outbox := w.outbox()
	w.Clock.Advance(time.Second)
	w.dispatchAll()
	delivered := map[string]string{}
	for _, d := range w.deliveriesOf(e) {
		delivered[d.EventType] += d.Payload
	}
	queued := map[string]string{}
	for _, o := range outbox {
		queued[o.Type] += o.Payload
	}
	for where, payloads := range map[string]map[string]string{"outbox": queued, "deliveries": delivered} {
		for typ, payload := range payloads {
			for _, s := range secrets {
				if strings.Contains(payload, s) {
					t.Errorf("%s: the payload of %s holds a credential", where, typ)
					break
				}
			}
		}
		// What each event should say, so that an empty payload is no pass.
		for typ, want := range map[string]string{
			"user.login.succeeded": thumbprint(t, key), "token.code_exchanged": thumbprint(t, key),
			"token.refreshed": thumbprint(t, key), "token.client_credentials": thumbprint(t, key),
			"user.login.failed":         "dpop_proof",
			"identity_provider.updated": w.oidc.Issuer, "identity_provider.deleted": "okta",
			"user.external.signed_up": "okta", "user.external.failed": "email_in_use",
			"user.external.linked": "okta", "user.external.unlinked": "okta",
		} {
			if !strings.Contains(payloads[typ], want) {
				t.Errorf("%s: %s does not hold %q: %s", where, typ, want, payloads[typ])
			}
		}
	}
}

// troubledStore counts the reads of endpoints, and fails or holds calls.
type troubledStore struct {
	store.Store
	mu        sync.Mutex
	reads     int
	outboxErr error
	listErr   error
	// onList runs inside ListActiveWebhookEndpoints.
	onList func()
	// outboxCtx sees the context of each outbox write.
	outboxCtx func(context.Context)
}

func (s *troubledStore) read() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
}

func (s *troubledStore) AppendAuditEventWithOutbox(ctx context.Context, e *domain.AuditEvent, o *domain.WebhookEvent) error {
	if s.outboxCtx != nil {
		s.outboxCtx(ctx)
	}
	if s.outboxErr != nil {
		return s.outboxErr
	}
	return s.Store.AppendAuditEventWithOutbox(ctx, e, o)
}

func (s *troubledStore) ListActiveWebhookEndpoints(ctx context.Context, tenantID string) ([]*domain.WebhookEndpoint, error) {
	s.read()
	if s.onList != nil {
		s.onList()
	}
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.Store.ListActiveWebhookEndpoints(ctx, tenantID)
}

func (s *troubledStore) ListWebhookEndpoints(ctx context.Context, tenantID string, p store.Page) ([]*domain.WebhookEndpoint, int, error) {
	s.read()
	return s.Store.ListWebhookEndpoints(ctx, tenantID, p)
}

func (s *troubledStore) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	s.read()
	return s.Store.GetWebhookEndpoint(ctx, tenantID, id)
}

func TestAuditSurvivesAFailingOutbox(t *testing.T) {
	t.Run("failing", func(t *testing.T) {
		st := &troubledStore{Store: memory.New()}
		w, f := newHookWorldOn(t, st)
		w.register("ada@example.com")
		logs, mu := &bytes.Buffer{}, &sync.Mutex{}
		opt := service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, SynchronousMail: true, Clock: w.Clock.Now}
		hookOptions(f)(&opt)
		svc, err := service.New(st, testutil.KeyRing(t), w.Mail, opt,
			slog.New(slog.NewTextHandler(&lockedWriter{w: logs, mu: mu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
		must(t, err)
		w.Svc = svc
		st.outboxErr = errors.New("down")
		tok := w.login("ada@example.com")
		if tok.AccessToken == "" || tok.RefreshToken == "" {
			t.Fatal("no tokens")
		}
		mu.Lock()
		defer mu.Unlock()
		lines := 0
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "type=user.login.succeeded") {
				lines++
				if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, "tenant_id="+w.tenant.ID) ||
					!strings.Contains(line, "error=down") {
					t.Errorf("logged %s", line)
				}
			}
			for _, x := range []string{"created_at", meta.IP, "ada@example.com"} {
				if strings.Contains(line, x) {
					t.Errorf("the log holds %q of the payload: %s", x, line)
				}
			}
		}
		if lines != 1 {
			t.Errorf("logged %d times: %s", lines, logs)
		}
	})
	t.Run("worker stuck", func(t *testing.T) {
		st := &troubledStore{Store: memory.New()}
		w, _ := newHookWorldOn(t, st)
		w.register("ada@example.com")
		inside, release := make(chan struct{}, 1), make(chan struct{})
		st.onList = func() {
			select {
			case inside <- struct{}{}:
			default:
			}
			<-release
		}
		var pass sync.WaitGroup
		pass.Add(1)
		go func() {
			defer pass.Done()
			w.Svc.DispatchWebhooks(ctx)
		}()
		defer pass.Wait()
		defer close(release)
		select {
		case <-inside:
		case <-time.After(5 * time.Second):
			t.Fatal("the worker never read the endpoints")
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, meta)
			done <- err
		}()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("the sign-in waits for the worker")
		}
	})
}

// The outbox write replaces the plain audit write, so it has the same limits:
// it goes on if the request is cancelled, for at most auditLimit.
func TestOutboxWriteHasADeadline(t *testing.T) {
	st := &troubledStore{Store: memory.New()}
	w, _ := newHookWorldOn(t, st)
	calls := 0
	from := time.Now().Add(auditLimit)
	st.outboxCtx = func(c context.Context) {
		calls++
		at, ok := c.Deadline()
		if c.Err() != nil || !ok || at.Before(from) || at.After(time.Now().Add(auditLimit)) {
			t.Errorf("error %v, deadline %v %v", c.Err(), at, ok)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	w.Svc.Login(cancelled, w.app, "nobody@example.com", password, meta)
	if calls == 0 {
		t.Error("nothing was written to the outbox")
	}
}

func TestEnqueueReadsNoEndpoint(t *testing.T) {
	st := &troubledStore{Store: memory.New()}
	w, _ := newHookWorldOn(t, st)
	w.hook(w.tenant.ID, "https://hooks.example/")
	w.register("ada@example.com")
	st.reads = 0
	before := len(w.outbox())
	w.login("ada@example.com")
	if st.reads != 0 {
		t.Errorf("a sign-in read endpoints %d times", st.reads)
	}
	if len(w.outbox()) == before {
		t.Error("the sign-in put nothing in the outbox")
	}
}

// Events whose endpoints cannot be read stay in the outbox and are fanned out
// when the lease has run out.
func TestFanOutKeepsWhatItCannotRead(t *testing.T) {
	st := &troubledStore{Store: memory.New()}
	w, _ := newHookWorldOn(t, st)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	want := len(w.trail(w.tenant.ID))
	st.listErr = errors.New("down")
	if n, err := w.Svc.DispatchWebhooks(ctx); n != 0 || err == nil {
		t.Errorf("a pass that read no endpoint: %d, %v", n, err)
	}
	st.listErr = nil
	w.Clock.Advance(time.Minute + time.Millisecond)
	if n := w.dispatchAll(); n != want || len(w.deliveriesOf(e)) != want {
		t.Errorf("fanned out %d events into %d deliveries, want %d", n, len(w.deliveriesOf(e)), want)
	}
}

func TestFanOutIsIdempotent(t *testing.T) {
	t.Run("again", func(t *testing.T) {
		w, _ := newHookWorld(t)
		e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
		now := w.Clock.Now()
		held, err := w.Store.ClaimWebhookEvents(ctx, now, now.Add(time.Minute), "gone", 100)
		must(t, err)
		if n := w.dispatchAll(); n != 0 {
			t.Fatalf("fanned out %d events that another worker holds", n)
		}
		w.Clock.Advance(time.Minute + time.Millisecond)
		if n := w.dispatchAll(); n != len(held) || len(held) == 0 {
			t.Fatalf("fanned out %d events, want %d", n, len(held))
		}
		first := w.deliveriesOf(e)

		// The same event waits again, as after a fan-out whose last step
		// was lost.
		o := *held[0]
		o.LeaseToken, o.LeaseUntil = "", time.Time{}
		must(t, w.Store.AppendAuditEventWithOutbox(ctx, &domain.AuditEvent{ID: security.NewID(), TenantID: w.tenant.ID,
			Type: o.Type, ActorType: "user", CreatedAt: now}, &o))
		w.Clock.Advance(time.Second)
		if n := w.dispatchAll(); n != 1 {
			t.Fatalf("fanned out %d events, want the one that waited again", n)
		}
		if got := w.deliveriesOf(e); len(got) != len(first) {
			t.Errorf("%d deliveries, then %d", len(first), len(got))
		}
	})
	t.Run("taken over", func(t *testing.T) {
		st := &troubledStore{Store: memory.New()}
		w, _ := newHookWorldOn(t, st)
		e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
		other, _ := w.second()
		want := len(w.trail(w.tenant.ID))
		// While the first worker reads the endpoints, its lease runs out
		// and the second one does the work.
		st.onList = func() {
			st.onList = nil
			w.Clock.Advance(time.Minute + time.Millisecond)
			if n, err := other.DispatchWebhooks(ctx); n != want || err != nil {
				t.Errorf("the second worker: %d, %v, want %d", n, err, want)
			}
		}
		if n, err := w.Svc.DispatchWebhooks(ctx); n != 0 || err != nil {
			t.Errorf("the worker that lost its lease: %d, %v", n, err)
		}
		if got := len(w.deliveriesOf(e)); got != want {
			t.Errorf("%d deliveries of %d events", got, want)
		}
	})
}
