package service_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

func withPasskeys(o *service.Options) { withWebAuthn(o); o.Passkeys = true }

// challengeCounter counts the challenges a store is asked to keep.
type challengeCounter struct {
	store.Store
	n atomic.Int32
}

func (c *challengeCounter) CreateWebAuthnChallenge(ctx context.Context, ch *domain.WebAuthnChallenge) error {
	c.n.Add(1)
	return c.Store.CreateWebAuthnChallenge(ctx, ch)
}

// passkeyWorld is a webauthnWorld with passkeys on, with or without MFA.
type passkeyWorld struct {
	*webauthnWorld
	mfa      bool
	counting *challengeCounter
}

func newPasskeyWorldWith(t *testing.T, mfa bool, mod func(*service.Options)) *passkeyWorld {
	t.Helper()
	cc := &challengeCounter{Store: memory.New()}
	env := testutil.NewEnv(t, cc, func(o *service.Options) { withMFA(o); mod(o) })
	w := &mfaWorld{world: &world{Env: env, t: t}}
	w.tenant, w.app, w.world.secret = w.newTenant("acme")
	w.setRP(w.app, rpID, rpOrigin)
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	if mfa {
		w.enrol()
	}
	return &passkeyWorld{webauthnWorld: &webauthnWorld{w}, mfa: mfa, counting: cc}
}

func newPasskeyWorld(t *testing.T, mfa bool) *passkeyWorld {
	return newPasskeyWorldWith(t, mfa, withPasskeys)
}

func (w *passkeyWorld) nextCode() string {
	w.Clock.Advance(time.Minute)
	if !w.mfa {
		return ""
	}
	return w.code()
}

func (w *passkeyWorld) begin() *service.PasskeyRegistration {
	w.t.Helper()
	r, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, password, w.nextCode(), meta)
	must(w.t, err)
	return r
}

// passkey is what the browser makes for r.
func passkey(t *testing.T, r *service.PasskeyRegistration, credID string) fidotest.Passkey {
	t.Helper()
	handle, err := base64.RawURLEncoding.DecodeString(r.PublicKey.User.ID)
	must(t, err)
	return fidotest.Passkey{Origin: rpOrigin, Challenge: r.PublicKey.Challenge, CredID: []byte(credID),
		UserHandle: handle, BackupEligible: true, BackupState: true}
}

func (w *passkeyWorld) confirm(r *service.PasskeyRegistration, name string, pk fidotest.Passkey) (*service.PasskeyView, error) {
	return w.Svc.ConfirmPasskeyRegistration(ctx, w.p, r.RegistrationID, name, pk.Registration(), meta)
}

func (w *passkeyWorld) add(name, credID string) *service.PasskeyView {
	w.t.Helper()
	r := w.begin()
	k, err := w.confirm(r, name, passkey(w.t, r, credID))
	must(w.t, err)
	return k
}

func (w *passkeyWorld) list() []service.PasskeyView {
	w.t.Helper()
	l, err := w.Svc.ListMyPasskeys(ctx, w.p)
	must(w.t, err)
	return l
}

func (w *passkeyWorld) stored() int {
	w.t.Helper()
	l, err := w.Store.ListPasskeys(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	return len(l)
}

func (w *passkeyWorld) audits(typ string) []*domain.AuditEvent {
	w.t.Helper()
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: typ}, store.Page{})
	must(w.t, err)
	return evs
}

func TestPasskeyAddAndList(t *testing.T) {
	w := newPasskeyWorld(t, true)
	mails := len(w.Mail.Messages)
	k := w.add("laptop", "pk-1")
	if k.Name != "laptop" || !k.BackedUp || k.ID == "" {
		t.Fatalf("view %+v", k)
	}
	if l := w.list(); len(l) != 1 || !reflect.DeepEqual(l[0], *k) {
		t.Fatalf("list %+v", l)
	}
	evs := w.audits("user.passkey.added")
	if len(evs) != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"passkey_id": k.ID}) || evs[0].TargetID != w.user.ID {
		t.Fatalf("audit %+v", evs)
	}
	if len(w.Mail.Messages) != mails+1 || w.mails("A passkey was added") != 1 {
		t.Fatal("want one email telling the owner a passkey was added")
	}
	last := w.Mail.Messages[len(w.Mail.Messages)-1]
	if last.Body != "A passkey was added for signing in to your account.\n\nIf this was not you, reset your password and contact support.\n" {
		t.Fatalf("body %q", last.Body)
	}
	// It is a passkey, not an MFA key.
	if len(w.keys()) != 0 {
		t.Fatal("a passkey is not an MFA key")
	}
}

func TestPasskeyRegistrationOptions(t *testing.T) {
	w := newPasskeyWorld(t, true)
	// A security key with its own credential ID, which must not be excluded.
	w.webauthnWorld.addKey("mfa key", "mfa-1")

	r := w.begin()
	o := r.PublicKey
	if o.AuthenticatorSelection.ResidentKey != "required" || o.AuthenticatorSelection.UserVerification != "required" ||
		o.Attestation != "none" || o.Extensions == nil || !o.Extensions.CredProps {
		t.Fatalf("options %+v", o)
	}
	if o.User.ID == b64([]byte(w.user.ID)) {
		t.Fatal("the passkey handle must not be the user ID that security keys use")
	}
	handle, err := base64.RawURLEncoding.DecodeString(o.User.ID)
	must(t, err)
	if len(handle) != 32 {
		t.Fatalf("handle is %d bytes", len(handle))
	}
	// Another user gets another handle: it is random per user, not a constant.
	bob := w.register("bob@example.com")
	rb, err := w.Svc.BeginPasskeyRegistration(ctx, w.principal(w.login(bob.Email)), password, "", meta)
	must(t, err)
	if rb.PublicKey.User.ID == o.User.ID {
		t.Fatal("two users share a passkey handle")
	}
	if len(o.ExcludeCredentials) != 0 {
		t.Fatalf("exclude %+v", o.ExcludeCredentials)
	}
	if r.ExpiresIn != 300 || !strings.HasPrefix(r.RegistrationID, "prg_") {
		t.Fatalf("registration %+v", r)
	}

	_, err = w.confirm(r, "phone", passkey(t, r, "pk-1"))
	must(t, err)
	r2 := w.begin()
	if r2.PublicKey.User.ID != o.User.ID {
		t.Fatal("a user's passkeys share one handle")
	}
	if got := asJSON(t, r2.PublicKey.ExcludeCredentials); !reflect.DeepEqual(got,
		[]any{map[string]any{"type": "public-key", "id": b64([]byte("pk-1"))}}) {
		t.Fatalf("excludeCredentials = %v (want the passkey, not the MFA key)", got)
	}
}

func TestPasskeyBesideMFAKey(t *testing.T) {
	w := newPasskeyWorld(t, true)
	w.webauthnWorld.addKey("mfa key", "same-device")
	w.add("passkey", "pk-1")
	if len(w.keys()) != 1 || len(w.list()) != 1 {
		t.Fatal("want one security key and one passkey")
	}
	// Password and security key still sign the user in.
	token := w.challenge()
	start, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
	must(t, err)
	if len(start.PublicKey.AllowCredentials) != 1 || start.PublicKey.AllowCredentials[0].ID != b64([]byte("same-device")) {
		t.Fatalf("allowCredentials %+v", start.PublicKey.AllowCredentials)
	}
	_, _, err = w.finishLogin(token, start, assertion(start, "same-device", 1))
	must(t, err)
}

func TestPasskeyRegistrationRequiresUV(t *testing.T) {
	w := newPasskeyWorld(t, true)
	r := w.begin()
	pk := passkey(t, r, "pk-1")
	pk.NoUV = true
	_, err := w.confirm(r, "laptop", pk)
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)
	if w.stored() != 0 {
		t.Fatal("a passkey without user verification was stored")
	}
}

func TestPasskeyRegistrationRefusesNotDiscoverable(t *testing.T) {
	w := newPasskeyWorld(t, true)
	r := w.begin()
	pk := passkey(t, r, "pk-1")
	pk.CredProps = ptr(false)
	_, err := w.confirm(r, "laptop", pk)
	wantErr(t, err, domain.ErrPasskeyNotDiscoverable)
	if w.stored() != 0 {
		t.Fatal("a passkey reported as not discoverable was stored")
	}
	r = w.begin()
	pk = passkey(t, r, "pk-2")
	pk.CredProps = nil
	_, err = w.confirm(r, "laptop", pk)
	must(t, err)
	r = w.begin()
	pk = passkey(t, r, "pk-3")
	pk.CredProps = ptr(true)
	_, err = w.confirm(r, "phone", pk)
	must(t, err)
	if w.stored() != 2 {
		t.Fatal("want two passkeys")
	}
}

func TestPasskeyAddNeedsPassword(t *testing.T) {
	w := newPasskeyWorld(t, true)
	before, codeBefore := w.counting.n.Load(), w.record().LastStep
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, "wrong password", w.nextCode(), meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	if w.failedLogins() != 1 || w.counting.n.Load() != before || w.record().LastStep != codeBefore {
		t.Fatal("a wrong password must be counted, store no challenge and use no code")
	}
	w.begin()
	if w.failedLogins() != 0 {
		t.Fatal("the right password clears the count")
	}
}

func TestPasskeyAddNeedsMFACodeWhenMFAOn(t *testing.T) {
	w := newPasskeyWorld(t, true)
	before := w.counting.n.Load()
	w.Clock.Advance(time.Minute)
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, password, "", meta)
	if err == nil {
		t.Fatal("an empty code was accepted")
	}
	_, err = w.Svc.BeginPasskeyRegistration(ctx, w.p, password, w.wrongCode(), meta)
	if err == nil || w.counting.n.Load() != before {
		t.Fatal("a wrong code started a registration")
	}
	code := w.code()
	_, err = w.Svc.BeginPasskeyRegistration(ctx, w.p, password, code, meta)
	must(t, err)
	if w.counting.n.Load() != before+1 {
		t.Fatal("want one challenge")
	}
	_, err = w.Svc.BeginPasskeyRegistration(ctx, w.p, password, code, meta)
	if err == nil {
		t.Fatal("a code worked twice")
	}

	// Without MFA no code is asked for.
	n := newPasskeyWorld(t, false)
	_, err = n.Svc.BeginPasskeyRegistration(ctx, n.p, password, "", meta)
	must(t, err)
}

func TestPasskeyAddWithoutPasswordNeedsRecentSignIn(t *testing.T) {
	w := newPasskeyWorld(t, false)
	// A user whose session opened the way a social sign-up's does, with no password.
	w.user.PasswordHash = ""
	must(t, w.Store.UpdateUser(ctx, w.user, time.Time{}))

	w.Clock.Advance(4 * time.Minute)
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, "", "", meta)
	must(t, err)
	w.Clock.Advance(2 * time.Minute)
	before := w.counting.n.Load()
	_, err = w.Svc.BeginPasskeyRegistration(ctx, w.p, "", "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)
	if w.counting.n.Load() != before {
		t.Fatal("a refused start stored a challenge")
	}
}

func TestPasskeyRegistrationIsSingleUseAndBound(t *testing.T) {
	w := newPasskeyWorld(t, false)
	r := w.begin()
	pk := passkey(t, r, "pk-1")
	_, err := w.confirm(r, "laptop", pk)
	must(t, err)
	_, err = w.confirm(r, "laptop", pk)
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)

	// Another user cannot finish it.
	r = w.begin()
	bob := w.register("bob@example.com")
	pb := w.principal(w.login(bob.Email))
	_, err = w.Svc.ConfirmPasskeyRegistration(ctx, pb, r.RegistrationID, "x", passkey(t, r, "pk-2").Registration(), meta)
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)
	if _, err = w.confirm(r, "x", passkey(t, r, "pk-2")); err == nil {
		t.Fatal("the registration should be used up by the refused attempt")
	}

	// Another application cannot finish it.
	r = w.begin()
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	po := *w.p
	po.ClientID = other.ClientID
	_, err = w.Svc.ConfirmPasskeyRegistration(ctx, &po, r.RegistrationID, "x", passkey(t, r, "pk-3").Registration(), meta)
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)

	// A security-key registration ID is not a passkey registration.
	m := newPasskeyWorld(t, true)
	kr := m.webauthnWorld.begin()
	_, err = m.Svc.ConfirmPasskeyRegistration(ctx, m.p, kr.RegistrationID, "x",
		fidotest.Registration(rpOrigin, kr.PublicKey, []byte("pk-4")), meta)
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)
	if m.stored() != 0 {
		t.Fatal("stored")
	}
}

func TestPasskeyLimit(t *testing.T) {
	w := newPasskeyWorld(t, true)
	for i := range 10 {
		w.add("key", "pk-"+string(rune('a'+i)))
	}
	w.Clock.Advance(time.Minute)
	code := w.code()
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, password, code, meta)
	wantErr(t, err, domain.ErrTooManyPasskeys)
	// No code was used: the same code still works once a passkey is removed.
	l := w.list()
	must(t, w.Svc.RemoveMyPasskey(ctx, w.p, l[0].ID, password, meta))
	_, err = w.Svc.BeginPasskeyRegistration(ctx, w.p, password, code, meta)
	must(t, err)
}

func TestPasskeyExistsAcrossTables(t *testing.T) {
	w := newPasskeyWorld(t, true)
	w.webauthnWorld.addKey("mfa key", "shared-id")
	r := w.begin()
	_, err := w.confirm(r, "laptop", passkey(t, r, "shared-id"))
	wantErr(t, err, domain.ErrPasskeyExists)

	w.add("laptop", "pk-1")
	kr := w.webauthnWorld.begin()
	_, err = w.webauthnWorld.confirm(kr, "second key", "pk-1")
	wantErr(t, err, domain.ErrWebAuthnCredentialExists)
	// The same passkey twice.
	r = w.begin()
	_, err = w.confirm(r, "again", passkey(t, r, "pk-1"))
	wantErr(t, err, domain.ErrPasskeyExists)
	if w.stored() != 1 || len(w.keys()) != 1 {
		t.Fatal("want one passkey and one security key")
	}
}

func TestPasskeyRemove(t *testing.T) {
	w := newPasskeyWorld(t, false)
	k := w.add("laptop", "pk-1")
	wantErr(t, w.Svc.RemoveMyPasskey(ctx, w.p, k.ID, "wrong password", meta), domain.ErrInvalidCredentials)
	if w.failedLogins() != 1 || w.stored() != 1 {
		t.Fatal("a wrong password must be counted and must not remove the passkey")
	}
	bob := w.register("bob@example.com")
	pb := w.principal(w.login(bob.Email))
	wantErr(t, w.Svc.RemoveMyPasskey(ctx, pb, k.ID, password, meta), domain.ErrNotFound)

	mails := len(w.Mail.Messages)
	must(t, w.Svc.RemoveMyPasskey(ctx, w.p, k.ID, password, meta))
	if w.stored() != 0 || len(w.list()) != 0 {
		t.Fatal("not removed")
	}
	evs := w.audits("user.passkey.removed")
	if len(evs) != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"passkey_id": k.ID}) {
		t.Fatalf("audit %+v", evs)
	}
	if len(w.Mail.Messages) != mails+1 || w.mails("A passkey was removed") != 1 {
		t.Fatal("want one email")
	}
	wantErr(t, w.Svc.RemoveMyPasskey(ctx, w.p, k.ID, password, meta), domain.ErrNotFound)
}

func TestPasskeyAdminListAndRemove(t *testing.T) {
	w := newPasskeyWorld(t, false)
	k := w.add("laptop", "pk-1")
	l, err := w.Svc.ListUserPasskeys(ctx, w.tenant.ID, w.user.ID)
	must(t, err)
	if len(l) != 1 || l[0].ID != k.ID {
		t.Fatalf("list %+v", l)
	}
	// Another tenant's user is not found, in either direction.
	other, _, _ := w.newTenant("globex")
	_, err = w.Svc.ListUserPasskeys(ctx, other.ID, w.user.ID)
	wantErr(t, err, domain.ErrNotFound)
	admin := meta
	admin.ActorType, admin.ActorID = "admin", "root"
	wantErr(t, w.Svc.RemoveUserPasskey(ctx, other.ID, w.user.ID, k.ID, admin), domain.ErrNotFound)
	wantErr(t, w.Svc.RemoveUserPasskey(ctx, w.tenant.ID, w.user.ID, "nope", admin), domain.ErrNotFound)
	if w.stored() != 1 {
		t.Fatal("removed")
	}

	mails := len(w.Mail.Messages)
	must(t, w.Svc.RemoveUserPasskey(ctx, w.tenant.ID, w.user.ID, k.ID, admin))
	evs := w.audits("user.passkey.removed")
	if len(evs) != 1 || evs[0].ActorType != "admin" || evs[0].TargetID != w.user.ID ||
		!reflect.DeepEqual(evs[0].Metadata, map[string]string{"passkey_id": k.ID}) {
		t.Fatalf("audit %+v", evs)
	}
	if w.stored() != 0 || len(w.Mail.Messages) != mails+1 {
		t.Fatal("want it removed and one email")
	}
}

func TestPasskeysOff(t *testing.T) {
	w := newPasskeyWorldWith(t, false, withWebAuthn)
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, password, "", meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ConfirmPasskeyRegistration(ctx, w.p, "prg_x", "n", []byte("{}"), meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ListMyPasskeys(ctx, w.p)
	wantErr(t, err, domain.ErrNotFound)
	// A row that exists is neither listed nor removed while the switch is off.
	w.addRow("off")
	wantErr(t, w.Svc.RemoveMyPasskey(ctx, w.p, "pkr-off", password, meta), domain.ErrNotFound)
	wantErr(t, w.Svc.RemoveUserPasskey(ctx, w.tenant.ID, w.user.ID, "pkr-off", meta), domain.ErrNotFound)
	if w.stored() != 1 {
		t.Fatal("a passkey was removed while passkeys are off")
	}
	_, err = w.Svc.ListUserPasskeys(ctx, w.tenant.ID, w.user.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.RemoveUserPasskey(ctx, w.tenant.ID, w.user.ID, "x", meta), domain.ErrNotFound)
}

func TestPasskeyNotConfigured(t *testing.T) {
	w := newPasskeyWorld(t, false)
	w.setRP(w.app, "", []string{}...)
	_, err := w.Svc.BeginPasskeyRegistration(ctx, w.p, password, "", meta)
	wantErr(t, err, domain.ErrWebAuthnNotConfigured)
}

func TestPasskeyAuditHasNoSecrets(t *testing.T) {
	w := newPasskeyWorld(t, true)
	r := w.begin()
	pk := passkey(t, r, "secret-cred-id")
	_, err := w.confirm(r, "laptop", pk)
	must(t, err)
	k := w.list()[0]
	must(t, w.Svc.RemoveMyPasskey(ctx, w.p, k.ID, password, meta))
	secrets := []string{r.RegistrationID, r.PublicKey.Challenge, r.PublicKey.User.ID, "secret-cred-id",
		b64([]byte("secret-cred-id")), string(pk.UserHandle)}
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{})
	must(t, err)
	for _, e := range evs {
		for _, v := range e.Metadata {
			for _, s := range secrets {
				if strings.Contains(v, s) {
					t.Fatalf("audit %s holds a secret: %v", e.Type, e.Metadata)
				}
			}
		}
	}
}
