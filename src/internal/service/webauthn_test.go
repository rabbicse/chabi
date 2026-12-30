package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const (
	rpID     = "example.com"
	rpOrigin = "https://example.com"
)

func withWebAuthn(o *service.Options) { o.WebAuthn = fidotest.Verifier{} }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// webauthnWorld is an mfaWorld whose application has a relying party and
// whose service has a (fake) verifier.
type webauthnWorld struct{ *mfaWorld }

func newWebAuthnWorldOn(t *testing.T, st store.Store) *webauthnWorld {
	t.Helper()
	return newWebAuthnWorldWith(t, st, withWebAuthn)
}

// newWebAuthnWorldWith is newWebAuthnWorldOn with mod in place of
// withWebAuthn, to wire a verifier of the test's own.
func newWebAuthnWorldWith(t *testing.T, st store.Store, mod func(*service.Options)) *webauthnWorld {
	t.Helper()
	env := testutil.NewEnv(t, st, func(o *service.Options) { withMFA(o); mod(o) })
	w := &mfaWorld{world: &world{Env: env, t: t}}
	w.tenant, w.app, w.world.secret = w.newTenant("acme")
	w.setRP(w.app, rpID, rpOrigin)
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	w.enrol()
	return &webauthnWorld{w}
}

func newWebAuthnWorld(t *testing.T) *webauthnWorld { return newWebAuthnWorldOn(t, memory.New()) }

// setRP sets (or, with empty values, clears) an application's relying party.
func (w *world) setRP(app *domain.Application, id string, origins ...string) {
	w.t.Helper()
	if origins == nil {
		origins = []string{}
	}
	a, err := w.Svc.UpdateApplication(ctx, app.TenantID, app.ID,
		service.ApplicationInput{WebAuthnRPID: &id, WebAuthnOrigins: &origins}, meta)
	must(w.t, err)
	*app = *a.Application
}

// begin starts a registration with the next code.
func (w *webauthnWorld) begin() *service.WebAuthnRegistration {
	w.t.Helper()
	w.Clock.Advance(time.Minute)
	r, err := w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.code(), meta)
	must(w.t, err)
	return r
}

func response(r *service.WebAuthnRegistration, credID string) []byte {
	return fidotest.Registration(rpOrigin, r.PublicKey, []byte(credID))
}

func (w *webauthnWorld) confirm(r *service.WebAuthnRegistration, name, credID string) (*service.WebAuthnKey, error) {
	return w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, r.RegistrationID, name, response(r, credID), meta)
}

// addKey registers a key from start to finish.
func (w *webauthnWorld) addKey(name, credID string) *service.WebAuthnKey {
	w.t.Helper()
	k, err := w.confirm(w.begin(), name, credID)
	must(w.t, err)
	return k
}

func (w *webauthnWorld) keys() []service.WebAuthnKey {
	w.t.Helper()
	keys, err := w.Svc.ListWebAuthnKeys(ctx, w.p)
	must(w.t, err)
	return keys
}

func (w *webauthnWorld) keyCount() int {
	w.t.Helper()
	st, err := w.Svc.MFAStatus(ctx, w.p)
	must(w.t, err)
	return st.WebAuthnCredentials
}

func (w *webauthnWorld) failedLogins() int {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(w.t, err)
	return u.FailedLogins
}

func (w *webauthnWorld) mails(subject string) int {
	n := 0
	for _, m := range w.Mail.Messages {
		if strings.Contains(m.Subject, subject) && m.To == w.user.Email {
			n++
		}
	}
	return n
}

func asJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	must(t, err)
	var out any
	must(t, json.Unmarshal(raw, &out))
	return out
}

func TestWebAuthnAddKey(t *testing.T) {
	w := newWebAuthnWorld(t)
	if !w.Svc.WebAuthnEnabled() {
		t.Fatal("the verifier is wired")
	}
	if got := w.keys(); got == nil || len(got) != 0 || w.keyCount() != 0 {
		t.Fatalf("want an empty list before any key, got %v", got)
	}

	r := w.begin()
	if r.RegistrationID == "" || r.ExpiresIn != 300 {
		t.Fatalf("got registration_id %q expiring in %d, want one that lasts 300 seconds", r.RegistrationID, r.ExpiresIn)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(r.PublicKey.Challenge)
	if err != nil || len(challenge) != 32 {
		t.Fatalf("the challenge must be 32 bytes in base64url without padding: %q", r.PublicKey.Challenge)
	}
	want := fmt.Sprintf(`{
		"rp": {"id": "example.com", "name": "acme"},
		"user": {"id": %q, "name": "ada@example.com", "displayName": "Ada"},
		"challenge": %q,
		"pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}],
		"timeout": 300000,
		"excludeCredentials": [],
		"authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
		"attestation": "none"
	}`, b64([]byte(w.user.ID)), r.PublicKey.Challenge)
	var wantJSON any
	must(t, json.Unmarshal([]byte(want), &wantJSON))
	if got := asJSON(t, r.PublicKey); !reflect.DeepEqual(got, wantJSON) {
		t.Fatalf("creation options\n got %v\nwant %v", got, wantJSON)
	}
	if strings.Contains(r.PublicKey.User.ID, "=") {
		t.Fatal("base64url must be without padding")
	}

	mails := len(w.Mail.Messages)
	k, err := w.confirm(r, "  YubiKey 5  ", "key-1")
	must(t, err)
	if k.ID == "" || k.Name != "YubiKey 5" || !k.CreatedAt.Equal(w.Clock.Now()) || k.LastUsedAt != nil || k.BackedUp {
		t.Fatalf("unexpected key %+v", k)
	}
	if got := w.keys(); len(got) != 1 || got[0].ID != k.ID || got[0].Name != "YubiKey 5" {
		t.Fatalf("the new key is not listed: %+v", got)
	}
	if w.keyCount() != 1 {
		t.Fatal("MFAStatus does not count the key")
	}
	stored, err := w.Store.ListWebAuthnCredentials(ctx, w.tenant.ID, w.user.ID, w.record().ID)
	must(t, err)
	if len(stored) != 1 || stored[0].RPID != rpID || string(stored[0].CredentialID) != "key-1" ||
		string(stored[0].PublicKey) != "pub:key-1" || stored[0].MFAID != w.record().ID {
		t.Fatalf("unexpected stored key %+v", stored)
	}

	// Audited with only the key's ID, and the owner is told once.
	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.mfa.webauthn_added"}, store.Page{})
	must(t, err)
	if n != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"key_id": k.ID}) || evs[0].TargetID != w.user.ID {
		t.Fatalf("want one audit event with only key_id, got %d: %+v", n, evs)
	}
	if len(w.Mail.Messages) != mails+1 || w.mails("security key was added") != 1 {
		t.Fatal("want one email telling the owner a key was added")
	}

	// The next registration excludes the key already registered for this RP.
	r = w.begin()
	if got := asJSON(t, r.PublicKey.ExcludeCredentials); !reflect.DeepEqual(got,
		[]any{map[string]any{"type": "public-key", "id": b64([]byte("key-1"))}}) {
		t.Fatalf("excludeCredentials = %v", got)
	}
	// Keys of another RP ID are not excluded, but are still listed.
	w.setRP(w.app, "example.org", "https://example.org")
	r = w.begin()
	if r.PublicKey.ExcludeCredentials == nil || len(r.PublicKey.ExcludeCredentials) != 0 || r.PublicKey.RP.ID != "example.org" {
		t.Fatalf("excludeCredentials for another RP = %v", r.PublicKey.ExcludeCredentials)
	}
	if len(w.keys()) != 1 || w.keyCount() != 1 {
		t.Fatal("keys of every RP ID are listed and counted")
	}
}

func TestWebAuthnAddNeedsPassword(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.Clock.Advance(time.Minute)
	before := w.record().LastStep
	_, err := w.Svc.BeginWebAuthnRegistration(ctx, w.p, "wrong password", w.code(), meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	if w.failedLogins() != 1 {
		t.Fatal("a wrong password must count towards the account lock")
	}
	if w.record().LastStep != before {
		t.Fatal("a wrong password used the code")
	}
	w.begin()
	if w.failedLogins() != 0 {
		t.Fatal("the right password clears the count")
	}

	// A user whose password is an OPAQUE record must have signed in recently.
	ow := newOPAQUEWorld(t, withMFA, withWebAuthn)
	ow.setRP(ow.app, rpID, rpOrigin)
	mw := &mfaWorld{world: ow.world}
	mw.user = mw.register("bob@example.com")
	mw.p = mw.principal(mw.login(mw.user.Email))
	mw.enrol()
	rec := ow.registerOPAQUE(mw.user)
	ow.Clock.Advance(service.RecentSignIn)
	_, err = ow.Svc.BeginWebAuthnRegistration(ctx, mw.p, "", mw.code(), meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)

	tok, u, err := ow.finish(ow.start(mw.user.Email), proof(rec.Record, ke1))
	token := challengeFrom(t, tok == nil && u == nil, err)
	tok, _, err = ow.Svc.LoginMFA(ctx, ow.app, token, mw.code(), meta)
	must(t, err)
	ow.Clock.Advance(time.Minute)
	_, err = ow.Svc.BeginWebAuthnRegistration(ctx, ow.principal(tok), "", mw.code(), meta)
	must(t, err)
	if ow.user(mw.user.ID).FailedLogins != 0 {
		t.Fatal("the empty password of an OPAQUE user must not count")
	}
}

func TestWebAuthnAddNeedsMFACode(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.Clock.Advance(time.Minute)
	failures, audited := w.record().Failures, w.events("user.mfa.failed")
	_, err := w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.wrongCode(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	if w.record().Failures != failures+1 || w.events("user.mfa.failed") != audited+1 {
		t.Fatal("a wrong code must count towards the MFA lock")
	}

	// The code is used up.
	code := w.code()
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, code, meta)
	must(t, err)
	if w.record().Failures != 0 {
		t.Fatal("the right code clears the count")
	}
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, code, meta)
	wantErr(t, err, domain.ErrInvalidMFACode)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), code, meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	// A recovery code works once too.
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.recovery[0], meta)
	must(t, err)
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.recovery[0], meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	// Without MFA there is no code to give.
	must(t, w.Svc.DisableMFA(ctx, w.p, password, w.recovery[1], meta))
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, "", meta)
	wantErr(t, err, domain.ErrMFANotEnabled)
}

func TestWebAuthnRegistrationIsSingleUse(t *testing.T) {
	w := newWebAuthnWorld(t)
	r := w.begin()
	_, err := w.confirm(r, "first", "key-1")
	must(t, err)
	_, err = w.confirm(r, "again", "key-2")
	wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)

	// A failed confirmation uses the registration up too.
	r = w.begin()
	bad := fidotest.Registration("https://evil.example", r.PublicKey, []byte("key-2"))
	_, err = w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, r.RegistrationID, "second", bad, meta)
	wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
	_, err = w.confirm(r, "second", "key-2")
	wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)

	// It expires after five minutes.
	r = w.begin()
	w.Clock.Advance(service.WebAuthnChallengeTTL)
	_, err = w.confirm(r, "second", "key-2")
	wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)

	// An unknown registration_id is the same.
	_, err = w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, "wrg_unknown", "x", response(r, "key-2"), meta)
	wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
	if len(w.keys()) != 1 {
		t.Fatal("only the first confirmation may add a key")
	}
}

func TestWebAuthnRegistrationIsBound(t *testing.T) {
	t.Run("other_user", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		bob := &mfaWorld{world: w.world, user: w.register("bob@example.com")}
		bob.p = w.principal(w.login(bob.user.Email))
		bob.enrol()
		r := w.begin()
		_, err := w.Svc.ConfirmWebAuthnRegistration(ctx, bob.p, r.RegistrationID, "x", response(r, "key-1"), meta)
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
		_, err = w.confirm(r, "x", "key-1")
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)

		// Even one that names Bob's MFA record is Ada's, not Bob's.
		id, raw := security.NewToken("wrg_"), security.RandomBytes(32)
		must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{ID: security.HashToken(id),
			TenantID: w.tenant.ID, UserID: w.user.ID, ApplicationID: w.app.ID, MFAID: bob.record().ID,
			Kind: domain.WebAuthnRegister, Challenge: raw, ExpiresAt: w.Clock.Now().Add(time.Minute)}))
		forged := &service.WebAuthnRegistration{RegistrationID: id, PublicKey: fido.CreationOptions{Challenge: b64(raw)}}
		_, err = w.Svc.ConfirmWebAuthnRegistration(ctx, bob.p, id, "x", response(forged, "key-1"), meta)
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
		if keys, _ := w.Svc.ListWebAuthnKeys(ctx, bob.p); len(keys) != 0 {
			t.Fatal("Bob got a key from Ada's registration")
		}
	})
	t.Run("other_app", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other"),
			WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
		must(t, err)
		p := *w.p
		p.ClientID = other.ClientID
		r := w.begin()
		_, err = w.Svc.ConfirmWebAuthnRegistration(ctx, &p, r.RegistrationID, "x", response(r, "key-1"), meta)
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
	})
	t.Run("mfa_reset", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		r := w.begin()
		must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
		w.enrol()
		_, err := w.confirm(r, "x", "key-1")
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
		if len(w.keys()) != 0 {
			t.Fatal("a registration started under the old MFA record added a key")
		}
	})
	t.Run("login_kind", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		id, raw := security.NewToken("wch_"), security.RandomBytes(32)
		must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{ID: security.HashToken(id),
			TenantID: w.tenant.ID, UserID: w.user.ID, ApplicationID: w.app.ID, MFAID: w.record().ID,
			Kind: domain.WebAuthnLogin, Challenge: raw, ExpiresAt: w.Clock.Now().Add(time.Minute)}))
		r := &service.WebAuthnRegistration{RegistrationID: id, PublicKey: fido.CreationOptions{Challenge: b64(raw)}}
		_, err := w.confirm(r, "x", "key-1")
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
	})
}

func TestWebAuthnNotConfigured(t *testing.T) {
	w := newWebAuthnWorld(t)
	r := w.begin()
	w.setRP(w.app, "")
	_, err := w.confirm(r, "x", "key-1")
	wantErr(t, err, domain.ErrWebAuthnNotConfigured)

	w.Clock.Advance(time.Minute)
	step, code := w.record().LastStep, w.code()
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, code, meta)
	wantErr(t, err, domain.ErrWebAuthnNotConfigured)
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, "wrong password", code, meta)
	wantErr(t, err, domain.ErrWebAuthnNotConfigured)
	if w.record().LastStep != step || w.failedLogins() != 0 {
		t.Fatal("nothing is checked or used for an application without a relying party")
	}
}

// Without a verifier, WebAuthn does not exist.
func TestWebAuthnServiceOff(t *testing.T) {
	w := newMFAWorld(t)
	w.setRP(w.app, rpID, rpOrigin)
	if w.Svc.WebAuthnEnabled() {
		t.Fatal("no verifier is wired")
	}
	_, err := w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.code(), meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, "wrg_x", "x", []byte(`{}`), meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ListWebAuthnKeys(ctx, w.p)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.RemoveWebAuthnKey(ctx, w.p, "x", password, meta), domain.ErrNotFound)
	st, err := w.Svc.MFAStatus(ctx, w.p)
	must(t, err)
	if st.WebAuthnCredentials != 0 || !st.Enabled {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestWebAuthnLimit(t *testing.T) {
	w := newWebAuthnWorld(t)
	for i := range 9 {
		w.addKey(fmt.Sprint("key ", i), fmt.Sprint("key-", i))
	}
	// Two registrations started at nine keys: only one can finish.
	r1, r2 := w.begin(), w.begin()
	_, err := w.confirm(r1, "tenth", "key-9")
	must(t, err)
	_, err = w.confirm(r2, "eleventh", "key-10")
	wantErr(t, err, domain.ErrTooManyWebAuthnCredentials)

	// At ten, starting is refused before the code is used.
	w.Clock.Advance(time.Minute)
	step, code := w.record().LastStep, w.code()
	_, err = w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, code, meta)
	wantErr(t, err, domain.ErrTooManyWebAuthnCredentials)
	if w.record().LastStep != step {
		t.Fatal("the code was used although the start was refused")
	}
	_, err = w.Svc.RegenerateRecoveryCodes(ctx, w.p, password, code, meta)
	must(t, err)
	if len(w.keys()) != 10 || w.keyCount() != 10 {
		t.Fatal("want ten keys")
	}

	// Removing one makes room.
	must(t, w.Svc.RemoveWebAuthnKey(ctx, w.p, w.keys()[0].ID, password, meta))
	w.addKey("again", "key-10")
}

func TestWebAuthnCredentialExists(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("first", "key-1")
	_, err := w.confirm(w.begin(), "second", "key-1")
	wantErr(t, err, domain.ErrWebAuthnCredentialExists)
	if len(w.keys()) != 1 {
		t.Fatal("the same credential was registered twice")
	}
}

func TestWebAuthnBadName(t *testing.T) {
	w := newWebAuthnWorld(t)
	r := w.begin()
	for _, name := range []string{"", "   ", strings.Repeat("a", 65), "tab\there"} {
		_, err := w.confirm(r, name, "key-1")
		wantField(t, err, "name")
	}
	// A credential that is not a JSON object is refused before the
	// registration is used.
	for _, cred := range [][]byte{nil, []byte("[]"), []byte(`"x"`), []byte("{"), []byte(`{"id":"` + strings.Repeat("a", 64<<10) + `"}`)} {
		_, err := w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, r.RegistrationID, "ok", cred, meta)
		wantErr(t, err, domain.ErrInvalidWebAuthnRegistration)
	}
	// The registration is still usable, and 64 characters are enough.
	k, err := w.confirm(r, strings.Repeat("é", 64), "key-1")
	must(t, err)
	if k.Name != strings.Repeat("é", 64) {
		t.Fatalf("name %q", k.Name)
	}
}

func TestWebAuthnRemoveNeedsPassword(t *testing.T) {
	w := newWebAuthnWorld(t)
	k := w.addKey("first", "key-1")
	wantErr(t, w.Svc.RemoveWebAuthnKey(ctx, w.p, k.ID, "wrong password", meta), domain.ErrInvalidCredentials)
	if w.failedLogins() != 1 || len(w.keys()) != 1 {
		t.Fatal("a wrong password must be counted and must not remove the key")
	}

	// Another user cannot remove it, even with their own password.
	bob := w.register("bob@example.com")
	pb := w.principal(w.login(bob.Email))
	wantErr(t, w.Svc.RemoveWebAuthnKey(ctx, pb, k.ID, password, meta), domain.ErrNotFound)

	mails := len(w.Mail.Messages)
	must(t, w.Svc.RemoveWebAuthnKey(ctx, w.p, k.ID, password, meta))
	if len(w.keys()) != 0 || w.keyCount() != 0 {
		t.Fatal("the key was not removed")
	}
	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.mfa.webauthn_removed"}, store.Page{})
	must(t, err)
	if n != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"key_id": k.ID}) {
		t.Fatalf("want one audit event with only key_id, got %d: %+v", n, evs)
	}
	if len(w.Mail.Messages) != mails+1 || w.mails("security key was removed") != 1 {
		t.Fatal("want one email telling the owner a key was removed")
	}
	wantErr(t, w.Svc.RemoveWebAuthnKey(ctx, w.p, k.ID, password, meta), domain.ErrNotFound)
}

// lingeringKeys is a backend at its worst: the keys of a deleted MFA record
// are left behind and returned whatever MFA ID is asked for. Only the
// service's own check keeps them from counting.
type lingeringKeys struct {
	store.Store
	mu   sync.Mutex
	dead []*domain.WebAuthnCredential
}

func (l *lingeringKeys) DeleteMFA(c context.Context, m *domain.MFA) error {
	keys, err := l.Store.ListWebAuthnCredentials(c, m.TenantID, m.UserID, m.ID)
	if err != nil {
		return err
	}
	if err := l.Store.DeleteMFA(c, m); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dead = append(l.dead, keys...)
	return nil
}

func (l *lingeringKeys) ListWebAuthnCredentials(c context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error) {
	keys, err := l.Store.ListWebAuthnCredentials(c, tenantID, userID, mfaID)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range l.dead {
		if k.TenantID == tenantID && k.UserID == userID {
			keys = append(keys, k)
		}
	}
	return keys, err
}

func TestWebAuthnKeysDieWithMFA(t *testing.T) {
	for _, backend := range []string{"memory", "lingering"} {
		t.Run(backend, func(t *testing.T) {
			var st store.Store = memory.New()
			if backend == "lingering" {
				st = &lingeringKeys{Store: st}
			}
			w := newWebAuthnWorldOn(t, st)
			fill := func(round string) {
				for i := range 10 {
					w.addKey(fmt.Sprint(round, i), fmt.Sprint("key-", i))
				}
			}
			dead := func(what string) {
				t.Helper()
				if got := w.keys(); len(got) != 0 || w.keyCount() != 0 {
					t.Fatalf("%s: %d keys listed and %d counted, want none", what, len(got), w.keyCount())
				}
			}
			fill("first ")
			must(t, w.Svc.DisableMFA(ctx, w.p, password, w.recovery[0], meta))
			dead("after turning MFA off")
			w.enrol()
			dead("after turning MFA on again")
			// The limit counts only the new record's keys, and the same
			// authenticators can be registered again.
			fill("second ")
			_, err := w.Svc.BeginWebAuthnRegistration(ctx, w.p, password, w.code(), meta)
			wantErr(t, err, domain.ErrTooManyWebAuthnCredentials)

			must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
			dead("after an administrator's reset")
			w.enrol()
			dead("after turning MFA on after the reset")
			fill("third ")
			if len(w.keys()) != 10 || w.keyCount() != 10 {
				t.Fatal("want the ten new keys")
			}
		})
	}
}

// --- Signing in with a key: the second step ---

// mfaDetails returns the details of an mfa_required answer.
func mfaDetails(t *testing.T, err error) map[string]string {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.ErrMFARequired.Code {
		t.Fatalf("got %v, want mfa_required", err)
	}
	return de.Details
}

// mfaRequired signs in to app with the password and returns the mfa_token
// and the details of the answer.
func (w *mfaWorld) mfaRequired(app *domain.Application) (string, map[string]string) {
	w.t.Helper()
	tok, u, err := w.Svc.Login(ctx, app, w.user.Email, password, meta)
	return challengeFrom(w.t, tok == nil && u == nil, err), mfaDetails(w.t, err)
}

func (w *mfaWorld) startLogin(app *domain.Application, token string) *service.WebAuthnStart {
	w.t.Helper()
	st, err := w.Svc.BeginWebAuthnLogin(ctx, app, token, meta)
	must(w.t, err)
	return st
}

func assertion(st *service.WebAuthnStart, credID string, count uint32) []byte {
	return fidotest.Assertion(rpOrigin, st.PublicKey, []byte(credID), count)
}

func keyInput(token string, st *service.WebAuthnStart, cred []byte) service.SignInInput {
	return service.SignInInput{MFAToken: token, WebAuthnChallengeID: st.ChallengeID, WebAuthnCredential: cred}
}

func (w *mfaWorld) finishLogin(token string, st *service.WebAuthnStart, cred []byte) (*service.Tokens, *service.UserView, error) {
	return w.Svc.LoginSecondStep(ctx, w.app, keyInput(token, st, cred), meta)
}

// keyLogin signs in with the password and then the key credID, which
// reports count.
func (w *mfaWorld) keyLogin(credID string, count uint32) error {
	w.t.Helper()
	token := w.challenge()
	st := w.startLogin(w.app, token)
	_, _, err := w.finishLogin(token, st, assertion(st, credID, count))
	return err
}

// storedKey returns the user's live key credID as stored.
func (w *mfaWorld) storedKey(credID string) *domain.WebAuthnCredential {
	w.t.Helper()
	keys, err := w.Store.ListWebAuthnCredentials(ctx, w.tenant.ID, w.user.ID, w.record().ID)
	must(w.t, err)
	for _, k := range keys {
		if string(k.CredentialID) == credID {
			return k
		}
	}
	w.t.Fatalf("no stored key %s", credID)
	return nil
}

// newUser is another user of the same application, with MFA on.
func (w *webauthnWorld) newUser(email string) *webauthnWorld {
	w.t.Helper()
	o := &mfaWorld{world: w.world, user: w.register(email)}
	o.p = o.principal(o.login(email))
	o.enrol()
	return &webauthnWorld{o}
}

func TestWebAuthnLogin(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	// A wrong code first, so that there is a count to clear.
	_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.wrongCode(), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	before, logins := w.sessions(), w.events("user.login.succeeded")
	token, details := w.mfaRequired(w.app)
	if details["webauthn"] != "true" {
		t.Fatalf("mfa_required details %v, want webauthn: true", details)
	}
	st := w.startLogin(w.app, token)
	if !strings.HasPrefix(st.ChallengeID, "wch_") || st.ExpiresIn != 300 {
		t.Fatalf("got challenge_id %q expiring in %d, want a wch_ one that lasts 300 seconds", st.ChallengeID, st.ExpiresIn)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(st.PublicKey.Challenge); err != nil || len(raw) != 32 {
		t.Fatalf("the challenge must be 32 bytes in base64url without padding: %q", st.PublicKey.Challenge)
	}
	want := fmt.Sprintf(`{
		"challenge": %q,
		"rpId": "example.com",
		"allowCredentials": [{"type": "public-key", "id": %q}],
		"userVerification": "preferred",
		"timeout": 300000
	}`, st.PublicKey.Challenge, b64([]byte("key-1")))
	var wantJSON any
	must(t, json.Unmarshal([]byte(want), &wantJSON))
	if got := asJSON(t, st.PublicKey); !reflect.DeepEqual(got, wantJSON) {
		t.Fatalf("request options\n got %v\nwant %v", got, wantJSON)
	}
	if w.sessions() != before || w.record().Failures != 1 {
		t.Fatal("starting must not sign in, count or clear anything")
	}

	w.Clock.Advance(time.Second)
	tok, u, err := w.finishLogin(token, st, assertion(st, "key-1", 7))
	must(t, err)
	if u.ID != w.user.ID || tok.RefreshToken == "" || w.sessions() != before+1 || w.events("user.login.succeeded") != logins+1 {
		t.Fatal("the key must open one session")
	}
	w.principal(tok)
	now := w.Clock.Now()
	k := w.storedKey("key-1")
	if k.SignCount != 7 || k.LastUsedAt == nil || !k.LastUsedAt.Equal(now) {
		t.Fatalf("the use was not recorded: count %d, last used %v", k.SignCount, k.LastUsedAt)
	}
	if keys := w.keys(); keys[0].LastUsedAt == nil || !keys[0].LastUsedAt.Equal(now) {
		t.Fatal("the key's last use is not listed")
	}
	if rec := w.record(); rec.Failures != 0 || rec.LockedUntil != nil {
		t.Fatal("signing in with a key must clear the count of wrong codes")
	}
	if usr, _ := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID); usr.LastLoginAt == nil || !usr.LastLoginAt.Equal(now) {
		t.Fatal("the sign-in time was not recorded")
	}

	// Nothing secret is audited.
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{})
	must(t, err)
	secrets := []string{st.ChallengeID, security.HashToken(st.ChallengeID), st.PublicKey.Challenge, token, b64([]byte("key-1"))}
	for _, ev := range evs {
		for k, v := range ev.Metadata {
			for _, s := range secrets {
				if strings.Contains(v, s) || strings.Contains(k, s) {
					t.Fatalf("audit event %s carries a secret in %s", ev.Type, k)
				}
			}
		}
	}
}

func TestWebAuthnNoDetailWithoutKey(t *testing.T) {
	noDetail := func(t *testing.T, details map[string]string) {
		t.Helper()
		if _, ok := details["webauthn"]; ok {
			t.Fatalf("details %v must not offer a key", details)
		}
	}
	t.Run("no_key", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		token, details := w.mfaRequired(w.app)
		noDetail(t, details)
		_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
		wantErr(t, err, domain.ErrWebAuthnNotAvailable)
	})
	t.Run("no_rp", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("YubiKey", "key-1")
		w.setRP(w.app, "")
		token, details := w.mfaRequired(w.app)
		noDetail(t, details)
		_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
		wantErr(t, err, domain.ErrWebAuthnNotConfigured)
	})
	t.Run("no_verifier", func(t *testing.T) {
		w := newMFAWorld(t)
		w.setRP(w.app, rpID, rpOrigin)
		token, details := w.mfaRequired(w.app)
		noDetail(t, details)
		_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
		wantErr(t, err, domain.ErrNotFound)
		// The fields do not exist without a verifier.
		for _, in := range []service.SignInInput{
			{MFAToken: token, WebAuthnChallengeID: "wch_x", WebAuthnCredential: []byte(`{}`)},
			{MFAToken: token, WebAuthnChallengeID: "wch_x"},
			{MFAToken: token, MFACode: w.code(), WebAuthnCredential: []byte(`{}`)},
		} {
			_, _, err = w.Svc.LoginSecondStep(ctx, w.app, in, meta)
			wantErr(t, err, domain.ErrNotFound)
			_, err = w.Svc.AuthorizeUser(ctx, service.AuthorizeRequest{}, in, "", meta)
			wantErr(t, err, domain.ErrNotFound)
		}
		_, _, err = w.Svc.LoginSecondStep(ctx, w.app, service.SignInInput{MFAToken: token, MFACode: w.code()}, meta)
		must(t, err)
	})
}

// failingKeyList cannot list keys.
type failingKeyList struct{ store.Store }

func (failingKeyList) ListWebAuthnCredentials(context.Context, string, string, string) ([]*domain.WebAuthnCredential, error) {
	return nil, errors.New("list failed")
}

func TestWebAuthnKeyListFailureKeepsPasswordStep(t *testing.T) {
	w := newWebAuthnWorldOn(t, failingKeyList{memory.New()})
	token, details := w.mfaRequired(w.app)
	if token == "" {
		t.Fatal("no mfa_token")
	}
	if _, ok := details["webauthn"]; ok {
		t.Fatalf("details %v must not offer a key", details)
	}
}

func TestWebAuthnNeedsMFAToken(t *testing.T) {
	for name, spoil := range map[string]func(w *webauthnWorld, token string) (bad string, stillValid bool){
		"garbage": func(w *webauthnWorld, token string) (string, bool) { return "garbage", true },
		"expired": func(w *webauthnWorld, token string) (string, bool) {
			w.Clock.Advance(service.MFATokenTTL)
			return token, false
		},
		"other_app": func(w *webauthnWorld, token string) (string, bool) {
			other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other"),
				WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
			must(t, err)
			bad, _ := w.mfaRequired(other.Application)
			return bad, true
		},
		"password_changed": func(w *webauthnWorld, token string) (string, bool) {
			must(t, w.Svc.ChangePassword(ctx, w.p, password, "another good passphrase", meta))
			return token, false
		},
		"user_disabled": func(w *webauthnWorld, token string) (string, bool) {
			_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, w.user.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(t, err)
			return token, false
		},
		"mfa_reset": func(w *webauthnWorld, token string) (string, bool) {
			must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
			return token, false
		},
		// MFA reset, turned on again and the same key added again: only the
		// token's MFA ID is out of date.
		"mfa_reset_and_reenrolled": func(w *webauthnWorld, token string) (string, bool) {
			must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
			w.enrol()
			w.addKey("again", "key-1")
			return token, false
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWebAuthnWorld(t)
			w.addKey("YubiKey", "key-1")
			token := w.challenge()
			st := w.startLogin(w.app, token)
			before := w.sessions()
			bad, stillValid := spoil(w, token)

			_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, bad, meta)
			wantErr(t, err, domain.ErrInvalidMFAToken)
			_, _, err = w.finishLogin(bad, st, assertion(st, "key-1", 0))
			wantErr(t, err, domain.ErrInvalidMFAToken)
			if w.sessions() != before {
				t.Fatal("a bad mfa_token signed in")
			}
			if stillValid {
				// Nothing was used up or counted.
				if w.record().Failures != 0 {
					t.Fatal("a bad mfa_token counted a guess")
				}
				_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
				must(t, err)
			}
		})
	}
}

func TestWebAuthnChallengeIsSingleUse(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	token := w.challenge()
	st := w.startLogin(w.app, token)
	_, _, err := w.finishLogin(token, st, assertion(st, "key-1", 0))
	must(t, err)
	before := w.sessions()
	// Not again, even with a new mfa_token.
	token = w.challenge()
	_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)

	// A failed finish uses the challenge up too.
	st = w.startLogin(w.app, token)
	_, _, err = w.finishLogin(token, st, fidotest.Assertion("https://evil.example", st.PublicKey, []byte("key-1"), 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)

	// So does a finish that is not a JSON object.
	st = w.startLogin(w.app, token)
	_, _, err = w.finishLogin(token, st, []byte("not json"))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)

	// An unknown challenge_id is the same.
	unknown := &service.WebAuthnStart{ChallengeID: "wch_unknown", PublicKey: st.PublicKey}
	_, _, err = w.finishLogin(token, unknown, assertion(st, "key-1", 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	if w.sessions() != before {
		t.Fatal("a used challenge opened a session")
	}
}

func TestWebAuthnChallengeExpires(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	// The lifetime is written out, not taken from WebAuthnChallengeTTL, so
	// that a longer lifetime fails here.
	const ttl = 5 * time.Minute
	// A second before the end it still works (with a new mfa_token).
	st := w.startLogin(w.app, w.challenge())
	w.Clock.Advance(ttl - time.Second)
	_, _, err := w.finishLogin(w.challenge(), st, assertion(st, "key-1", 0))
	must(t, err)

	st = w.startLogin(w.app, w.challenge())
	w.Clock.Advance(ttl)
	_, _, err = w.finishLogin(w.challenge(), st, assertion(st, "key-1", 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
}

func TestWebAuthnChallengeIsBound(t *testing.T) {
	t.Run("other_user", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("mine", "key-1")
		bob := w.newUser("bob@example.com")
		bob.addKey("bob's", "bob-key")
		bobsStart := bob.startLogin(w.app, bob.challenge())
		// Ada's mfa_token and key, with Bob's challenge.
		_, _, err := w.finishLogin(w.challenge(), bobsStart, assertion(bobsStart, "key-1", 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)

		// Even one that names Ada's MFA record is Bob's, not Ada's.
		id, raw := security.NewToken("wch_"), security.RandomBytes(32)
		must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{ID: security.HashToken(id),
			TenantID: w.tenant.ID, UserID: bob.user.ID, ApplicationID: w.app.ID, MFAID: w.record().ID,
			Kind: domain.WebAuthnLogin, Challenge: raw, ExpiresAt: w.Clock.Now().Add(time.Minute)}))
		forged := &service.WebAuthnStart{ChallengeID: id, PublicKey: fido.RequestOptions{Challenge: b64(raw)}}
		_, _, err = w.finishLogin(w.challenge(), forged, assertion(forged, "key-1", 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	})
	t.Run("other_app", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("mine", "key-1")
		other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other"),
			WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
		must(t, err)
		otherToken, _ := w.mfaRequired(other.Application)
		st := w.startLogin(other.Application, otherToken)
		_, _, err = w.finishLogin(w.challenge(), st, assertion(st, "key-1", 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	})
	t.Run("register_kind", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("mine", "key-1")
		id, raw := security.NewToken("wrg_"), security.RandomBytes(32)
		must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{ID: security.HashToken(id),
			TenantID: w.tenant.ID, UserID: w.user.ID, ApplicationID: w.app.ID, MFAID: w.record().ID,
			Kind: domain.WebAuthnRegister, Challenge: raw, ExpiresAt: w.Clock.Now().Add(time.Minute)}))
		st := &service.WebAuthnStart{ChallengeID: id, PublicKey: fido.RequestOptions{Challenge: b64(raw)}}
		_, _, err := w.finishLogin(w.challenge(), st, assertion(st, "key-1", 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	})
	t.Run("mfa_reset", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("mine", "key-1")
		st := w.startLogin(w.app, w.challenge())
		must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
		w.enrol()
		w.addKey("same key again", "key-1")
		_, _, err := w.finishLogin(w.challenge(), st, assertion(st, "key-1", 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	})
}

func TestWebAuthnCountsBeforeChecking(t *testing.T) {
	var w *webauthnWorld
	seen := -1
	w = newWebAuthnWorldWith(t, memory.New(), func(o *service.Options) {
		o.WebAuthn = fidotest.Verifier{OnVerify: func() {
			if w != nil {
				seen = w.record().Failures
			}
		}}
	})
	w.addKey("YubiKey", "key-1")

	token := w.challenge()
	st := w.startLogin(w.app, token)
	seen = -1
	_, _, err := w.finishLogin(token, st, fidotest.Assertion("https://evil.example", st.PublicKey, []byte("key-1"), 0))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	if seen != 1 || w.record().Failures != 1 {
		t.Fatalf("the verifier saw %d failures and %d remain, want 1 and 1", seen, w.record().Failures)
	}

	st = w.startLogin(w.app, token)
	seen = -1
	_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
	must(t, err)
	if seen != 2 || w.record().Failures != 0 {
		t.Fatalf("the verifier saw %d failures and %d remain, want 2 and 0", seen, w.record().Failures)
	}
}

func TestWebAuthnLocks(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	token := w.challenge()
	var starts []*service.WebAuthnStart
	for range 6 {
		starts = append(starts, w.startLogin(w.app, token))
	}
	for _, st := range starts[:5] {
		_, _, err := w.finishLogin(token, st, fidotest.Assertion("https://evil.example", st.PublicKey, []byte("key-1"), 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	}
	rec := w.record()
	if rec.Failures != 5 || rec.LockedUntil == nil {
		t.Fatalf("got %d failures and lock %v, want a lock after 5", rec.Failures, rec.LockedUntil)
	}
	if w.events("user.mfa.failed") != 5 || w.events("user.mfa.locked") != 1 {
		t.Fatal("the failures and the lock were not audited")
	}

	// A right assertion is refused while locked, and changes nothing.
	before := w.sessions()
	_, _, err := w.finishLogin(token, starts[5], assertion(starts[5], "key-1", 0))
	wantErr(t, err, domain.ErrAccountLocked)
	if got := w.record(); got.Failures != 5 || !got.LockedUntil.Equal(*rec.LockedUntil) || w.sessions() != before {
		t.Fatal("a locked record must not count, sign in or move the lock")
	}
	if w.storedKey("key-1").LastUsedAt != nil {
		t.Fatal("the key's use was recorded while locked")
	}
	// Codes are locked too.
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	wantErr(t, err, domain.ErrAccountLocked)

	// Once the lock runs out, the key works and clears the count.
	w.Clock.Advance(rec.LockedUntil.Sub(w.Clock.Now()))
	must(t, w.keyLogin("key-1", 0))
	if got := w.record(); got.Failures != 0 || got.LockedUntil != nil {
		t.Fatal("the key did not clear the count")
	}
}

func TestWebAuthnStartRefusesLockedMFA(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	token := w.challenge()
	for range 5 {
		_, _, err := w.Svc.LoginMFA(ctx, w.app, token, w.wrongCode(), meta)
		wantErr(t, err, domain.ErrInvalidMFACode)
	}
	_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
	wantErr(t, err, domain.ErrAccountLocked)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["retry_after_seconds"] == "" {
		t.Fatal("want to know when to try again")
	}
	if w.record().Failures != 5 {
		t.Fatal("starting must not count")
	}
}

func TestWebAuthnOnlyOwnKeys(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("mine", "key-1")
	// Ada's key for another RP ID.
	w.setRP(w.app, "example.org", "https://example.org")
	r := w.begin()
	_, err := w.Svc.ConfirmWebAuthnRegistration(ctx, w.p, r.RegistrationID, "other RP",
		fidotest.Registration("https://example.org", r.PublicKey, []byte("org-key")), meta)
	must(t, err)
	w.setRP(w.app, rpID, rpOrigin)
	// Bob's key, for the same RP ID.
	bob := w.newUser("bob@example.com")
	bob.addKey("bob's", "bob-key")

	token := w.challenge()
	st := w.startLogin(w.app, token)
	if got := asJSON(t, st.PublicKey.AllowCredentials); !reflect.DeepEqual(got,
		[]any{map[string]any{"type": "public-key", "id": b64([]byte("key-1"))}}) {
		t.Fatalf("allowCredentials = %v, want only Ada's key for this RP", got)
	}

	var first string
	for i, credID := range []string{"bob-key", "org-key", "no-such-key"} {
		failures, audited := w.record().Failures, w.events("user.mfa.failed")
		st := w.startLogin(w.app, token)
		_, _, err := w.finishLogin(token, st, assertion(st, credID, 1))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
		if i == 0 {
			first = err.Error()
		} else if err.Error() != first {
			t.Errorf("%s: %q differs from %q", credID, err, first)
		}
		if w.record().Failures != failures+1 || w.events("user.mfa.failed") != audited+1 {
			t.Errorf("%s: the failure was not counted and audited", credID)
		}
	}
	if bob.storedKey("bob-key").LastUsedAt != nil {
		t.Fatal("Bob's key was used")
	}
}

func TestWebAuthnSignCountRule(t *testing.T) {
	for _, c := range []struct {
		name   string
		counts []uint32
		ok     bool // whether the last sign-in works
	}{
		{"zero_stays_zero", []uint32{0, 0, 0}, true},
		{"increases", []uint32{5, 6, 100}, true},
		{"equal_refused", []uint32{5, 5}, false},
		{"lower_refused", []uint32{5, 3}, false},
		{"zero_after_nonzero_refused", []uint32{5, 0}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWebAuthnWorld(t)
			w.addKey("YubiKey", "key-1")
			last := len(c.counts) - 1
			for _, n := range c.counts[:last] {
				must(t, w.keyLogin("key-1", n))
				if got := w.storedKey("key-1").SignCount; got != n {
					t.Fatalf("stored count %d, want %d", got, n)
				}
			}
			stored := w.storedKey("key-1")
			before, failed := w.sessions(), w.events("user.mfa.failed")
			err := w.keyLogin("key-1", c.counts[last])
			if c.ok {
				must(t, err)
				if got := w.storedKey("key-1").SignCount; got != c.counts[last] {
					t.Fatalf("stored count %d, want %d", got, c.counts[last])
				}
				if w.events("user.mfa.webauthn_clone_suspected") != 0 {
					t.Fatal("a valid count was reported as a clone")
				}
				return
			}
			wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
			if k := w.storedKey("key-1"); k.SignCount != stored.SignCount || !k.LastUsedAt.Equal(*stored.LastUsedAt) {
				t.Fatal("a refused count was recorded")
			}
			if w.sessions() != before || w.events("user.mfa.failed") != failed+1 || w.record().Failures != 1 {
				t.Fatal("a refused count must fail, be counted and audited")
			}
			evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.mfa.webauthn_clone_suspected"}, store.Page{})
			must(t, err)
			if n != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"key_id": stored.ID}) || evs[0].TargetID != w.user.ID {
				t.Fatalf("want one clone_suspected event with only key_id, got %d: %+v", n, evs)
			}
		})
	}
}

// conflictingUse is a store on which another sign-in always records its use
// of a key first.
type conflictingUse struct {
	store.Store
	conflict atomic.Bool
}

func (c *conflictingUse) UseWebAuthnCredential(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error {
	if c.conflict.Load() {
		return domain.ErrConflict
	}
	return c.Store.UseWebAuthnCredential(ctx, tenantID, userID, id, oldCount, newCount, at)
}

func TestWebAuthnUseConflictFails(t *testing.T) {
	st := &conflictingUse{Store: memory.New()}
	w := newWebAuthnWorldOn(t, st)
	w.addKey("YubiKey", "key-1")
	st.conflict.Store(true)
	before, failed := w.sessions(), w.events("user.mfa.failed")
	wantErr(t, w.keyLogin("key-1", 1), domain.ErrInvalidWebAuthnCredential)
	if w.sessions() != before || w.events("user.mfa.failed") != failed+1 {
		t.Fatal("a conflict must fail, without a session, and be audited")
	}
	if k := w.storedKey("key-1"); k.SignCount != 0 || k.LastUsedAt != nil {
		t.Fatal("the use was recorded")
	}
	st.conflict.Store(false)
	must(t, w.keyLogin("key-1", 1))
}

// Each API passes on whatever fields it received, so a request that mixes a
// key with anything else must be refused rather than guessed at.
func TestWebAuthnNeverMixesTheSteps(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	w.Clock.Advance(time.Minute)
	token := w.challenge()
	st := w.startLogin(w.app, token)
	cred, code, email := assertion(st, "key-1", 0), w.code(), w.user.Email
	id := st.ChallengeID
	both := func(in service.SignInInput) service.SignInInput {
		in.MFAToken, in.WebAuthnChallengeID, in.WebAuthnCredential = token, id, cred
		return in
	}
	mixed := map[string]service.SignInInput{
		"key and code":           both(service.SignInInput{MFACode: code}),
		"key and email":          both(service.SignInInput{Email: email}),
		"key and password":       both(service.SignInInput{Password: password}),
		"key and opaque login":   both(service.SignInInput{OPAQUELoginID: "opl_x"}),
		"key and ke3":            both(service.SignInInput{KE3: []byte("ke3")}),
		"only a challenge_id":    {MFAToken: token, WebAuthnChallengeID: id},
		"only a credential":      {MFAToken: token, WebAuthnCredential: cred},
		"credential and code":    {MFAToken: token, MFACode: code, WebAuthnCredential: cred},
		"challenge_id and code":  {MFAToken: token, MFACode: code, WebAuthnChallengeID: id},
		"key without mfa_token":  {WebAuthnChallengeID: id, WebAuthnCredential: cred},
		"key, email, password":   {WebAuthnChallengeID: id, WebAuthnCredential: cred, Email: email, Password: password},
		"challenge_id, password": {WebAuthnChallengeID: id, Email: email, Password: password},
	}
	// LoginSecondStep's message names only the second step's fields.
	const secondStep = "send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else"
	before := w.sessions()
	for name, in := range mixed {
		_, _, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" || de.Message != secondStep {
			t.Errorf("LoginSecondStep, %s: got %v, want invalid_request: %s", name, err, secondStep)
		}
		_, err = w.Svc.AuthorizeUser(ctx, service.AuthorizeRequest{}, in, "", meta)
		if !errors.As(err, &de) || de.Code != "invalid_request" {
			t.Errorf("AuthorizeUser, %s: got %v, want invalid_request", name, err)
		}
	}
	// LoginSecondStep is only the second step.
	for name, in := range map[string]service.SignInInput{
		"code and email":     {MFAToken: token, MFACode: code, Email: email},
		"code and password":  {MFAToken: token, MFACode: code, Password: password},
		"code and ke3":       {MFAToken: token, MFACode: code, KE3: []byte("ke3")},
		"email and password": {Email: email, Password: password},
	} {
		_, _, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "invalid_request" || de.Message != secondStep {
			t.Errorf("LoginSecondStep, %s: got %v, want invalid_request: %s", name, err, secondStep)
		}
	}
	// A request with only a code, or nothing, is a code step without a
	// usable mfa_token, as LoginMFA has always answered it.
	for name, in := range map[string]service.SignInInput{
		"only a code": {MFACode: code},
		"nothing":     {},
	} {
		_, _, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
		if !errors.Is(err, domain.ErrInvalidMFAToken) {
			t.Errorf("LoginSecondStep, %s: got %v, want invalid_mfa_token", name, err)
		}
	}
	if w.record().Failures != 0 || w.sessions() != before {
		t.Fatal("a malformed request must not use an attempt or sign in")
	}
	// Nothing was used up: the key and the code both still work (the code
	// with a new token, since the key spends this one).
	_, _, err := w.finishLogin(token, st, cred)
	must(t, err)
	_, _, err = w.Svc.LoginSecondStep(ctx, w.app, service.SignInInput{MFAToken: w.challenge(), MFACode: code}, meta)
	must(t, err)
}

func TestWebAuthnAuthorize(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, AllowedOrigins: &[]string{"https://app.example.com"},
		WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
	must(t, err)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb", State: "s",
		Scope: "openid", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
	const origin = "https://app.example.com"

	before := w.sessions()
	res, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: w.user.Email, Password: password}, origin, meta)
	token := challengeFrom(t, res == nil, err)
	if mfaDetails(t, err)["webauthn"] != "true" {
		t.Fatal("the authorization request must offer the key")
	}
	st := w.startLogin(app.Application, token)
	in := keyInput(token, st, assertion(st, "key-1", 0))

	// A request that fails its checks uses nothing up.
	evil := req
	evil.RedirectURI = "https://evil.example/cb"
	_, err = w.Svc.AuthorizeUser(ctx, evil, in, origin, meta)
	wantErr(t, err, domain.ErrInvalidRedirectURI)
	_, err = w.Svc.AuthorizeUser(ctx, req, in, "https://evil.example", meta)
	wantErr(t, err, domain.ErrOriginNotAllowed)
	if w.sessions() != before || w.record().Failures != 0 {
		t.Fatal("a rejected request must not use an attempt or open a session")
	}

	res, err = w.Svc.AuthorizeUser(ctx, req, in, origin, meta)
	must(t, err)
	tok, scope, err := w.Svc.ExchangeCode(ctx, app.Application, res.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	if tok.IDToken == "" || scope != "openid" || res.State != "s" || w.sessions() != before+1 {
		t.Fatal("the key must complete the sign-in")
	}

	// The challenge is used up.
	res, err = w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, origin, meta)
	token = challengeFrom(t, res == nil, err)
	_, err = w.Svc.AuthorizeWithWebAuthn(ctx, req, token, st.ChallengeID, assertion(st, "key-1", 0), origin, meta)
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
}

// When the application's RP ID changes, the keys registered for the old one
// are no longer offered or usable, and codes still work.
func TestWebAuthnRPChange(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("YubiKey", "key-1")
	old := w.startLogin(w.app, w.challenge())
	w.setRP(w.app, "example.org", "https://example.org")

	token, details := w.mfaRequired(w.app)
	if _, ok := details["webauthn"]; ok {
		t.Fatal("a key for the old RP ID was offered")
	}
	_, err := w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
	wantErr(t, err, domain.ErrWebAuthnNotAvailable)

	// A challenge started before the change, answered from the new origin.
	_, _, err = w.finishLogin(w.challenge(), old, fidotest.Assertion("https://example.org", old.PublicKey, []byte("key-1"), 1))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	if w.record().Failures != 1 || w.storedKey("key-1").LastUsedAt != nil {
		t.Fatal("the old key must fail and be counted")
	}

	w.Clock.Advance(time.Minute)
	_, _, err = w.Svc.LoginSecondStep(ctx, w.app, service.SignInInput{MFAToken: token, MFACode: w.code()}, meta)
	must(t, err)
	if len(w.keys()) != 1 {
		t.Fatal("the key is still the user's, for its own RP ID")
	}
}

func TestWebAuthnAfterOPAQUE(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA, withWebAuthn)
	ow.setRP(ow.app, rpID, rpOrigin)
	mw := &mfaWorld{world: ow.world}
	mw.user = mw.register("ada@example.com")
	mw.p = mw.principal(mw.login(mw.user.Email))
	mw.enrol()
	w := &webauthnWorld{mw}
	w.addKey("YubiKey", "key-1")
	rec := ow.registerOPAQUE(mw.user)

	before := w.sessions()
	tok, u, err := ow.finish(ow.start(mw.user.Email), proof(rec.Record, ke1))
	token := challengeFrom(t, tok == nil && u == nil, err)
	if mfaDetails(t, err)["webauthn"] != "true" {
		t.Fatal("an OPAQUE sign-in must offer the key")
	}
	st := w.startLogin(ow.app, token)
	tok, u, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
	must(t, err)
	if u.ID != mw.user.ID || tok.RefreshToken == "" || w.sessions() != before+1 {
		t.Fatal("the key must complete an OPAQUE sign-in")
	}
}
