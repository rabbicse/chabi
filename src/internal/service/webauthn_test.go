package service_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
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
	env := testutil.NewEnv(t, st, func(o *service.Options) { withMFA(o); withWebAuthn(o) })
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
	*app = *a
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
