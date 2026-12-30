package service_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const resetPassword = "a-brand-new-password-9"

// resetWith runs a password reset for the world's user through the emailed token.
func (w *passkeyWorld) resetWith(newPassword string) error {
	w.t.Helper()
	must(w.t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
	return w.Svc.ResetPassword(ctx, w.lastToken("chp_"), newPassword, meta)
}

func (w *passkeyWorld) wantRemovedAudit(count string) {
	w.t.Helper()
	evs := w.audits("user.passkey.removed")
	if len(evs) != 1 || !reflect.DeepEqual(evs[0].Metadata, map[string]string{"reason": "password_reset", "count": count}) {
		w.t.Fatalf("passkey.removed events %+v", evs)
	}
}

func TestPasswordResetRemovesPasskeys(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk1 := w.addPasskey("pk-1")
	w.addPasskey("pk-2")
	if w.stored() != 2 {
		t.Fatal("setup")
	}
	must(t, w.resetWith(resetPassword))
	if len(w.list()) != 0 || w.stored() != 0 {
		t.Fatal("a password reset left passkeys behind")
	}
	_, _, err := w.signIn(pk1)
	wantErr(t, err, domain.ErrInvalidPasskey)
	w.wantRemovedAudit("2")
}

func TestPasswordResetRemovesPasskeysWhenSwitchedOff(t *testing.T) {
	// The switch is off at reset time, so the rows were made earlier.
	w := newPasskeyWorldWith(t, false, withWebAuthn)
	for _, id := range []string{"a", "b"} {
		must(t, w.Store.CreatePasskey(ctx, &domain.Passkey{ID: "pkr-" + id, TenantID: w.tenant.ID, UserID: w.user.ID, RPID: rpID,
			CredentialID: []byte("cred-" + id), PublicKey: []byte("key"), UserHandle: []byte("handle"), Name: id, CreatedAt: w.Clock.Now()}))
	}
	if w.stored() != 2 {
		t.Fatal("setup")
	}
	must(t, w.resetWith(resetPassword))
	if w.stored() != 0 {
		t.Fatal("a reset with passkeys off left rows behind")
	}
	w.wantRemovedAudit("2")
}

func TestPasswordResetWithoutPasskeysAuditsNothing(t *testing.T) {
	w := newPasskeyWorld(t, false)
	must(t, w.resetWith(resetPassword))
	if n := len(w.audits("user.passkey.removed")); n != 0 {
		t.Fatalf("%d passkey.removed events for a user without passkeys", n)
	}
}

func TestOPAQUEResetRemovesPasskeys(t *testing.T) {
	ow := newOPAQUEWorld(t, withPasskeys)
	mw := &mfaWorld{world: ow.world}
	mw.setRP(mw.app, rpID, rpOrigin)
	mw.user = mw.register("ada@example.com")
	mw.p = mw.principal(mw.login(mw.user.Email))
	w := &passkeyWorld{webauthnWorld: &webauthnWorld{mfaWorld: mw}}
	pk := w.addPasskey("pk-1")
	w.addPasskey("pk-2")

	token := ow.resetToken(mw.user.Email)
	r := ow.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	if len(w.list()) != 0 || w.stored() != 0 {
		t.Fatal("an OPAQUE reset left passkeys behind")
	}
	_, _, err := w.signIn(pk)
	wantErr(t, err, domain.ErrInvalidPasskey)
	w.wantRemovedAudit("2")
}

func TestResetEmailMentionsPasskeys(t *testing.T) {
	w := newPasskeyWorld(t, false)
	const phrase = "removes every passkey"
	last := func() string { return w.Mail.Messages[len(w.Mail.Messages)-1].Body }

	must(t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
	if strings.Contains(last(), phrase) {
		t.Fatalf("the email of a user without passkeys mentions them: %q", last())
	}
	w.addPasskey("pk-1")
	must(t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
	if body := last(); !strings.Contains(body, phrase) || !strings.Contains(body, "chp_") {
		t.Fatalf("the email of a user with a passkey: %q", body)
	}
}

func TestPasswordChangeKeepsPasskeys(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("pk-1")
	w.Clock.Advance(time.Minute)
	must(t, w.Svc.ChangePassword(ctx, w.p, password, resetPassword, meta))
	if len(w.list()) != 1 {
		t.Fatal("a password change removed a passkey")
	}
	if n := len(w.audits("user.passkey.removed")); n != 0 {
		t.Fatalf("%d passkey.removed events after a change", n)
	}
	_, _, err := w.signIn(pk)
	must(t, err)
}

func TestAdminMFAResetKeepsPasskeys(t *testing.T) {
	w := newPasskeyWorld(t, true)
	pk := w.addPasskey("pk-1")
	must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
	if len(w.list()) != 1 {
		t.Fatal("an MFA reset removed a passkey")
	}
	_, _, err := w.signIn(pk)
	must(t, err)
}

// socialPasskeyWorld is a user who signed up with Google and has one passkey.
func socialPasskeyWorld(t *testing.T) (*socialWorld, *passkeyWorld) {
	t.Helper()
	sw := newSocialSignInWorld(t, withPasskeys)
	sw.configure(sw.tenant.ID, "google", true)
	sw.setRP(sw.app, rpID, rpOrigin)
	tok, u, err := sw.signInWith(sw.app, googleAda)
	must(t, err)
	mw := &mfaWorld{world: sw.world}
	mw.user, mw.p = u.User, sw.principal(tok)
	return sw, &passkeyWorld{webauthnWorld: &webauthnWorld{mfaWorld: mw}}
}

func TestUnlinkLastSocialIdentityRefusedWithPasskey(t *testing.T) {
	sw, w := socialPasskeyWorld(t)
	w.addPasskey("pk-1")
	only := sw.identities(w.p)[0].ID
	wantErr(t, sw.Svc.UnlinkExternalIdentity(ctx, w.p, only, "", meta), domain.ErrLastSignInMethod)
	if len(sw.identities(w.p)) != 1 {
		t.Fatal("the identity was removed")
	}
}

func TestRemovingLastPasskeyAlwaysAllowed(t *testing.T) {
	_, w := socialPasskeyWorld(t)
	k := w.add("laptop", "pk-1")
	w.Clock.Advance(time.Minute)
	must(t, w.Svc.RemoveMyPasskey(ctx, w.p, k.ID, "", meta))
	if w.stored() != 0 {
		t.Fatal("not removed")
	}
}

// resetHooks is a store whose passkey deletion can fail and which can act
// right after the user's sessions are revoked.
type resetHooks struct {
	store.Store
	failDelete  bool
	afterRevoke func()
}

func (h *resetHooks) DeleteUserPasskeys(ctx context.Context, tenantID, userID string) (int, error) {
	if h.failDelete {
		return 0, errors.New("store down")
	}
	return h.Store.DeleteUserPasskeys(ctx, tenantID, userID)
}

func (h *resetHooks) RevokeUserSessions(ctx context.Context, tenantID, userID, keep string, now time.Time) (int, error) {
	n, err := h.Store.RevokeUserSessions(ctx, tenantID, userID, keep, now)
	if err == nil && h.afterRevoke != nil {
		h.afterRevoke()
	}
	return n, err
}

func (w *passkeyWorld) addRow(id string) {
	w.t.Helper()
	must(w.t, w.Store.CreatePasskey(ctx, &domain.Passkey{ID: "pkr-" + id, TenantID: w.tenant.ID, UserID: w.user.ID, RPID: rpID,
		CredentialID: []byte("cred-" + id), PublicKey: []byte("key"), UserHandle: []byte("handle"), Name: id, CreatedAt: w.Clock.Now()}))
}

func (w *passkeyWorld) passwordHash() string {
	w.t.Helper()
	return w.freshUser().PasswordHash
}

func newHookedPasskeyWorld(t *testing.T, h *resetHooks) *passkeyWorld {
	t.Helper()
	h.Store = memory.New()
	env := testutil.NewEnv(t, h, func(o *service.Options) { withMFA(o); withPasskeys(o) })
	w := &mfaWorld{world: &world{Env: env, t: t}}
	w.tenant, w.app, w.world.secret = w.newTenant("acme")
	w.setRP(w.app, rpID, rpOrigin)
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))
	return &passkeyWorld{webauthnWorld: &webauthnWorld{mfaWorld: w}}
}

func newHookedOPAQUEWorld(t *testing.T, h *resetHooks) (*opaqueWorld, *passkeyWorld) {
	t.Helper()
	h.Store = memory.New()
	p := &stubPake{}
	env := testutil.NewEnv(t, h, func(o *service.Options) { withMFA(o); withPasskeys(o); o.OPAQUE, o.OPAQUEKey = p, opaqueKey })
	ow := &opaqueWorld{world: &world{Env: env, t: t}, pake: p}
	ow.tenant, ow.app, ow.secret = ow.newTenant("acme")
	mw := &mfaWorld{world: ow.world}
	mw.setRP(mw.app, rpID, rpOrigin)
	mw.user = mw.register("ada@example.com")
	mw.p = mw.principal(mw.login(mw.user.Email))
	return ow, &passkeyWorld{webauthnWorld: &webauthnWorld{mfaWorld: mw}}
}

// A reset that cannot remove the passkeys fails and changes nothing: the
// passkey must not stay live next to a new password.
func TestPasswordResetFailsClosedWhenPasskeysStay(t *testing.T) {
	h := &resetHooks{}
	w := newHookedPasskeyWorld(t, h)
	pk := w.addPasskey("pk-1")
	before := w.passwordHash()
	h.failDelete = true
	if err := w.resetWith(resetPassword); err == nil {
		t.Fatal("the reset went through although the passkeys could not be removed")
	}
	if w.passwordHash() != before {
		t.Fatal("the password changed although the passkeys could not be removed")
	}
	h.failDelete = false
	if w.stored() != 1 {
		t.Fatal("setup: the passkey is gone")
	}
	_, _, err := w.signIn(pk)
	must(t, err)
}

func TestOPAQUEResetFailsClosedWhenPasskeysStay(t *testing.T) {
	h := &resetHooks{}
	ow, w := newHookedOPAQUEWorld(t, h)
	rec := ow.registerOPAQUE(w.user)
	w.addPasskey("pk-1")
	before := w.passwordHash()
	token := ow.resetToken(w.user.Email)
	r := ow.resetStart(token)
	h.failDelete = true
	if err := w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta); err == nil {
		t.Fatal("the reset went through although the passkeys could not be removed")
	}
	got := ow.record(w.user.ID)
	if w.passwordHash() != before || got == nil || string(got.Record) != string(rec.Record) {
		t.Fatal("the password or record changed although the passkeys could not be removed")
	}
	if w.stored() != 1 {
		t.Fatal("the passkey is gone")
	}
}

// A passkey made while the reset is under way, after the first sweep and
// before the sessions end, is still gone afterwards.
func TestPasswordResetSweepsAgainAfterSessionsEnd(t *testing.T) {
	h := &resetHooks{}
	w := newHookedPasskeyWorld(t, h)
	w.addPasskey("pk-1")
	h.afterRevoke = func() { w.addRow("late") }
	must(t, w.resetWith(resetPassword))
	if w.stored() != 0 {
		t.Fatal("a passkey made during the reset survived it")
	}
}

func TestOPAQUEResetSweepsAgainAfterSessionsEnd(t *testing.T) {
	h := &resetHooks{}
	ow, w := newHookedOPAQUEWorld(t, h)
	ow.registerOPAQUE(w.user)
	w.addPasskey("pk-1")
	h.afterRevoke = func() { w.addRow("late") }
	token := ow.resetToken(w.user.Email)
	r := ow.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	if w.stored() != 0 {
		t.Fatal("a passkey made during the reset survived it")
	}
}
