package service_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// A registration that began before another one was confirmed cannot be
// confirmed: every passkey of a user shares one handle.
func TestPasskeyConfirmRefusesHandleMismatch(t *testing.T) {
	w := newPasskeyWorld(t, false)
	r1 := w.begin()
	r2 := w.begin()
	if r1.PublicKey.User.ID == r2.PublicKey.User.ID {
		t.Fatal("test needs two different handles")
	}
	_, err := w.confirm(r2, "second", passkey(t, r2, "pk-2"))
	must(t, err)
	_, err = w.confirm(r1, "first", passkey(t, r1, "pk-1"))
	wantErr(t, err, domain.ErrInvalidPasskeyRegistration)
	if w.stored() != 1 {
		t.Fatalf("stored %d, want 1", w.stored())
	}
}

// A challenge of another kind that carries a user handle, and is otherwise a
// perfect registration for this user and application, is refused.
func TestPasskeyConfirmRefusesWrongKindWithHandle(t *testing.T) {
	for _, kind := range []string{domain.WebAuthnRegister, domain.WebAuthnLogin} {
		w := newPasskeyWorld(t, false)
		handle := []byte("0123456789abcdef0123456789abcdef")
		raw := []byte("challenge-bytes-challenge-bytes!")
		id := security.NewToken("wrg_")
		must(t, w.Store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
			ID: security.HashToken(id), TenantID: w.tenant.ID, UserID: w.user.ID, ApplicationID: w.app.ID,
			Kind: kind, Challenge: raw, UserHandle: handle, ExpiresAt: w.Clock.Now().Add(time.Minute)}))
		pk := fidotest.Passkey{Origin: rpOrigin, Challenge: base64.RawURLEncoding.EncodeToString(raw),
			CredID: []byte("pk-1"), UserHandle: handle, BackupEligible: true, BackupState: true}
		_, err := w.Svc.ConfirmPasskeyRegistration(ctx, w.p, id, "x", pk.Registration(), meta)
		wantErr(t, err, domain.ErrInvalidPasskeyRegistration)
		if w.stored() != 0 {
			t.Fatalf("%s: a passkey was stored", kind)
		}
	}
}

// userGoneStore loses the user right after a passkey is used.
type userGoneStore struct {
	store.Store
	gone bool
}

func (s *userGoneStore) UsePasskey(ctx context.Context, tenantID, userID, id string, old, next uint32, backup bool, at time.Time) error {
	err := s.Store.UsePasskey(ctx, tenantID, userID, id, old, next, backup, at)
	s.gone = err == nil
	return err
}

func (s *userGoneStore) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if s.gone {
		return nil, domain.ErrNotFound
	}
	return s.Store.GetUser(ctx, tenantID, id)
}

func TestPasskeySignInUserMissingIsAudited(t *testing.T) {
	g := &userGoneStore{Store: memory.New()}
	env := testutil.NewEnv(t, g, func(o *service.Options) { withMFA(o); withPasskeys(o) })
	m := &mfaWorld{world: &world{Env: env, t: t}}
	m.tenant, m.app, m.world.secret = m.newTenant("acme")
	m.setRP(m.app, rpID, rpOrigin)
	m.user = m.register("ada@example.com")
	m.p = m.principal(m.login("ada@example.com"))
	w := &passkeyWorld{webauthnWorld: &webauthnWorld{m}}
	pk := w.addPasskey("pk-1")
	_, _, err := w.signIn(pk)
	w.wantFailure(err, "user_missing")
}

// A passkey-kind challenge that is otherwise this user's, this application's
// and this sign-in's is not an MFA key challenge. (Nothing else in it differs,
// so only the kind check can refuse it.)
func TestMFAKeyRefusesSameUserPasskeyKindChallenge(t *testing.T) {
	w := newPasskeyWorld(t, true)
	w.addKey("k", "key-1")
	token := w.challenge()
	st := w.startLogin(w.app, token)
	ch, err := w.Store.ConsumeWebAuthnChallenge(ctx, security.HashToken(st.ChallengeID), w.Clock.Now())
	must(t, err)
	ch.Kind, ch.UsedAt = domain.PasskeyLogin, nil
	st.ChallengeID = security.NewToken("wch_")
	ch.ID = security.HashToken(st.ChallengeID)
	must(t, w.Store.CreateWebAuthnChallenge(ctx, ch))
	_, _, err = w.finishLogin(token, st, assertion(st, "key-1", 7))
	wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
}
