package service_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

const genericResetPhrase = "also unlinks the accounts"

// resets are the two ways to take an account back through its mailbox. Each
// returns a world and what resets the password of email there.
var resets = map[string]func(t *testing.T) (*socialWorld, func(email string) error){
	"password": func(t *testing.T) (*socialWorld, func(string) error) {
		w := newGenericWorld(t, withPasskeys)
		return w, func(email string) error {
			must(t, w.Svc.ForgotPassword(ctx, w.app, email, meta))
			return w.Svc.ResetPassword(ctx, w.lastToken("chp_"), resetPassword, meta)
		}
	},
	"opaque": func(t *testing.T) (*socialWorld, func(string) error) {
		p := &stubPake{}
		w := newGenericWorld(t, withPasskeys, func(o *service.Options) { o.OPAQUE, o.OPAQUEKey = p, opaqueKey })
		ow := &opaqueWorld{world: w.world, pake: p}
		return w, func(email string) error {
			token := ow.resetToken(email)
			r := ow.resetStart(token)
			return w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta)
		}
	},
}

func forEachReset(t *testing.T, test func(t *testing.T, w *socialWorld, reset func(email string) error)) {
	for name, open := range resets {
		t.Run(name, func(t *testing.T) {
			w, reset := open(t)
			test(t, w, reset)
		})
	}
}

func (w *socialWorld) links(userID string) []*domain.ExternalIdentity {
	w.t.Helper()
	ids, err := w.rec.Store.ListExternalIdentities(ctx, w.tenant.ID, userID)
	must(w.t, err)
	return ids
}

// A tenant's provider says that mallory's account there has ada's address, and
// an account is made for it before ada comes. When ada takes the account back
// through her mailbox, mallory must be out of it.
func TestResetEndsAnAccountMadeInAdvance(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("acme-sso", signUpOn)
		mallory := socialtest.OIDCUser{Sub: "mallory", Email: "ada@example.com", EmailVerified: true}
		tok, u, err := w.signInAt(w.app, "acme-sso", mallory)
		must(t, err)
		link := w.links(u.ID)[0]

		must(t, reset("ada@example.com"))
		if n := len(w.links(u.ID)); n != 0 {
			t.Fatalf("%d links after the reset", n)
		}
		if w.session(tok.SessionID).RevokedAt == nil {
			t.Fatal("a session outlived the reset")
		}
		_, _, err = w.signInAt(w.app, "acme-sso", mallory)
		wantErr(t, err, domain.ErrExternalAccountNotLinked)
		if w.sessionsOf(u.ID) != 1 || len(w.links(u.ID)) != 0 || w.userCount() != 1 {
			t.Fatal("the provider account still opens the account, or made another")
		}

		evs := auditOf(w.world, "user.external.unlinked")
		if len(evs) != 1 || evs[0].TargetID != u.ID || evs[0].ActorID != u.ID || len(evs[0].Metadata) != 3 || evs[0].Metadata["provider"] != "acme-sso" ||
			evs[0].Metadata["identity_id"] != link.ID || evs[0].Metadata["reason"] != "password_reset" {
			t.Fatalf("events %+v", evs)
		}
	})
}

func TestResetRemovesOnlyGenericLinks(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("one", nil)
		w.configureOIDC("two", nil)
		w.configure(w.tenant.ID, "google", false)
		w.configure(w.tenant.ID, "github", false)
		u, p := w.signedIn("ada@example.com")
		other, op := w.signedIn("bob@example.com")
		_, err := w.linkAt(op, "one", socialtest.OIDCUser{Sub: "bob", Email: "bob@example.com", EmailVerified: true})
		must(t, err)
		w.link(u.ID, "google", googleAda.Sub)
		w.link(u.ID, "github", "12345")
		for _, name := range []string{"one", "two"} {
			_, err := w.linkAt(p, name, oidcAda)
			must(t, err)
		}
		// A provider that is gone leaves its links behind; they go too.
		w.deleteProvider("two")

		must(t, reset(u.Email))
		left := w.links(u.ID)
		if len(left) != 2 || left[0].Issuer != "" || left[1].Issuer != "" {
			t.Fatalf("left %+v", left)
		}
		if len(w.links(other.ID)) != 1 {
			t.Fatal("another user's link was removed")
		}
		if n := w.events("user.external.unlinked"); n != 2 {
			t.Fatalf("%d unlink events, want 2", n)
		}
		for _, account := range []any{googleAda, githubAda} {
			_, got, err := w.signInWith(w.app, account)
			must(t, err)
			if got.ID != u.ID {
				t.Fatalf("signed in %s, want %s", got.ID, u.ID)
			}
		}
		// The email of the reset has said it; there is no other.
		if w.mails(u.Email, "A one account was unlinked from your account") != 0 {
			t.Fatal("an unlink email was sent")
		}
	})
}

func TestLinkAgainAfterReset(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	_, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
	_, err = w.linkAt(w.principal(w.login(u.Email)), "acme-sso", oidcAda)
	must(t, err)
	_, got, err := w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	if got.ID != u.ID {
		t.Fatalf("signed in %s, want %s", got.ID, u.ID)
	}
}

// As for passkeys: a reset that cannot remove the links changes no password.
func TestResetFailsClosedWhenLinksStay(t *testing.T) {
	for _, step := range []string{"list", "delete"} {
		t.Run(step, func(t *testing.T) {
			forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
				w.configureOIDC("acme-sso", nil)
				u, p := w.signedIn("ada@example.com")
				_, err := w.linkAt(p, "acme-sso", oidcAda)
				must(t, err)
				before, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
				must(t, err)

				must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta)) // reads the links itself
				down := errors.New("store down")
				w.rec.beforeConsume = func() {
					if step == "list" {
						w.rec.listIdentitiesErr = down
					} else {
						w.rec.deleteIdentityErr = down
					}
				}
				if err := reset(u.Email); !errors.Is(err, down) {
					t.Fatalf("got %v, want the store's error", err)
				}
				after, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
				must(t, err)
				if after.PasswordHash != before.PasswordHash || len(w.links(u.ID)) != 1 || w.session(p.SessionID).RevokedAt != nil {
					t.Fatal("the reset changed something although a link stays")
				}
				if w.events("user.external.unlinked") != 0 || w.events("user.password.reset") != 0 {
					t.Fatal("a reset that failed was audited as done")
				}
				if !strings.Contains(w.logs.String(), "external identities not removed") {
					t.Fatal("not logged")
				}

				w.rec.beforeConsume, w.rec.listIdentitiesErr, w.rec.deleteIdentityErr = nil, nil, nil
				must(t, reset(u.Email))
				if len(w.links(u.ID)) != 0 {
					t.Fatal("the next reset left the link")
				}
			})
		})
	}
}

// A link that someone else removes at the same moment is no failure.
func TestResetWhenALinkIsAlreadyGone(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("acme-sso", nil)
		u, p := w.signedIn("ada@example.com")
		_, err := w.linkAt(p, "acme-sso", oidcAda)
		must(t, err)
		w.rec.beforeConsume = func() {
			w.rec.afterList = func() {
				w.rec.afterList = nil
				must(t, w.rec.Store.DeleteExternalIdentity(ctx, w.tenant.ID, u.ID, w.links(u.ID)[0].ID))
			}
		}
		must(t, reset(u.Email))
		if w.events("user.external.unlinked") != 0 {
			t.Fatal("audited a removal that was not the reset's")
		}
	})
}

// A link made from a session that was open during the reset is gone too.
func TestResetSweepsLinksAgainAfterSessionsEnd(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		u, _ := w.signedIn("ada@example.com")
		w.rec.afterRevoke = func() {
			must(t, w.rec.Store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: "late", TenantID: w.tenant.ID, UserID: u.ID,
				Provider: "acme-sso", Subject: "s-1", Issuer: w.oidc.Issuer, CreatedAt: w.Clock.Now()}))
		}
		must(t, reset(u.Email))
		if len(w.links(u.ID)) != 0 {
			t.Fatal("a link made during the reset survived it")
		}
	})
}

func TestResetEmailMentionsGenericLinks(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", nil)
	u, p := w.signedIn("ada@example.com")
	w.link(u.ID, "google", "g-1")
	body := func() string {
		must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
		return w.Mail.Messages[len(w.Mail.Messages)-1].Body
	}
	if b := body(); strings.Contains(b, genericResetPhrase) {
		t.Fatalf("the email of a user without such a link: %q", b)
	}
	_, err := w.linkAt(p, "acme-sso", oidcAda)
	must(t, err)
	if b := body(); !strings.Contains(b, genericResetPhrase) || !strings.Contains(b, "chp_") {
		t.Fatalf("the email of a user with a link: %q", b)
	}
}

func TestGenericSignUpIsNotified(t *testing.T) {
	const subject = "An account was created with Acme SSO"
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", func(in *service.IdentityProviderInput) { signUpOn(in); in.DisplayName = ptr("Acme SSO") })
	w.configure(w.tenant.ID, "google", true)
	_, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
	must(t, err)
	if w.mails(u.Email, subject) != 1 || w.Mail.Messages[0].Subject != subject {
		t.Fatalf("messages %+v", w.Mail.Messages)
	}
	if b := w.Mail.Messages[0].Body; !strings.Contains(b, "reset your password") {
		t.Fatalf("body %q", b)
	}
	_, _, err = w.signInAt(w.app, "acme-sso", oidcAda) // in, not up
	must(t, err)
	_, _, err = w.signInWith(w.app, socialtest.GoogleUser{Sub: "g-9", Email: "bob@example.com", EmailVerified: true})
	must(t, err)
	n := 0
	for _, m := range w.Mail.Messages {
		if strings.HasPrefix(m.Subject, "An account was created") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("messages %+v", w.Mail.Messages)
	}
}
