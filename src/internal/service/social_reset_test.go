package service_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

const linksResetPhrase = "Resetting your password unlinks the accounts you sign in with at other providers. "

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

// The same account, but mallory also links a Google account of her own to it
// before ada comes. That link must not be her way back in.
func TestResetEndsALinkAddedToAnAccountMadeInAdvance(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("acme-sso", signUpOn)
		w.configure(w.tenant.ID, "google", false)
		tok, u, err := w.signInAt(w.app, "acme-sso", socialtest.OIDCUser{Sub: "mallory", Email: "ada@example.com", EmailVerified: true})
		must(t, err)
		mallory := socialtest.GoogleUser{Sub: "g-mallory", Email: "mallory@evil.example", EmailVerified: true}
		st, err := w.Svc.StartExternalLink(ctx, w.principal(tok), "google", socialCallback, "", meta)
		must(t, err)
		code, state := w.consent(st, mallory)
		_, err = w.Svc.FinishExternalLink(ctx, w.principal(tok), "google", state, code, meta)
		must(t, err)
		_, got, err := w.signInWith(w.app, mallory)
		must(t, err)
		if got.ID != u.ID {
			t.Fatal("setup: the Google account does not open the account")
		}

		must(t, reset("ada@example.com"))
		sessions := w.sessionsOf(u.ID)
		_, _, err = w.signInWith(w.app, mallory)
		wantErr(t, err, domain.ErrExternalAccountNotLinked)
		if w.sessionsOf(u.ID) != sessions || len(w.links(u.ID)) != 0 || w.userCount() != 1 {
			t.Fatal("the Google account still opens the account, or made another")
		}
	})
}

func TestResetRemovesEveryLink(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("one", nil)
		w.configureOIDC("two", nil)
		w.configure(w.tenant.ID, "google", false)
		w.configure(w.tenant.ID, "github", false)
		u, p := w.signedIn("ada@example.com")
		other, op := w.signedIn("bob@example.com")
		_, err := w.linkWith(op, socialtest.GoogleUser{Sub: "g-bob", Email: "bob@example.com", EmailVerified: true})
		must(t, err)
		for _, account := range []any{googleAda, githubAda} {
			_, err := w.linkWith(p, account)
			must(t, err)
		}
		for _, name := range []string{"one", "two"} {
			_, err := w.linkAt(p, name, oidcAda)
			must(t, err)
		}
		// A provider that is gone leaves its links behind; they go too.
		w.deleteProvider("two")
		w.deleteProvider("github")
		mails := len(w.Mail.Messages)

		must(t, reset(u.Email))
		if left := w.links(u.ID); len(left) != 0 {
			t.Fatalf("left %+v", left)
		}
		if len(w.links(other.ID)) != 1 {
			t.Fatal("another user's link was removed")
		}
		unlinked := map[string]bool{}
		for _, e := range auditOf(w.world, "user.external.unlinked") {
			if e.TargetID != u.ID || e.Metadata["reason"] != "password_reset" || e.Metadata["identity_id"] == "" {
				t.Fatalf("event %+v", e)
			}
			unlinked[e.Metadata["provider"]] = true
		}
		if len(unlinked) != 4 || w.events("user.external.unlinked") != 4 {
			t.Fatalf("audited %v, want each of the four links once", unlinked)
		}
		// The email of the reset has said it; there is no other.
		for _, m := range w.Mail.Messages[mails:] {
			if strings.Contains(m.Subject, "unlinked") {
				t.Fatalf("sent %q", m.Subject)
			}
		}
	})
}

// The links are there although the switch is off now.
func TestResetRemovesLinksWhenSocialIsOff(t *testing.T) {
	add := func(w *world, u *domain.User) {
		for provider, issuer := range map[string]string{"google": "", "acme-sso": "https://sso.acme.example"} {
			must(w.t, w.Store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: provider, TenantID: w.tenant.ID, UserID: u.ID,
				Provider: provider, Subject: "s-1", Issuer: issuer, CreatedAt: w.Clock.Now()}))
		}
	}
	gone := func(w *world, u *domain.User) {
		ids, err := w.Store.ListExternalIdentities(ctx, w.tenant.ID, u.ID)
		must(w.t, err)
		if w.Svc.SocialEnabled() || len(ids) != 0 || w.events("user.external.unlinked") != 2 {
			w.t.Fatalf("left %+v", ids)
		}
	}
	t.Run("password", func(t *testing.T) {
		w := newWorld(t, func(*service.Options) {})
		u := w.register("ada@example.com")
		add(w, u)
		must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
		must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), resetPassword, meta))
		gone(w, u)
	})
	t.Run("opaque", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		u := w.register("ada@example.com")
		add(w.world, u)
		token := w.resetToken(u.Email)
		r := w.resetStart(token)
		must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		gone(w.world, u)
	})
}

// Someone who signed up with Google and has no password sets the first one by
// a reset. Google then opens nothing, by its email least of all, until it is
// linked again.
func TestResetAfterAGoogleSignUp(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	_, u, err := w.signInWith(w.app, googleAda)
	must(t, err)
	must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))

	sessions := w.sessionsOf(u.ID)
	tok, got, err := w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)
	if tok != nil || got != nil || w.sessionsOf(u.ID) != sessions || w.userCount() != 1 || w.failures(w.tenant.ID, "email_in_use") != 1 {
		t.Fatal("want a refusal, no session and no user")
	}

	p := w.principal(w.login(u.Email))
	if n := len(w.identities(p)); n != 0 {
		t.Fatalf("%d links before linking again", n)
	}
	_, err = w.linkWith(p, googleAda)
	must(t, err)
	_, got, err = w.signInWith(w.app, googleAda)
	must(t, err)
	if got.ID != u.ID {
		t.Fatalf("signed in %s, want %s", got.ID, u.ID)
	}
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
	for _, c := range []struct{ provider, step string }{{"acme-sso", "list"}, {"acme-sso", "delete"}, {"google", "list"}, {"google", "delete"}} {
		t.Run(c.provider+"_"+c.step, func(t *testing.T) {
			forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
				w.configureOIDC("acme-sso", nil)
				w.configure(w.tenant.ID, "google", false)
				u, p := w.signedIn("ada@example.com")
				link := func() (*service.ExternalIdentityView, error) { return w.linkAt(p, "acme-sso", oidcAda) }
				if c.provider == "google" {
					link = func() (*service.ExternalIdentityView, error) { return w.linkWith(p, googleAda) }
				}
				_, err := link()
				must(t, err)
				before, err := w.Store.GetUser(ctx, w.tenant.ID, u.ID)
				must(t, err)

				must(t, w.Svc.ForgotPassword(ctx, w.app, u.Email, meta)) // reads the links itself
				down := errors.New("store down")
				w.rec.beforeConsume = func() {
					if c.step == "list" {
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
			for provider, issuer := range map[string]string{"acme-sso": w.oidc.Issuer, "google": ""} {
				must(t, w.rec.Store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: "late-" + provider, TenantID: w.tenant.ID, UserID: u.ID,
					Provider: provider, Subject: "s-1", Issuer: issuer, CreatedAt: w.Clock.Now()}))
			}
		}
		must(t, reset(u.Email))
		if len(w.links(u.ID)) != 0 {
			t.Fatal("a link made during the reset survived it")
		}
	})
}

// An unlink of the last way in puts the link back. If a reset runs just before
// that, the user has a password now, and the link must stay gone.
func TestUnlinkDoesNotUndoAReset(t *testing.T) {
	forEachReset(t, func(t *testing.T, w *socialWorld, reset func(string) error) {
		w.configureOIDC("acme-sso", signUpOn)
		tok, u, err := w.signInAt(w.app, "acme-sso", oidcAda)
		must(t, err)
		w.link(u.ID, "google", "g-1")
		ids := w.links(u.ID)
		lists := 0
		w.rec.afterList = func() {
			switch lists++; lists {
			case 1: // the other link goes, as another unlink would remove it
				must(t, w.rec.Store.DeleteExternalIdentity(ctx, w.tenant.ID, u.ID, ids[1].ID))
			case 2: // the unlink has read the user, who has no password yet
				w.rec.afterList = nil
				must(t, reset(u.Email))
			}
		}
		must(t, w.Svc.UnlinkExternalIdentity(ctx, w.principal(tok), ids[0].ID, "", meta))
		if lists != 2 {
			t.Fatalf("%d lists: the reset did not run", lists)
		}
		if left := w.links(u.ID); len(left) != 0 {
			t.Fatalf("a link came back after the reset: %+v", left)
		}
	})
}

func TestResetEmailMentionsLinks(t *testing.T) {
	w := newGenericWorld(t, withPasskeys)
	w.configureOIDC("acme-sso", nil)
	google, _ := w.signedIn("ada@example.com")
	w.link(google.ID, "google", "g-1")
	generic, p := w.signedIn("bob@example.com")
	_, err := w.linkAt(p, "acme-sso", socialtest.OIDCUser{Sub: "bob", Email: "bob@example.com"})
	must(t, err)
	none := w.register("carol@example.com")
	for _, c := range []struct {
		u    *domain.User
		want bool
	}{{google, true}, {generic, true}, {none, false}} {
		must(t, w.Svc.ForgotPassword(ctx, w.app, c.u.Email, meta))
		m := w.Mail.Messages[len(w.Mail.Messages)-1]
		if m.To != c.u.Email || strings.Contains(m.Body, linksResetPhrase) != c.want || !strings.Contains(m.Body, "chp_") {
			t.Fatalf("the email to %s, want the links mentioned: %v\n%s", m.To, c.want, m.Body)
		}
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
