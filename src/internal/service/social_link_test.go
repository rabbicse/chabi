package service_test

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
)

// startLink starts a link of the caller's account at the provider of user
// (a GoogleUser or a GitHubUser) and plays the user's consent there.
func (w *socialWorld) startLink(p *service.Principal, user any) (code, state string) {
	w.t.Helper()
	st, err := w.Svc.StartExternalLink(ctx, p, providerOf(user), socialCallback, password, meta)
	must(w.t, err)
	return w.consent(st, user)
}

// linkWith runs a whole link for the caller.
func (w *socialWorld) linkWith(p *service.Principal, user any) (*service.ExternalIdentityView, error) {
	w.t.Helper()
	code, state := w.startLink(p, user)
	return w.Svc.FinishExternalLink(ctx, p, providerOf(user), state, code, meta)
}

// identities lists the caller's identities.
func (w *world) identities(p *service.Principal) []service.ExternalIdentityView {
	w.t.Helper()
	ids, err := w.Svc.ListExternalIdentities(ctx, p)
	must(w.t, err)
	return ids
}

// mails counts the messages to an address with a subject.
func (w *world) mails(to, subject string) int {
	n := 0
	for _, m := range w.Mail.Messages {
		if m.To == to && m.Subject == subject {
			n++
		}
	}
	return n
}

// signedIn registers email with a password and returns its signed-in caller.
func (w *world) signedIn(email string) (*domain.User, *service.Principal) {
	w.t.Helper()
	u := w.register(email)
	return u, w.principal(w.login(email))
}

func TestExternalLink(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", false)
	w.configure(w.tenant.ID, "github", false)
	ada, p := w.signedIn("ada@example.com")
	before, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)

	g, err := w.linkWith(p, googleAda)
	must(t, err)
	if g.ID == "" || g.Provider != "google" || g.Email != "ada@example.com" || !g.CreatedAt.Equal(w.Clock.Now()) ||
		g.LastUsedAt != nil {
		t.Fatalf("google link %+v", g)
	}
	w.Clock.Advance(time.Minute)
	gh, err := w.linkWith(p, githubAda)
	must(t, err)
	if gh.Provider != "github" || gh.Email != "ada@example.com" {
		t.Fatalf("github link %+v", gh)
	}

	ids := w.identities(p)
	if len(ids) != 2 || ids[0].ID != g.ID || ids[1].ID != gh.ID || !ids[0].CreatedAt.Equal(g.CreatedAt) ||
		!ids[1].CreatedAt.Equal(gh.CreatedAt) || ids[1].Email != gh.Email {
		t.Fatalf("list %+v, want google then github", ids)
	}
	stored, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "github", "12345")
	must(t, err)
	if stored.UserID != ada.ID || stored.ID != gh.ID {
		t.Fatalf("stored identity %+v", stored)
	}

	// Linking is not a sign-in.
	after, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)
	if w.events("user.login.succeeded") != 1 || !after.LastLoginAt.Equal(*before.LastLoginAt) {
		t.Fatal("a link was recorded as a sign-in")
	}

	evs, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.external.linked"}, store.Page{Limit: 5})
	must(t, err)
	if n != 2 {
		t.Fatalf("%d linked events, want 2", n)
	}
	got := map[string]string{}
	for _, e := range evs {
		if e.TargetID != ada.ID || len(e.Metadata) != 2 || e.IP != meta.IP {
			t.Fatalf("event %+v", e)
		}
		got[e.Metadata["provider"]] = e.Metadata["identity_id"]
	}
	if got["google"] != g.ID || got["github"] != gh.ID {
		t.Fatalf("linked events %v", got)
	}
	if w.mails(ada.Email, "A Google account was linked to your account") != 1 ||
		w.mails(ada.Email, "A GitHub account was linked to your account") != 1 {
		t.Fatalf("want one email per link: %+v", w.Mail.Messages)
	}

	// Each provider account now signs Ada in.
	for _, user := range []any{googleAda, githubAda} {
		w.Clock.Advance(time.Minute)
		_, u, err := w.signInWith(w.app, user)
		must(t, err)
		if u.ID != ada.ID {
			t.Fatalf("%s signed in %s, want Ada", providerOf(user), u.ID)
		}
	}
	if w.userCount() != 1 || w.events("user.external.signed_up") != 0 {
		t.Fatal("a sign-in after a link must not sign anyone up")
	}
}

func TestExternalLinkNeedsPassword(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", false)
	ada, p := w.signedIn("ada@example.com")

	_, err := w.Svc.StartExternalLink(ctx, p, "google", socialCallback, "wrong password", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	stored, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)
	if stored.FailedLogins != 1 {
		t.Fatalf("failed_logins=%d, want the wrong password counted", stored.FailedLogins)
	}
	if len(w.rec.stored()) != 0 {
		t.Fatal("a refused start stored a login")
	}

	// A user without a password needs a recent sign-in instead.
	tok, grace, err := w.signInWith(w.app, socialtest.GoogleUser{Sub: "g-grace", Email: "grace@example.com", EmailVerified: true})
	must(t, err)
	pg := w.principal(tok)
	_, err = w.Svc.StartExternalLink(ctx, pg, "github", socialCallback, "", meta)
	must(t, err)
	w.Clock.Advance(service.RecentSignIn + time.Second)
	n := len(w.rec.stored())
	_, err = w.Svc.StartExternalLink(ctx, pg, "github", socialCallback, "", meta)
	wantErr(t, err, domain.ErrRecentSignInRequired)
	if len(w.rec.stored()) != n {
		t.Fatal("a refused start stored a login")
	}
	if ids, _ := w.Store.ListExternalIdentities(ctx, w.tenant.ID, grace.ID); len(ids) != 1 {
		t.Fatalf("identities %+v", ids)
	}
}

func TestExternalLinkIdentityInUse(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", false)
	w.configure(w.tenant.ID, "github", false)
	ada, p := w.signedIn("ada@example.com")
	bob := w.register("bob@example.com")
	w.link(bob.ID, "google", googleAda.Sub)

	// The Google account is Bob's.
	_, err := w.linkWith(p, googleAda)
	wantErr(t, err, domain.ErrExternalIdentityInUse)
	if len(w.identities(p)) != 0 || w.failures(w.tenant.ID, "identity_in_use") != 1 {
		t.Fatal("want no link and the refusal audited")
	}
	if x, _ := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "google", googleAda.Sub); x.UserID != bob.ID {
		t.Fatal("Bob lost his link")
	}

	// Three links to GitHub started before any finished: the first links,
	// the same account again and another GitHub account are both refused.
	code1, state1 := w.startLink(p, githubAda)
	code2, state2 := w.startLink(p, githubAda)
	code3, state3 := w.startLink(p, githubGrace)
	_, err = w.Svc.FinishExternalLink(ctx, p, "github", state1, code1, meta)
	must(t, err)
	_, err = w.Svc.FinishExternalLink(ctx, p, "github", state2, code2, meta)
	wantErr(t, err, domain.ErrConflict)
	_, err = w.Svc.FinishExternalLink(ctx, p, "github", state3, code3, meta)
	wantErr(t, err, domain.ErrConflict)
	if _, err := w.Store.GetExternalIdentity(ctx, w.tenant.ID, "github", "67890"); err == nil {
		t.Fatal("a second GitHub account was linked")
	}
	if ids := w.identities(p); len(ids) != 1 || ids[0].Provider != "github" {
		t.Fatalf("identities %+v", ids)
	}
	if w.failures(w.tenant.ID, "already_linked") != 2 {
		t.Fatal("the refusals were not audited")
	}
	for _, e := range auditOf(w.world, "user.external.failed") {
		if e.TargetID != ada.ID {
			t.Fatalf("refusal audited for %q, want Ada", e.TargetID)
		}
	}

	// A provider already linked is refused at the start, before anything is
	// stored or the browser goes to the provider.
	n := len(w.rec.stored())
	_, err = w.Svc.StartExternalLink(ctx, p, "github", socialCallback, password, meta)
	wantErr(t, err, domain.ErrConflict)
	if len(w.rec.stored()) != n {
		t.Fatal("a refused start stored a login")
	}
	if w.events("user.external.linked") != 1 {
		t.Fatal("want exactly one link audited")
	}
}

func auditOf(w *world, typ string) []*domain.AuditEvent {
	w.t.Helper()
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: typ}, store.Page{Limit: 100})
	must(w.t, err)
	return evs
}

func TestExternalLinkStateIsBound(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	w.allowRedirects(other.Application)
	_, pa := w.signedIn("ada@example.com")
	_, pb := w.signedIn("bob@example.com")
	tok, _, err := w.Svc.Login(ctx, other.Application, "ada@example.com", password, meta)
	must(t, err)
	paOther := w.principal(tok)

	linkStart := func(p *service.Principal) func() (string, string) {
		return func() (string, string) { return w.startLink(p, googleAda) }
	}
	finishLink := func(p *service.Principal, provider string) func(state, code string) error {
		return func(state, code string) error {
			_, err := w.Svc.FinishExternalLink(ctx, p, provider, state, code, meta)
			return err
		}
	}
	for name, c := range map[string]struct {
		start      func() (code, state string)
		wrong, use func(state, code string) error
	}{
		"other_user": {linkStart(pb), finishLink(pa, "google"), finishLink(pb, "google")},
		"sign_in_state": {func() (string, string) { return w.consent(w.start(w.app, "google"), googleAda) },
			finishLink(pa, "google"), func(state, code string) error {
				_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
				return err
			}},
		"other_app":      {linkStart(paOther), finishLink(pa, "google"), finishLink(paOther, "google")},
		"other_provider": {linkStart(pa), finishLink(pa, "github"), finishLink(pa, "google")},
	} {
		t.Run(name, func(t *testing.T) {
			before := w.failures(w.tenant.ID, "state_mismatch")
			code, state := c.start()
			wantErr(t, c.wrong(state, code), domain.ErrInvalidExternalState)
			if w.failures(w.tenant.ID, "state_mismatch") != before+1 {
				t.Error("the mismatch was not audited")
			}
			wantErr(t, c.use(state, code), domain.ErrInvalidExternalState)
			if len(w.identities(pa)) != 0 || len(w.identities(pb)) != 0 || w.userCount() != 2 {
				t.Error("a refused finish linked or created someone")
			}
		})
	}
}

// Only a user can finish a link: a caller without one would otherwise match
// a sign-in's state (which has no user to link).
func TestExternalLinkNeedsAUser(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	newcomer := socialtest.GoogleUser{Sub: "g-new", Email: "new@example.com", EmailVerified: true}
	code, state := w.consent(w.start(w.app, "google"), newcomer)
	for _, p := range []*service.Principal{
		{TenantID: w.tenant.ID, ClientID: w.app.ClientID},
		{Root: true, TenantID: w.tenant.ID, ClientID: w.app.ClientID},
	} {
		_, err := w.Svc.FinishExternalLink(ctx, p, "google", state, code, meta)
		wantErr(t, err, domain.ErrForbidden)
	}
	// The state was not used up: the sign-in still finishes.
	_, u, err := w.Svc.FinishExternalLogin(ctx, w.app, "google", state, code, meta)
	must(t, err)
	if u.Email != newcomer.Email {
		t.Fatalf("signed in %+v", u)
	}
}

// A link is started and finished at the caller's own application, which
// must be in the caller's tenant.
func TestExternalLinkCallerApp(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", false)
	tn2, app2, _ := w.newTenant("globex")
	w.allowRedirects(app2)
	w.configure(tn2.ID, "google", false)
	_, p := w.signedIn("ada@example.com")

	for name, clientID := range map[string]string{"other_tenant": app2.ClientID, "unknown": "no-such-client"} {
		t.Run(name, func(t *testing.T) {
			q := *p
			q.ClientID = clientID
			_, err := w.Svc.StartExternalLink(ctx, &q, "google", socialCallback, password, meta)
			wantErr(t, err, domain.ErrInvalidClient)
			_, err = w.Svc.FinishExternalLink(ctx, &q, "google", "chx_x", "c", meta)
			wantErr(t, err, domain.ErrInvalidClient)
		})
	}
	if len(w.rec.stored()) != 0 {
		t.Fatal("a refused start stored a login")
	}
}

func TestExternalUnlinkNeedsPassword(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", false)
	ada, p := w.signedIn("ada@example.com")
	w.link(ada.ID, "google", googleAda.Sub)
	id := w.identities(p)[0].ID

	wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, p, id, "wrong password", meta), domain.ErrInvalidCredentials)
	if stored, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID); stored.FailedLogins != 1 {
		t.Fatalf("failed_logins=%d, want the wrong password counted", stored.FailedLogins)
	}
	if len(w.identities(p)) != 1 || w.events("user.external.unlinked") != 0 {
		t.Fatal("a refused unlink removed the identity")
	}

	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, id, password, meta))
	if ids := w.identities(p); ids == nil || len(ids) != 0 {
		t.Fatalf("want an empty list, got %#v", ids)
	}
	evs := auditOf(w.world, "user.external.unlinked")
	if len(evs) != 1 || evs[0].TargetID != ada.ID || len(evs[0].Metadata) != 2 || evs[0].Metadata["provider"] != "google" ||
		evs[0].Metadata["identity_id"] != id {
		t.Fatalf("unlinked events %+v", evs)
	}
	if w.mails(ada.Email, "A Google account was unlinked from your account") != 1 {
		t.Fatalf("want one email: %+v", w.Mail.Messages)
	}
	// The Google account no longer signs Ada in.
	_, _, err := w.signInWith(w.app, googleAda)
	wantErr(t, err, domain.ErrExternalAccountNotLinked)

	// A user without a password needs a recent sign-in.
	tok, grace, err := w.signInWith(w.app, socialtest.GoogleUser{Sub: "g-grace", Email: "grace@example.com", EmailVerified: true})
	must(t, err)
	pg := w.principal(tok)
	w.link(grace.ID, "github", "67890")
	ids := w.identities(pg)
	w.Clock.Advance(service.RecentSignIn + time.Second)
	wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, pg, ids[1].ID, "", meta), domain.ErrRecentSignInRequired)
	if len(w.identities(pg)) != 2 {
		t.Fatal("a refused unlink removed the identity")
	}
}

func TestExternalUnlinkLastMethod(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)

	t.Run("passwordless", func(t *testing.T) {
		tok, u, err := w.signInWith(w.app, googleAda)
		must(t, err)
		p := w.principal(tok)
		only := w.identities(p)[0].ID
		wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, p, only, "", meta), domain.ErrLastSignInMethod)
		if len(w.identities(p)) != 1 {
			t.Fatal("the last sign-in method was removed")
		}

		w.link(u.ID, "github", "12345")
		ids := w.identities(p)
		must(t, w.Svc.UnlinkExternalIdentity(ctx, p, ids[0].ID, "", meta))
		wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, p, ids[1].ID, "", meta), domain.ErrLastSignInMethod)
		if left := w.identities(p); len(left) != 1 || left[0].ID != ids[1].ID {
			t.Fatalf("identities %+v", left)
		}
		if w.events("user.external.unlinked") != 1 {
			t.Fatal("want exactly one unlink audited")
		}
	})

	t.Run("opaque", func(t *testing.T) {
		bob, p := w.signedIn("bob@example.com")
		stored, err := w.Store.GetUser(ctx, w.tenant.ID, bob.ID)
		must(t, err)
		stored.PasswordHash = domain.OPAQUEHashPrefix + "record-1"
		must(t, w.Store.UpdateUser(ctx, stored, time.Time{}))
		w.link(bob.ID, "google", "g-bob")
		// An OPAQUE record is a password: Bob can still sign in without Google.
		must(t, w.Svc.UnlinkExternalIdentity(ctx, p, w.identities(p)[0].ID, "", meta))
		if len(w.identities(p)) != 0 {
			t.Fatal("the identity was not removed")
		}
	})
}

func TestExternalUnlinkOthersIdentity(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", false)
	_, pa := w.signedIn("ada@example.com")
	bob, pb := w.signedIn("bob@example.com")
	w.link(bob.ID, "google", "g-bob")
	bobs := w.identities(pb)[0].ID

	for _, id := range []string{bobs, "no-such-identity", ""} {
		wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, pa, id, password, meta), domain.ErrNotFound)
	}
	if len(w.identities(pb)) != 1 || w.events("user.external.unlinked") != 0 {
		t.Fatal("Bob's identity was removed")
	}
}

func TestExternalLinkWhileProviderRemoved(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", false)
	w.configure(w.tenant.ID, "github", false)
	_, p := w.signedIn("ada@example.com")
	_, err := w.linkWith(p, googleAda)
	must(t, err)
	w.Clock.Advance(time.Minute)
	_, err = w.linkWith(p, githubAda)
	must(t, err)

	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "google", meta))
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "github", service.IdentityProviderInput{Enabled: ptr(false)}, meta)
	must(t, err)

	ids := w.identities(p)
	if len(ids) != 2 || ids[0].Provider != "google" || ids[1].Provider != "github" {
		t.Fatalf("identities %+v", ids)
	}
	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, ids[0].ID, password, meta))
	must(t, w.Svc.UnlinkExternalIdentity(ctx, p, ids[1].ID, password, meta))
	if len(w.identities(p)) != 0 {
		t.Fatal("the identities were not removed")
	}
	// A new link needs the provider configured.
	_, err = w.Svc.StartExternalLink(ctx, p, "google", socialCallback, password, meta)
	wantErr(t, err, domain.ErrProviderNotConfigured)
}

func TestExternalLinkOff(t *testing.T) {
	w := newWorld(t, nil)
	_, p := w.signedIn("ada@example.com")
	_, err := w.Svc.StartExternalLink(ctx, p, "google", socialCallback, "wrong password", meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.FinishExternalLink(ctx, p, "google", "chx_x", "c", meta)
	wantErr(t, err, domain.ErrNotFound)
	_, err = w.Svc.ListExternalIdentities(ctx, p)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.Svc.UnlinkExternalIdentity(ctx, p, "x", "wrong password", meta), domain.ErrNotFound)
	if stored, _ := w.Store.GetUser(ctx, w.tenant.ID, p.UserID); stored.FailedLogins != 0 {
		t.Fatal("an unavailable call checked the password")
	}
}

// Two unlinks that both listed the same two identities must not remove both
// of a password-less user's ways in.
func TestExternalUnlinkRace(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)
	tok, u, err := w.signInWith(w.app, googleAda)
	must(t, err)
	p := w.principal(tok)
	w.link(u.ID, "github", "12345")
	ids := w.identities(p)
	if len(ids) != 2 {
		t.Fatalf("identities %+v", ids)
	}

	// The first two lists wait for each other; later ones (the re-check) do not.
	var n atomic.Int32
	arrived := make(chan struct{})
	w.rec.afterList = func() {
		switch n.Add(1) {
		case 1:
			<-arrived
		case 2:
			close(arrived)
		}
	}
	errs := make(chan error, 2)
	for _, id := range []string{ids[0].ID, ids[1].ID} {
		go func() { errs <- w.Svc.UnlinkExternalIdentity(ctx, p, id, "", meta) }()
	}
	e1, e2 := <-errs, <-errs
	w.rec.afterList = nil
	if len(w.identities(p)) < 1 {
		t.Fatal("both unlinks went through: the user has no way to sign in")
	}
	if !errors.Is(e1, domain.ErrLastSignInMethod) && !errors.Is(e2, domain.ErrLastSignInMethod) {
		t.Fatalf("want one refusal, got %v and %v", e1, e2)
	}
}

// If the re-check cannot restore the identity, the delete stands, and the
// unlink is audited even though it returns the error.
func TestExternalUnlinkRestoreFails(t *testing.T) {
	w := newSocialSignInWorld(t)
	w.configure(w.tenant.ID, "google", true)
	w.configure(w.tenant.ID, "github", true)
	tok, u, err := w.signInWith(w.app, googleAda)
	must(t, err)
	p := w.principal(tok)
	w.link(u.ID, "github", "12345")
	ids := w.identities(p)
	if len(ids) != 2 {
		t.Fatalf("identities %+v", ids)
	}
	// After the first list, the other identity goes (as another unlink would),
	// so the re-check finds none left; the restore then fails.
	boom := errors.New("store down")
	w.rec.afterList = func() {
		w.rec.afterList = nil
		must(t, w.Store.DeleteExternalIdentity(ctx, u.TenantID, u.ID, ids[1].ID))
		w.rec.identityErr = boom
	}
	err = w.Svc.UnlinkExternalIdentity(ctx, p, ids[0].ID, "", meta)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if w.events("user.external.unlinked") != 1 {
		t.Fatal("the delete that stands was not audited")
	}
}
