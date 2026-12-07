package service_test

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// The events that end shared sign-ins: the spec table "What ends a shared
// sign-in", one row at a time, and the administrator's call.

const newPassword = "a new password 123"

func withMFAAndOPAQUE(o *service.Options) {
	withMFA(o)
	o.OPAQUE, o.OPAQUEKey = &stubPake{}, opaqueKey
}

// scene is ada with two shared sign-ins and sessions opened from them, an
// ordinary session, and bob with a shared sign-in of his own. caller is the
// session that makes a change; it was opened from ada's first shared sign-in.
type scene struct {
	w      *ssoWorld
	token1 string
	secret []byte // ada's MFA secret, if she uses MFA
	sso    map[string]*domain.SSOSession
	tok    map[string]*service.Tokens
}

// newScene builds the scene, with MFA on for ada if mfa is set.
func newScene(t *testing.T, mfa bool) *scene {
	w := newSSOWorldWith(t, withMFAAndOPAQUE)
	sc := &scene{w: w, sso: map[string]*domain.SSOSession{}, tok: map[string]*service.Tokens{}}
	if mfa {
		sc.secret = w.enrolMFA(w.user)
	}
	a := sc.signIn()
	sc.token1 = a.SSOToken
	sc.sso["x1"], sc.tok["s1"] = w.shared(a.SSOToken), w.redeem(a.Code)
	for _, name := range []string{"s2", "caller"} {
		b, err := w.use(sc.token1)
		must(t, err)
		sc.tok[name] = w.redeem(b.Code)
	}
	w.Clock.Advance(31 * time.Second) // a new MFA code
	c := sc.signIn()
	sc.sso["x2"], sc.tok["s3"] = w.shared(c.SSOToken), w.redeem(c.Code)
	w.Clock.Advance(31 * time.Second)
	sc.tok["normal"] = sc.ordinary()
	bob := w.register("bob@example.com")
	d := w.start(bob)
	sc.sso["bob"], sc.tok["bob"] = w.shared(d.SSOToken), w.redeem(d.Code)
	w.Clock.Advance(31 * time.Second)
	w.st.takeCalls()
	return sc
}

// signIn starts a new shared sign-in for ada.
func (sc *scene) signIn() *service.SSOAuthorization {
	if sc.secret != nil {
		return sc.w.signInWithMFA(sc.w.req(), "", sc.secret)
	}
	return sc.w.start(sc.w.user)
}

// ordinary opens a session for ada in the target app with no shared sign-in.
func (sc *scene) ordinary() *service.Tokens {
	w := sc.w
	tok, _, err := w.Svc.Login(ctx, w.target, w.user.Email, password, meta)
	if sc.secret != nil {
		tok, _, err = w.Svc.LoginMFA(ctx, w.target, challengeFrom(w.t, true, err), totp(sc.secret, w), meta)
	}
	must(w.t, err)
	if w.session(tok.SessionID).SSOSessionID != "" {
		w.t.Fatal("an ordinary session links to a shared sign-in")
	}
	return tok
}

// over reports whether x has ended or is gone (deleting the sign-in app
// deletes its shared sign-ins).
func (sc *scene) over(x *domain.SSOSession) bool {
	got, err := sc.w.Store.GetSSOSession(ctx, x.TenantID, x.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return true
	}
	must(sc.w.t, err)
	return got.EndedAt != nil
}

func (sc *scene) caller() *service.Principal { return sc.w.principal(sc.tok["caller"]) }

// check compares which shared sign-ins have ended and which sessions are
// revoked with the expected ones. A session that is kept must still work,
// unless keptWorks is false (the user or tenant can no longer sign in).
func (sc *scene) check(t *testing.T, ended, revoked []string, keptWorks bool) {
	t.Helper()
	w := sc.w
	var gotEnded, gotRevoked []string
	for name, x := range sc.sso {
		if sc.over(x) {
			gotEnded = append(gotEnded, name)
		}
	}
	for name, tok := range sc.tok {
		if w.revoked(tok.SessionID) {
			gotRevoked = append(gotRevoked, name)
			continue
		}
		if !keptWorks {
			continue
		}
		if _, err := w.Svc.Authenticate(ctx, tok.AccessToken); err != nil {
			t.Errorf("session %s is kept but does not work: %v", name, err)
		}
	}
	sort.Strings(gotEnded)
	sort.Strings(gotRevoked)
	sort.Strings(ended)
	sort.Strings(revoked)
	if strings.Join(gotEnded, ",") != strings.Join(ended, ",") {
		t.Errorf("ended %v, want %v", gotEnded, ended)
	}
	if strings.Join(gotRevoked, ",") != strings.Join(revoked, ",") {
		t.Errorf("revoked %v, want %v", gotRevoked, revoked)
	}
}

// ssoEnded returns the reasons of the sso.ended audit events about target.
func (w *ssoWorld) ssoEnded(target string) []string {
	w.t.Helper()
	list, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "sso.ended"}, store.Page{})
	must(w.t, err)
	var out []string
	for _, e := range list {
		if e.TargetID == target {
			out = append(out, e.Metadata["reason"])
		}
	}
	return out
}

var (
	allOfAda      = []string{"x1", "x2"}
	everySSO      = []string{"x1", "x2", "bob"}
	adaSSOOnly    = []string{"s1", "s2", "s3", "caller"}
	adaAllButCall = []string{"s1", "s2", "s3", "normal"}
	adaAll        = []string{"s1", "s2", "s3", "normal", "caller"}
	everySSOSess  = []string{"s1", "s2", "s3", "caller", "bob"}
)

// One test per row of the table. Rows that end shared sign-ins also say why,
// in an sso.ended audit event about the user (or the tenant, for settings).
func TestWhatEndsASharedSignIn(t *testing.T) {
	type row struct {
		mfa       bool
		run       func(sc *scene)
		ended     []string
		revoked   []string
		keptWorks bool
		// reason is the sso.ended reason about ada ("" for none).
		reason string
		// reopen: single sign-on can open a new session afterwards.
		reopen bool
	}
	rows := map[string]row{
		"shared logout": {run: func(sc *scene) { must(sc.w.t, sc.w.logout(sc.token1)) },
			ended: []string{"x1"}, revoked: []string{"s1", "s2", "caller"}, keptWorks: true, reason: "logout"},
		"password reset": {run: func(sc *scene) {
			w := sc.w
			must(w.t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
			must(w.t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), newPassword, meta))
		}, ended: allOfAda, revoked: adaAll, keptWorks: true, reason: "password_reset"},
		"password reset with OPAQUE": {run: func(sc *scene) {
			ow := &opaqueWorld{world: sc.w.world}
			token := ow.resetToken(sc.w.user.Email)
			r := ow.resetStart(token)
			must(sc.w.t, sc.w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
		}, ended: allOfAda, revoked: adaAll, keptWorks: true, reason: "password_reset"},
		"user disabled": {run: func(sc *scene) {
			_, err := sc.w.Svc.UpdateUser(ctx, sc.w.tenant.ID, sc.w.user.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(sc.w.t, err)
		}, ended: allOfAda, revoked: adaAll, keptWorks: true, reason: "user_disabled"},
		"password changed": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.ChangePassword(ctx, sc.caller(), password, newPassword, meta))
		}, ended: allOfAda, revoked: adaAllButCall, keptWorks: true, reason: "password_changed"},
		"password changed with OPAQUE": {run: func(sc *scene) {
			ow := &opaqueWorld{world: sc.w.world}
			must(sc.w.t, ow.switchTo(sc.caller()))
		}, ended: allOfAda, revoked: adaAllButCall, keptWorks: true, reason: "password_changed"},
		"MFA turned on": {run: func(sc *scene) {
			w, p := sc.w, sc.caller()
			setup, err := w.Svc.BeginTOTP(ctx, p, password, meta)
			must(w.t, err)
			_, err = w.Svc.ConfirmTOTP(ctx, p, totp(setupSecret(w.t, setup), w), meta)
			must(w.t, err)
		}, ended: allOfAda, revoked: adaAllButCall, keptWorks: true, reason: "mfa_enabled"},
		"MFA turned off by the user": {mfa: true, run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.DisableMFA(ctx, sc.caller(), password, totp(sc.secret, sc.w), meta))
		}, ended: allOfAda, revoked: []string{"s1", "s2", "s3"}, keptWorks: true, reason: "mfa_disabled"},
		"MFA turned off by an administrator": {mfa: true, run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.ResetUserMFA(ctx, sc.w.tenant.ID, sc.w.user.ID, meta))
		}, ended: allOfAda, revoked: adaSSOOnly, keptWorks: true, reason: "mfa_reset"},
		"ended by an administrator": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.EndUserSSO(ctx, sc.w.tenant.ID, sc.w.user.ID, meta))
		}, ended: allOfAda, revoked: adaSSOOnly, keptWorks: true, reason: "administrator"},
		"sign-in app changed": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.SetTenantSSOApplication(ctx, sc.w.tenant.ID, sc.w.app.ID, meta))
		}, ended: everySSO, revoked: everySSOSess, keptWorks: true},
		"sign-in app cleared": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.SetTenantSSOApplication(ctx, sc.w.tenant.ID, "", meta))
		}, ended: everySSO, revoked: everySSOSess, keptWorks: true},
		"sign-in app deleted": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.DeleteApplication(ctx, sc.w.tenant.ID, sc.w.signIn.ID, meta))
		}, ended: everySSO, revoked: everySSOSess, keptWorks: true},
		"sign-in app disabled": {run: func(sc *scene) {
			_, err := sc.w.Svc.UpdateApplication(ctx, sc.w.tenant.ID, sc.w.signIn.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(sc.w.t, err)
		}, ended: everySSO, revoked: everySSOSess, keptWorks: true},
		"tenant suspended": {run: func(sc *scene) {
			_, err := sc.w.Svc.UpdateTenant(ctx, sc.w.tenant.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, meta)
			must(sc.w.t, err)
		}, ended: everySSO, revoked: everySSOSess},
		"normal logout": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.Logout(ctx, sc.w.target, sc.tok["s1"].RefreshToken, meta))
		}, revoked: []string{"s1"}, keptWorks: true, reopen: true},
		"one session ended by an administrator": {run: func(sc *scene) {
			must(sc.w.t, sc.w.Svc.RevokeSession(ctx, sc.w.tenant.ID, "", sc.tok["s1"].SessionID, meta))
		}, revoked: []string{"s1"}, keptWorks: true, reopen: true},
		"refresh token used twice": {run: func(sc *scene) {
			w, old := sc.w, sc.tok["s1"].RefreshToken
			_, err := w.Svc.Refresh(ctx, w.target, old, meta)
			must(w.t, err)
			_, err = w.Svc.Refresh(ctx, w.target, old, meta)
			wantSSOCode(w.t, err, "refresh_token_reused")
		}, revoked: []string{"s1"}, keptWorks: true, reopen: true},
		"code used twice": {run: func(sc *scene) {
			w := sc.w
			a, err := w.use(sc.token1)
			must(w.t, err)
			sc.tok["s4"] = w.redeem(a.Code)
			_, err = w.exchange(a.Code)
			wantErr(w.t, err, domain.ErrInvalidGrant)
		}, revoked: []string{"s4"}, keptWorks: true, reopen: true},
	}
	for name, r := range rows {
		t.Run(name, func(t *testing.T) {
			sc := newScene(t, r.mfa)
			w := sc.w
			before := len(w.ssoEnded(w.user.ID))
			r.run(sc)
			sc.check(t, r.ended, r.revoked, r.keptWorks)
			if r.reason != "" {
				reasons := w.ssoEnded(w.user.ID)
				if len(reasons) == before || reasons[0] != r.reason {
					t.Errorf("sso.ended reasons about the user %v, want %s first", reasons, r.reason)
				}
			}
			if sc.over(sc.sso["x1"]) {
				if a, err := w.use(sc.token1); err == nil || a != nil {
					t.Error("an ended shared sign-in opened a session")
				}
			}
			if r.reopen {
				a, err := w.use(sc.token1)
				must(t, err)
				if tok := w.redeem(a.Code); w.session(tok.SessionID).SSOSessionID != sc.sso["x1"].ID {
					t.Error("the new session is not opened from the shared sign-in")
				}
			}
			if w.auditMentions(sc.token1) {
				t.Error("an audit event holds the sso_token")
			}
		})
	}
}

// The session making a change keeps working because it is detached from its
// shared sign-in first; it is then an ordinary session.
func TestTheCallerIsDetachedFirst(t *testing.T) {
	sc := newScene(t, false)
	w := sc.w
	must(t, w.Svc.ChangePassword(ctx, sc.caller(), password, newPassword, meta))
	if calls := w.st.takeCalls(); !strings.HasPrefix(calls, "detach,end-some,revoke-some") {
		t.Fatalf("calls %q, want the detach before the end", calls)
	}
	s := w.session(sc.tok["caller"].SessionID)
	if s.SSOSessionID != "" || s.RevokedAt != nil {
		t.Fatalf("the caller's session %+v was not kept as an ordinary session", s)
	}
	if !w.stillOpen(sc.tok["caller"]) {
		t.Fatal("the caller's session cannot refresh")
	}
	// A shared logout of its old shared sign-in no longer reaches it.
	must(t, w.logout(sc.token1))
	if w.revoked(s.ID) {
		t.Fatal("a shared logout ended the detached session")
	}
}

// If the caller's shared sign-in ends at any point around the detach, the
// change is still made, and the caller's session does not survive it.
func TestTheCallerIsNotKeptIfItsSharedSignInEnded(t *testing.T) {
	changes := map[string]func(sc *scene, p *service.Principal) error{
		"password changed": func(sc *scene, p *service.Principal) error {
			return sc.w.Svc.ChangePassword(ctx, p, password, newPassword, meta)
		},
		"MFA turned on": func(sc *scene, p *service.Principal) error {
			setup, err := sc.w.Svc.BeginTOTP(ctx, p, password, meta)
			must(sc.w.t, err)
			_, err = sc.w.Svc.ConfirmTOTP(ctx, p, totp(setupSecret(sc.w.t, setup), sc.w), meta)
			return err
		},
		"MFA turned off": func(sc *scene, p *service.Principal) error {
			return sc.w.Svc.DisableMFA(ctx, p, password, totp(sc.secret, sc.w), meta)
		},
	}
	for name, change := range changes {
		for _, step := range []string{beforeCheck, beforeDetach, afterDetach} {
			t.Run(name+"/"+step, func(t *testing.T) {
				sc := newScene(t, name == "MFA turned off")
				w := sc.w
				p := sc.caller()
				w.st.at(step, func() { must(t, w.logout(sc.token1)) })
				must(t, change(sc, p))
				if step == beforeCheck && strings.Contains(w.st.takeCalls(), "detach") {
					t.Error("a session whose shared sign-in had ended was detached")
				}
				if !w.revoked(sc.tok["caller"].SessionID) {
					t.Fatal("the caller's session survived the end of its shared sign-in")
				}
				if _, err := w.Svc.Authenticate(ctx, sc.tok["caller"].AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
					t.Fatalf("the caller's token still works: %v", err)
				}
				if !w.ended(sc.sso["x2"]) {
					t.Fatal("the user's other shared sign-in did not end")
				}
			})
		}
	}
}

// A session that was revoked while the change ran is not brought back.
func TestTheCallerRevokedMeanwhileStaysRevoked(t *testing.T) {
	sc := newScene(t, false)
	w := sc.w
	w.st.at(beforeDetach, func() {
		must(t, w.Svc.RevokeSession(ctx, w.tenant.ID, "", sc.tok["caller"].SessionID, meta))
	})
	must(t, w.Svc.ChangePassword(ctx, sc.caller(), password, newPassword, meta))
	if !w.revoked(sc.tok["caller"].SessionID) || w.stillOpen(sc.tok["caller"]) {
		t.Fatal("a revoked session was kept")
	}
}

// A failure to end the shared sign-ins is reported and audited, and the
// change still ends the other sessions.
func TestSecurityChangeReportsAFailedEnd(t *testing.T) {
	cases := map[string]func(sc *scene) error{
		"password changed": func(sc *scene) error {
			return sc.w.Svc.ChangePassword(ctx, sc.caller(), password, newPassword, meta)
		},
		"password reset": func(sc *scene) error {
			must(sc.w.t, sc.w.Svc.ForgotPassword(ctx, sc.w.app, sc.w.user.Email, meta))
			return sc.w.Svc.ResetPassword(ctx, sc.w.lastToken("chp_"), newPassword, meta)
		},
		"user disabled": func(sc *scene) error {
			_, err := sc.w.Svc.UpdateUser(ctx, sc.w.tenant.ID, sc.w.user.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			return err
		},
		"ended by an administrator": func(sc *scene) error {
			return sc.w.Svc.EndUserSSO(ctx, sc.w.tenant.ID, sc.w.user.ID, meta)
		},
		"MFA turned off by an administrator": func(sc *scene) error {
			return sc.w.Svc.ResetUserMFA(ctx, sc.w.tenant.ID, sc.w.user.ID, meta)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			sc := newScene(t, name == "MFA turned off by an administrator")
			w := sc.w
			w.st.failEnd = true
			if err := change(sc); err == nil {
				t.Fatal("a failed end was not reported")
			}
			if w.ended(sc.sso["x1"]) {
				t.Fatal("a shared sign-in ended although the end failed")
			}
			list, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "sso.ended"}, store.Page{})
			must(t, err)
			if len(list) == 0 || list[0].Metadata["incomplete"] != "true" || list[0].TargetID != w.user.ID {
				t.Fatalf("the failure was not audited: %+v", list)
			}
			// Trying again finishes it.
			w.st.failEnd = false
			if name == "user disabled" || name == "ended by an administrator" {
				must(t, change(sc))
				if !w.ended(sc.sso["x1"]) || !w.ended(sc.sso["x2"]) {
					t.Fatal("trying again did not end the shared sign-ins")
				}
			}
		})
	}
}

// EndUserSSO works only on a user of the tenant.
func TestEndUserSSO(t *testing.T) {
	sc := newScene(t, false)
	w := sc.w
	other, _, _ := w.newTenant("other")
	wantErr(t, w.Svc.EndUserSSO(ctx, other.ID, w.user.ID, meta), domain.ErrNotFound)
	wantErr(t, w.Svc.EndUserSSO(ctx, w.tenant.ID, "nobody", meta), domain.ErrNotFound)
	wantErr(t, w.Svc.EndUserSSO(ctx, w.tenant.ID, "", meta), domain.ErrNotFound)
	sc.check(t, nil, nil, true)
	must(t, w.Svc.EndUserSSO(ctx, w.tenant.ID, w.user.ID, meta))
	if calls := w.st.takeCalls(); calls != "end-some,revoke-some" {
		t.Fatalf("calls %q, want the end before the revoke", calls)
	}
	sc.check(t, allOfAda, adaSSOOnly, true)
	_, err := w.use(sc.token1)
	wantSSOCode(t, err, "login_required")
	// Again: nothing left to end, still fine.
	must(t, w.Svc.EndUserSSO(ctx, w.tenant.ID, w.user.ID, meta))
}

// Session lists say which sessions came from a shared sign-in, and never show
// which one in JSON.
func TestSessionListShowsSharedSignIns(t *testing.T) {
	sc := newScene(t, false)
	w := sc.w
	list, _, err := w.Svc.ListSessions(ctx, w.tenant.ID, w.user.ID, true, service.PageRequest{Limit: 100})
	must(t, err)
	got := map[string]bool{}
	for _, s := range list {
		got[s.ID] = s.FromSharedSignIn()
		raw, err := json.Marshal(s)
		must(t, err)
		for _, x := range sc.sso {
			if strings.Contains(string(raw), x.ID) {
				t.Fatalf("a listed session shows its shared sign-in: %s", raw)
			}
		}
		var keys map[string]any
		must(t, json.Unmarshal(raw, &keys))
		for k := range keys {
			// from_shared_sign_in is the one field added for it.
			if k != "from_shared_sign_in" && (strings.Contains(k, "sso") || strings.Contains(k, "shared") || k == "auth_time") {
				t.Fatalf("the JSON of a session changed: %s", raw)
			}
		}
	}
	for name, tok := range sc.tok {
		if name == "bob" {
			continue
		}
		if want := name != "normal"; got[tok.SessionID] != want {
			t.Errorf("session %s: from a shared sign-in %v, want %v", name, got[tok.SessionID], want)
		}
	}
}

// A security change that runs at any step of a sign-in through the sign-in
// app (using the shared sign-in, starting one or signing in again) leaves no
// shared sign-in of the user and no session opened from one working, and any
// code returned cannot be exchanged.
func TestSecurityChangeDuringSSO(t *testing.T) {
	type change struct {
		mfa     bool
		prepare func(w *ssoWorld, secret []byte) func()
	}
	changes := map[string]change{
		"password changed": {prepare: func(w *ssoWorld, secret []byte) func() {
			p := w.principal(w.plainLogin(secret))
			return func() { must(w.t, w.Svc.ChangePassword(ctx, p, password, newPassword, meta)) }
		}},
		"password reset": {prepare: func(w *ssoWorld, secret []byte) func() {
			must(w.t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
			token := w.lastToken("chp_")
			return func() { must(w.t, w.Svc.ResetPassword(ctx, token, newPassword, meta)) }
		}},
		"user disabled": {prepare: func(w *ssoWorld, secret []byte) func() {
			return func() {
				_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, w.user.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
				must(w.t, err)
			}
		}},
		"MFA turned on": {prepare: func(w *ssoWorld, secret []byte) func() {
			p := w.principal(w.plainLogin(secret))
			setup, err := w.Svc.BeginTOTP(ctx, p, password, meta)
			must(w.t, err)
			return func() {
				_, err := w.Svc.ConfirmTOTP(ctx, p, totp(setupSecret(w.t, setup), w), meta)
				must(w.t, err)
			}
		}},
		"MFA turned off": {mfa: true, prepare: func(w *ssoWorld, secret []byte) func() {
			p := w.principal(w.plainLogin(secret))
			return func() {
				w.Clock.Advance(31 * time.Second) // a code not used yet
				must(w.t, w.Svc.DisableMFA(ctx, p, password, totp(secret, w), meta))
			}
		}},
		"MFA reset by an administrator": {mfa: true, prepare: func(w *ssoWorld, secret []byte) func() {
			return func() { must(w.t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta)) }
		}},
		"ended by an administrator": {prepare: func(w *ssoWorld, secret []byte) func() {
			return func() { must(w.t, w.Svc.EndUserSSO(ctx, w.tenant.ID, w.user.ID, meta)) }
		}},
	}
	paths := map[string][]string{
		"use":     {afterTouch, beforeCreateSession, afterCreateSession, beforeCode},
		"sign-in": {beforeCreateSSO, afterCreateSSO, afterCreateSession, beforeCode},
		"again":   {beforeRenew, afterRenew, afterCreateSession, beforeCode},
	}
	for name, c := range changes {
		for path, steps := range paths {
			for _, step := range steps {
				t.Run(name+"/"+path+"/"+step, func(t *testing.T) {
					w := newSSOWorldWith(t, withMFA)
					var secret []byte
					if c.mfa {
						secret = w.enrolMFA(w.user)
					}
					sc := &scene{w: w, secret: secret}
					first := sc.signIn()
					w.redeem(first.Code)
					w.Clock.Advance(31 * time.Second)
					run := c.prepare(w, secret)
					w.Clock.Advance(31 * time.Second)
					w.st.at(step, run)
					var a *service.SSOAuthorization
					var err error
					switch path {
					case "use":
						a, err = w.use(first.SSOToken)
					case "sign-in", "again":
						old := ""
						if path == "again" {
							old = first.SSOToken
						}
						if secret != nil {
							_, err = w.sso(w.req(), creds(w.user))
							mfaToken := challengeFrom(t, true, err)
							a, err = w.sso(w.req(), service.SSOInput{SSOToken: old,
								SignIn: service.SignInInput{MFAToken: mfaToken, MFACode: totp(secret, w)}})
						} else {
							a, err = w.sso(w.req(), again(w.user, old))
						}
					}
					if name == "ended by an administrator" && path == "sign-in" && step == beforeCreateSSO {
						// The end ran before the new shared sign-in existed,
						// and changed nothing that the password sign-in
						// relies on: the new one is a new sign-in.
						must(t, err)
						if !w.ended(w.shared(first.SSOToken)) {
							t.Fatal("the old shared sign-in did not end")
						}
						return
					}
					if err == nil {
						if _, xerr := w.exchange(a.Code); !errors.Is(xerr, domain.ErrInvalidGrant) {
							t.Fatalf("the code of a sign-in that raced the change was exchanged: %v", xerr)
						}
					}
					w.st.mu.Lock()
					left := len(w.st.hooks)
					w.st.mu.Unlock()
					if left != 0 {
						t.Fatal("the change did not run")
					}
					w.wantNoLiveSSO()
					if _, err := w.use(first.SSOToken); err == nil {
						t.Fatal("the old shared sign-in still works")
					}
				})
			}
		}
	}
}

// plainLogin opens an ordinary session in the first app, with the MFA code if
// secret is set.
func (w *ssoWorld) plainLogin(secret []byte) *service.Tokens {
	w.t.Helper()
	tok, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	if secret != nil {
		tok, _, err = w.Svc.LoginMFA(ctx, w.app, challengeFrom(w.t, true, err), totp(secret, w), meta)
	}
	must(w.t, err)
	return tok
}

// If the caller's session cannot be detached because something else changed
// it in the meantime (here, another change detached it), it is not kept: the
// conservative answer when the session is not in the state that was checked.
func TestTheCallerChangedMeanwhileIsNotKept(t *testing.T) {
	sc := newScene(t, false)
	w := sc.w
	s := w.session(sc.tok["caller"].SessionID)
	w.st.at(beforeDetach, func() {
		must(t, w.Store.DetachSession(ctx, w.tenant.ID, w.user.ID, s.ID, s.SSOSessionID, w.Clock.Now()))
	})
	must(t, w.Svc.ChangePassword(ctx, sc.caller(), password, newPassword, meta))
	if !w.revoked(s.ID) {
		t.Fatal("a session that could not be detached was kept")
	}
}
