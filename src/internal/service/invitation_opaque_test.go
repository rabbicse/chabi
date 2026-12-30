package service_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

func (w *opaqueWorld) inviteStart(app *domain.Application, in service.OPAQUEInvitationInput) (*service.OPAQUERegistration, error) {
	return w.Svc.OPAQUEInvitationStart(ctx, app, in, reg1, meta)
}

// inviteStarted is inviteStart, which must succeed.
func (w *opaqueWorld) inviteStarted(in service.OPAQUEInvitationInput) *service.OPAQUERegistration {
	w.t.Helper()
	r, err := w.inviteStart(w.app, in)
	must(w.t, err)
	return r
}

func (w *opaqueWorld) inviteFinish(app *domain.Application, token string, r *service.OPAQUERegistration) (*service.UserView, error) {
	return w.Svc.OPAQUEInvitationFinish(ctx, app, token, r.RegistrationID, upload(r), meta)
}

// wantUsedToken wants exactly the answer of a bad token.
func wantUsedToken(t *testing.T, what string, err error) {
	t.Helper()
	want := &domain.Error{Kind: domain.KindInvalid, Code: "invalid_verification_token", Message: "verification token is invalid or expired"}
	if !reflect.DeepEqual(err, error(want)) {
		t.Errorf("%s: got %#v", what, err)
	}
}

func TestOPAQUEInvitation(t *testing.T) {
	w := newOPAQUEWorld(t)
	tid := w.tenant.ID
	w.closeSignUp() // an invitation is the way in
	editor, viewer := w.role(tid, "editor", "doc:write"), w.role(tid, "viewer", "doc:read")
	staff := w.groupWith("staff", viewer)
	secret := w.field("secret", domain.UserFieldInteger, hidden)
	nick := w.field("nick", domain.UserFieldString, userEditable)
	old := w.field("old", domain.UserFieldString, userEditable)
	v, token := w.inviteToken(service.InvitationInput{Name: ptr("Grace"), RoleIDs: []string{editor.ID}, GroupIDs: []string{staff.ID},
		Fields: sent("secret", "7654321", "old", `"by admin"`)}, rootMeta)

	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Fields: sent("nick", `"Bo"`, "old", "null")})
	if r.RegistrationID == "" || r.ExpiresIn != 300 {
		t.Errorf("started %+v", r)
	}
	if w.userCount() != 0 || w.events("invitation.accepted") != 0 {
		t.Error("the start made something")
	}
	w.wantToken("after the start", token, v.ID)

	w.Clock.Advance(time.Minute)
	u, err := w.inviteFinish(w.app, token, r)
	must(t, err)
	now := w.Clock.Now()
	if u.TenantID != tid || u.Email != invitee || u.Name != "Grace" || u.Status != domain.StatusActive || u.EmailVerified ||
		!u.CreatedAt.Equal(now) || !u.UpdatedAt.Equal(now) {
		t.Errorf("accepted %+v", u.User)
	}
	wantValues(t, "the answer", u.Fields, map[string]string{"nick": `"Bo"`})
	w.wantStored("accepted", u.ID, map[string]string{secret.ID: "7654321", nick.ID: `"Bo"`})
	if raw, err := json.Marshal(u); err != nil || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), old.ID) {
		t.Errorf("the answer shows too much: %s, %v", raw, err)
	}
	if got := w.roleNamesOf(u.ID); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("direct roles %v", got)
	}
	if got := w.memberIDs(staff); !slices.Equal(got, []string{u.ID}) {
		t.Errorf("members %v", got)
	}
	if n := w.sessionsOf(u.ID); n != 0 {
		t.Errorf("accepting opened %d sessions", n)
	}
	inv := w.storedInvitation(v.ID)
	if inv.Status != domain.InvitationAccepted || inv.UserID != u.ID || inv.ClosedAt == nil || !inv.ClosedAt.Equal(now) {
		t.Errorf("the invitation %+v", inv)
	}
	rec := w.record(u.ID)
	if rec == nil || w.user(u.ID).PasswordHash != rec.PasswordHash() || !slices.Equal(w.pake.regIDs, []string{tid + ":" + u.ID}) {
		t.Fatalf("the record %+v for %v", rec, w.pake.regIDs)
	}
	w.wantEvent("invitation.accepted", v.ID, map[string]string{"user_id": u.ID, "email_verified": "false"})
	w.wantEvent("user.registered", u.ID, map[string]string{"client_id": w.app.ClientID, "flow": "invitation", "fields": "nick secret"})
	w.noProtocolInAudit(r.RegistrationID, string(r.Response), rec.ID, token, security.HashToken(token))
	must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta)) // the token was not mailed

	// The person signs in with what the client learnt here, and not with a password.
	tok, view, err := w.finish(w.start(invitee), clientProof(r))
	must(t, err)
	if view.ID != u.ID {
		t.Error("another user signed in")
	}
	w.wantTokenGrants("the invited user", tok, []string{"editor", "viewer"}, []string{"doc:read", "doc:write"})
	_, _, err = w.Svc.Login(ctx, w.app, invitee, password, meta)
	wantErr(t, err, domain.ErrInvalidCredentials)

	// A token that went out by mail verifies the address, and a name replaces the
	// one in the invitation, also an empty one.
	for email, name := range map[string]string{"a@example.com": " Rear Admiral ", "b@example.com": ""} {
		w.invite(service.InvitationInput{Email: email, Name: ptr("Grace")}, rootMeta)
		token, mails := w.lastToken("chi_"), len(w.Mail.Messages)
		u, err := w.inviteFinish(w.app, token, w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Name: &name}))
		must(t, err)
		if u.Name != strings.TrimSpace(name) || !u.EmailVerified || !w.user(u.ID).EmailVerified || len(w.Mail.Messages) != mails {
			t.Errorf("sent the name %q: %+v, %d mails", name, u.User, len(w.Mail.Messages)-mails)
		}
	}
}

// The trail marks an acceptance with OPAQUE that gives administrator rights, as it
// does one with a password.
func TestOPAQUEInvitationAdminAudited(t *testing.T) {
	w := newOPAQUEWorld(t)
	boss, editor := w.role(w.tenant.ID, "boss", domain.PermissionAdmin), w.role(w.tenant.ID, "editor")
	for email, role := range map[string]*domain.Role{"a@example.com": boss, "b@example.com": editor} {
		v, token := w.inviteToken(service.InvitationInput{Email: email, RoleIDs: []string{role.ID}}, rootMeta)
		u, err := w.inviteFinish(w.app, token, w.inviteStarted(service.OPAQUEInvitationInput{Token: token}))
		must(t, err)
		w.wantEvent("invitation.accepted", v.ID, marked(map[string]string{"user_id": u.ID, "email_verified": "false"}, role == boss))
	}
}

// What the person sends is checked at the start, and a refusal, or a bad OPAQUE
// message in either step, does not use the token up.
func TestOPAQUEInvitationChecks(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.field("badge", domain.UserFieldInteger, visible)
	w.field("phone", domain.UserFieldString, requiredField)
	v, token := w.inviteToken(service.InvitationInput{Fields: sent("badge", "42")}, rootMeta)
	start := func(name *string, fields raws) error {
		_, err := w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token, Name: name, Fields: fields})
		return err
	}
	phone := sent("phone", `"1"`)
	wantOnlyField(t, start(ptr("a\nb"), phone), "name")
	wantFieldError(t, start(nil, nil), "phone", "is required")
	wantFieldError(t, start(nil, sent("phone", `"1"`, "badge", "5")), "badge", "is not a field you can set")
	wantFieldError(t, start(nil, sent("phone", "5")), "phone", "must be a string of valid UTF-8")
	_, err := w.Svc.OPAQUEInvitationStart(ctx, w.app, service.OPAQUEInvitationInput{Token: token, Fields: phone}, []byte("garbage"), meta)
	wantErr(t, err, errBadInput)

	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Fields: phone})
	for _, bad := range [][]byte{nil, []byte("garbage"), []byte("rec:")} {
		_, err := w.Svc.OPAQUEInvitationFinish(ctx, w.app, token, r.RegistrationID, bad, meta)
		wantErr(t, err, errBadInput)
	}
	w.wantToken("after the refusals", token, v.ID)
	if n := w.userCount(); n != 0 {
		t.Fatalf("%d users after the refusals", n)
	}
	late := w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Fields: phone})
	w.Clock.Advance(service.OPAQUERegistrationTTL)
	_, err = w.inviteFinish(w.app, token, late)
	wantErr(t, err, errBadInput)
	_, err = w.inviteFinish(w.app, token, w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Fields: phone}))
	must(t, err)
}

// A token that is bad gets the one answer in both steps, whatever else is wrong.
func TestOPAQUEInvitationBadTokens(t *testing.T) {
	w := newOPAQUEWorld(t)
	_, foreign, _ := w.newTenant("globex")
	v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	for what, c := range map[string]struct {
		app   *domain.Application
		token string
	}{"random": {w.app, security.NewToken("chi_")}, "empty": {w.app, ""}, "another tenant's client": {foreign, token}} {
		_, err := w.Svc.OPAQUEInvitationStart(ctx, c.app, service.OPAQUEInvitationInput{Token: c.token, Name: ptr("a\nb"), Fields: sent("nope", "1")}, nil, meta)
		wantUsedToken(t, what+", start", err)
		_, err = w.inviteFinish(c.app, c.token, r)
		wantUsedToken(t, what+", finish", err)
		_, err = w.Svc.OPAQUEInvitationFinish(ctx, c.app, c.token, "x", nil, meta)
		wantUsedToken(t, what+", finish with garbage", err)
	}
	w.wantToken("after the bad ones", token, v.ID)
}

// Whatever ends the invitation between the steps ends the registration.
func TestOPAQUEInvitationRevokedBetween(t *testing.T) {
	for what, spoil := range map[string]func(w *opaqueWorld, id string, sender *domain.User, boss *domain.Role){
		"revoked": func(w *opaqueWorld, id string, _ *domain.User, _ *domain.Role) {
			must(w.t, w.Svc.RevokeInvitation(ctx, w.tenant.ID, id, rootMeta))
		},
		"replaced": func(w *opaqueWorld, _ string, _ *domain.User, _ *domain.Role) {
			w.invite(service.InvitationInput{}, rootMeta)
		},
		"resent": func(w *opaqueWorld, id string, _ *domain.User, _ *domain.Role) {
			_, _, err := w.Svc.ResendInvitation(ctx, w.tenant.ID, id, service.ResendInput{}, rootMeta)
			must(w.t, err)
		},
		"expired": func(w *opaqueWorld, _ string, _ *domain.User, _ *domain.Role) {
			w.Clock.Advance(2 * time.Minute) // the registration itself lasts longer
		},
		"sender no longer administrator": func(w *opaqueWorld, _ string, sender *domain.User, boss *domain.Role) {
			must(w.t, w.Svc.UnassignRole(ctx, w.tenant.ID, sender.ID, boss.ID, meta))
		},
	} {
		t.Run(what, func(t *testing.T) {
			w := newOPAQUEWorld(t)
			boss, sender := w.role(w.tenant.ID, "boss", domain.PermissionAdmin), w.register("sender@example.com")
			must(t, w.Svc.AssignRole(ctx, w.tenant.ID, sender.ID, boss.ID, meta))
			v, token := w.inviteToken(service.InvitationInput{RoleIDs: []string{boss.ID}, ExpiresIn: ptr(int64(3600))}, as(sender))
			w.Clock.Advance(59 * time.Minute)
			r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
			spoil(w, v.ID, sender, boss)
			_, err := w.inviteFinish(w.app, token, r)
			wantUsedToken(t, "finish", err)
			_, err = w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token})
			wantUsedToken(t, "start", err)
			if n := w.userCount(); n != 1 {
				t.Errorf("%d users, want the sender only", n)
			}
			want := 0
			if strings.HasPrefix(what, "sender") {
				want = 2
			}
			if n := w.events("invitation.refused"); n != want {
				t.Errorf("%d refusals audited, want %d", n, want)
			}
		})
	}
}

// A registration_id is finished only with the token that began it: the seal refuses
// that of another invitation, a reset or a switch, in both directions. For a
// sign-up the owners are made the same here, so that case proves that the kind
// decides too; it is compared in one place for all kinds.
func TestOPAQUEInvitationOwner(t *testing.T) {
	w := newOPAQUEWorld(t)
	v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	v2, token2 := w.inviteToken(service.InvitationInput{Email: "second@example.com"}, rootMeta)
	u := w.register("ada@example.com")
	p := w.principal(w.login(u.Email))
	resetToken := w.resetToken(u.Email)
	// An application whose ID is the owner of this token's registrations.
	collide := *w.app
	collide.ID = "invite:" + security.HashToken(token)

	invite := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	invite2 := w.inviteStarted(service.OPAQUEInvitationInput{Token: token2})
	signUp, err := w.Svc.OPAQUESignUpStart(ctx, &collide, service.OPAQUESignUpInput{Email: "eve@example.com", Name: "Eve"}, reg1, meta)
	must(t, err)
	reset := w.resetStart(resetToken)
	sw, err := w.Svc.OPAQUERegisterStart(ctx, p, reg1, meta)
	must(t, err)

	for name, r := range map[string]*service.OPAQUERegistration{"another token's": invite2, "a sign-up's": signUp, "a reset's": reset, "a switch's": sw} {
		if _, err := w.inviteFinish(w.app, token, r); !errors.Is(err, errBadInput) {
			t.Errorf("%s as an invitation's: got %v, want invalid_input", name, err)
		}
	}
	if _, err := w.inviteFinish(w.app, token2, invite); !errors.Is(err, errBadInput) {
		t.Errorf("finished with the other token: got %v", err)
	}
	for name, try := range map[string]func() error{
		"sign-up": func() error {
			_, err := w.Svc.OPAQUESignUpFinish(ctx, &collide, invite.RegistrationID, upload(invite), meta)
			return err
		},
		"reset": func() error {
			return w.Svc.OPAQUEResetFinish(ctx, resetToken, invite.RegistrationID, upload(invite), meta)
		},
		"switch": func() error {
			return w.Svc.OPAQUERegisterFinish(ctx, p, invite.RegistrationID, upload(invite), meta)
		},
	} {
		if err := try(); !errors.Is(err, errBadInput) {
			t.Errorf("an invitation's as a %s's: got %v, want invalid_input", name, err)
		}
	}
	if w.userCount() != 1 || w.record(u.ID) != nil {
		t.Error("a mixed-up registration made a user or a record")
	}
	w.wantToken("after the mix-ups", token, v.ID)
	w.wantToken("after the mix-ups", token2, v2.ID)
	_, err = w.inviteFinish(w.app, token, invite)
	must(t, err)
	_, err = w.inviteFinish(w.app, token2, invite2)
	must(t, err)
}

// Each start has its own user ID, so what a client learnt from one start is of
// no use against the account that another one made.
func TestOPAQUEInvitationNewUserIDPerStart(t *testing.T) {
	w := newOPAQUEWorld(t)
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	first, second := w.inviteStarted(service.OPAQUEInvitationInput{Token: token}), w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	ids := w.pake.regIDs
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("credential IDs %v", ids)
	}
	u, err := w.inviteFinish(w.app, token, second)
	must(t, err)
	if w.tenant.ID+":"+u.ID != ids[1] {
		t.Errorf("the user %s is not of the second start: %v", u.ID, ids)
	}
	_, err = w.inviteFinish(w.app, token, first)
	wantUsedToken(t, "the first start", err)
	if n := w.userCount(); n != 1 {
		t.Errorf("%d users", n)
	}
}

// A second finish with the same registration_id and token gets the answer of any
// used token, one after the other and all at once, also once the user is gone.
func TestOPAQUEInvitationWorksOnce(t *testing.T) {
	w := newOPAQUEWorld(t)
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	views, errs := make([]*service.UserView, 8), make([]error, 8)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-start
			views[i], errs[i] = w.inviteFinish(w.app, token, r)
		})
	}
	close(start)
	wg.Wait()
	var u *service.UserView
	for i, err := range errs {
		if err != nil {
			wantUsedToken(t, "a loser", err)
		} else if u != nil {
			t.Fatal("two finished")
		} else {
			u = views[i]
		}
	}
	if u == nil || w.userCount() != 1 || w.events("user.registered") != 1 || w.events("invitation.accepted") != 1 {
		t.Fatalf("finished %v, %d users", u, w.userCount())
	}
	rec := w.record(u.ID)
	_, err := w.inviteFinish(w.app, token, r)
	wantUsedToken(t, "again", err)
	if got := w.record(u.ID); !reflect.DeepEqual(got, rec) {
		t.Error("the replay changed the record")
	}
	must(t, w.Svc.DeleteUser(ctx, w.tenant.ID, u.ID, meta))
	_, err = w.inviteFinish(w.app, token, r)
	wantUsedToken(t, "after the user was deleted", err)
	if n := w.userCount(); n != 0 {
		t.Errorf("the replay made %d users", n)
	}
}

// The race that openInvitation cannot see: another acceptance uses the token up
// between the check and the store call of this one.
func TestOPAQUEInvitationUsedMeanwhile(t *testing.T) {
	st := &acceptStore{invitationStore: &invitationStore{failReadStore: failReadStore{Store: memory.New()}}}
	w := newOPAQUEWorldOn(t, st)
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	st.accept = func(a store.InvitationAcceptance) (store.InvitationOutcome, error) {
		st.accept = nil
		if a.OPAQUE == nil || a.OPAQUE.UserID != a.User.ID || a.User.PasswordHash != a.OPAQUE.PasswordHash() {
			t.Errorf("the record %+v is not the user's", a.OPAQUE)
		}
		_, err := w.inviteFinish(w.app, token, r)
		must(t, err)
		return st.Store.AcceptInvitation(ctx, a)
	}
	_, err := w.inviteFinish(w.app, token, r)
	wantUsedToken(t, "the slower one", err)
	if n := w.userCount(); n != 1 {
		t.Errorf("%d users", n)
	}
}

// An address that has got an account: both steps answer as accepting with a
// password does, after the same checks, and leave the account and the invitation.
func TestOPAQUEInvitationNeverChangesAnAccount(t *testing.T) {
	w := newOPAQUEWorld(t)
	v, token := w.inviteToken(service.InvitationInput{RoleIDs: []string{w.role(w.tenant.ID, "editor").ID}}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	owner := w.storedUser(w.register(invitee).ID)
	before, mails := w.storedInvitation(v.ID), len(w.Mail.Messages)
	_, want := w.accept(w.app, service.AcceptInput{Token: token})
	wantErr(t, want, domain.ErrEmailTaken)
	for range 2 {
		_, err := w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token})
		if !reflect.DeepEqual(err, want) {
			t.Errorf("start: got %v, want %v", err, want)
		}
		_, err = w.inviteFinish(w.app, token, r)
		if !reflect.DeepEqual(err, want) {
			t.Errorf("finish: got %v, want %v", err, want)
		}
	}
	_, err := w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token, Name: ptr("a\nb")})
	wantOnlyField(t, err, "name") // as with a password
	if got := w.storedUser(owner.ID); !reflect.DeepEqual(got, owner) || w.record(owner.ID) != nil || len(w.roleNamesOf(owner.ID)) != 0 || w.userCount() != 1 {
		t.Errorf("the account changed: %+v", got)
	}
	if !reflect.DeepEqual(w.storedInvitation(v.ID), before) {
		t.Error("the invitation changed")
	}
	w.wantToken("after email_taken", token, v.ID)
	if len(w.Mail.Messages) != mails || w.events("invitation.accepted") != 0 || w.events("user.registered") != 1 {
		t.Error("a refused acceptance was mailed or audited")
	}
}

// Between the steps an administrator changes the declarations: what the person
// may not set any more is dropped, a new requirement counts, and a value that
// the person cleared comes back if it is no longer theirs to clear.
func TestOPAQUEInvitationFieldsAtFinish(t *testing.T) {
	w := newOPAQUEWorld(t)
	tid := w.tenant.ID
	kept, gone := w.field("kept", domain.UserFieldString, userEditable), w.field("gone", domain.UserFieldString, userEditable)
	taken, cleared := w.field("taken", domain.UserFieldString, userEditable), w.field("cleared", domain.UserFieldString, userEditable)
	v, token := w.inviteToken(service.InvitationInput{Fields: sent("taken", `"admin's"`, "cleared", `"admin's too"`)}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token,
		Fields: sent("kept", `"<mine> & more"`, "gone", `"mine"`, "taken", `"mine"`, "cleared", "null")})

	must(t, w.Svc.DeleteUserField(ctx, tid, gone.ID, meta))
	for _, f := range []*domain.UserField{taken, cleared} {
		_, err := w.Svc.UpdateUserField(ctx, tid, f.ID, service.UserFieldInput{Edit: ptr(domain.UserFieldEditAdmin)}, meta)
		must(t, err)
	}
	late := w.field("late", domain.UserFieldString, requiredField)
	_, err := w.inviteFinish(w.app, token, r)
	wantFieldError(t, err, "late", "is required")
	w.wantToken("after the refusal", token, v.ID)
	must(t, w.Svc.DeleteUserField(ctx, tid, late.ID, meta))
	u, err := w.inviteFinish(w.app, token, r)
	must(t, err)
	w.wantStored("accepted", u.ID, map[string]string{kept.ID: `"<mine> & more"`, taken.ID: `"admin's"`, cleared.ID: `"admin's too"`})
}

func TestOPAQUEInvitationOff(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	for _, tok := range []string{token, "x"} { // the token is not looked at
		_, err := w.Svc.OPAQUEInvitationStart(ctx, w.app, service.OPAQUEInvitationInput{Token: tok}, reg1, meta)
		wantErr(t, err, domain.ErrNotFound)
		_, err = w.Svc.OPAQUEInvitationFinish(ctx, w.app, tok, "x", []byte("rec:x"), meta)
		wantErr(t, err, domain.ErrNotFound)
	}
	w.wantToken("while OPAQUE is off", token, v.ID)
	_, err := w.accept(w.app, service.AcceptInput{Token: token})
	must(t, err)
}

// A damaged value stops both steps, as it stops an acceptance with a password,
// and the token stays good.
func TestOPAQUEInvitationDamagedValue(t *testing.T) {
	w := newOPAQUEWorld(t)
	f := w.field("number", domain.UserFieldInteger, userEditable)
	now, token := w.Clock.Now(), security.NewToken("chi_")
	_, err := w.Store.CreateInvitation(ctx, &domain.Invitation{ID: "damaged", TenantID: w.tenant.ID, Email: invitee, TokenHash: security.HashToken(token),
		InvitedByType: "root", Fields: raws{f.ID: json.RawMessage("7654321.5")}, ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now})
	must(t, err)
	_, err = w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token})
	wantDamaged(t, "start", err, "damaged", f.ID, "7654321.5")
	// Replaced by the person at the start, who may not do that any more at the finish.
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Fields: sent("number", "5")})
	edit := func(who string) {
		_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, f.ID, service.UserFieldInput{Edit: &who}, meta)
		must(t, err)
	}
	edit(domain.UserFieldEditAdmin)
	_, err = w.inviteFinish(w.app, token, r)
	wantDamaged(t, "finish", err, "damaged", f.ID, "7654321.5")
	w.wantToken("after the errors", token, "damaged")
	edit(domain.UserFieldEditUser)
	_, err = w.inviteFinish(w.app, token, r)
	must(t, err)
}

// Neither step logs anything of the token, the person or the protocol.
func TestOPAQUEInvitationLogHasNoSecrets(t *testing.T) {
	const name, value = "Grace Hopper-Unusual", "a value nobody else has"
	lw, logs := newInvitationLogWorld(t, failingMail{}, func(o *service.Options) { o.OPAQUE, o.OPAQUEKey = &stubPake{}, opaqueKey })
	w := &opaqueWorld{world: lw}
	w.field("nick", domain.UserFieldString, userEditable)
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	logs.Reset()
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token, Name: ptr(name), Fields: sent("nick", quoted(value))})
	secrets := []string{invitee, name, "Hopper", value, "chi_", "chv_", security.HashToken(token), r.RegistrationID, string(r.Response), string(upload(r))}
	wantNoSecrets(t, "start", logs, secrets...)
	_, err := w.Svc.OPAQUEInvitationFinish(ctx, w.app, token, r.RegistrationID, []byte("garbage"), meta)
	wantErr(t, err, errBadInput)
	wantNoSecrets(t, "a refused finish", logs, secrets...)
	u, err := w.inviteFinish(w.app, token, r)
	must(t, err)
	if n := strings.Count(logs.String(), "email delivery failed"); n != 1 {
		t.Errorf("%d failed mails in the log", n)
	}
	wantNoSecrets(t, "finish", logs, append(secrets, w.record(u.ID).ID)...)
	_, err = w.inviteFinish(w.app, token, r)
	wantUsedToken(t, "again", err)
	wantNoSecrets(t, "a replay", logs, secrets...)
}

func TestOPAQUEInvitationChangedDuringTheFinish(t *testing.T) {
	st := &acceptStore{invitationStore: &invitationStore{failReadStore: failReadStore{Store: memory.New()}}}
	w := newOPAQUEWorldOn(t, st)
	changedMeanwhile(t, w.world, st, func(token string) func() error {
		r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
		return func() error {
			_, err := w.inviteFinish(w.app, token, r)
			return err
		}
	})
}

func TestOPAQUEInvitationAdministratorsValuesAreNotTold(t *testing.T) {
	w := newOPAQUEWorld(t)
	administratorsValuesAreNotTold(w.world, func(token string, fields raws) error {
		r, err := w.inviteStart(w.app, service.OPAQUEInvitationInput{Token: token, Fields: fields})
		if err == nil {
			_, err = w.inviteFinish(w.app, token, r)
			must(t, err)
		}
		return err
	})
}

// A finish that fails before the user is made uses nothing up: the same
// registration_id finishes afterwards. So it is not spent as that of a sign-up is:
// the token is what works once. Unlike at a sign-up, a taken address need not look
// like a new one, as only the holder of a good token gets either answer.
func TestOPAQUEInvitationFinishAgainAfterAFailure(t *testing.T) {
	st := &acceptStore{invitationStore: &invitationStore{failReadStore: failReadStore{Store: memory.New()}}}
	w := newOPAQUEWorldOn(t, st)
	v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	r := w.inviteStarted(service.OPAQUEInvitationInput{Token: token})
	for name, c := range map[string]struct{ store, want error }{
		"broken": {errRead, errRead}, "busy": {store.ErrInvitationBusy, domain.ErrInvitationInProgress}, "address taken": {domain.ErrConflict, domain.ErrEmailTaken},
	} {
		st.accept = func(store.InvitationAcceptance) (store.InvitationOutcome, error) {
			return store.InvitationOutcome{}, c.store
		}
		for range 2 {
			if _, err := w.inviteFinish(w.app, token, r); !errors.Is(err, c.want) {
				t.Errorf("%s: got %v, want %v", name, err, c.want)
			}
		}
	}
	st.accept, st.fail = nil, "ListUserFields"
	if _, err := w.inviteFinish(w.app, token, r); !errors.Is(err, errRead) {
		t.Errorf("fields not read: got %v", err)
	}
	st.fail = ""
	w.wantToken("after the failures", token, v.ID)
	w.Clock.Advance(time.Minute)
	u, err := w.inviteFinish(w.app, token, r)
	must(t, err)
	// The record is stored with the user, not after: no later updated_at tells of it,
	// neither in the answer nor in the store.
	if stored := w.user(u.ID); !u.UpdatedAt.Equal(u.CreatedAt) || !stored.UpdatedAt.Equal(u.UpdatedAt) || !u.CreatedAt.Equal(w.Clock.Now()) {
		t.Errorf("created %v, updated %v, stored %v", u.CreatedAt, u.UpdatedAt, stored.UpdatedAt)
	}
	_, err = w.inviteFinish(w.app, token, r)
	wantUsedToken(t, "after the success", err)
}
