package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/rabbicse/chabi/src/internal/testutil"
)

func (w *world) inspect(app *domain.Application, token string) (*service.InvitationInfo, error) {
	return w.Svc.InspectInvitation(ctx, app, token, meta)
}

// inviteToken invites without mail and returns the token too.
func (w *world) inviteToken(in service.InvitationInput, m service.Meta) (*service.InvitationView, string) {
	w.t.Helper()
	in.SendEmail = ptr(false)
	return w.invite(in, m)
}

func TestInspectInvitation(t *testing.T) {
	w := newWorld(t, nil)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Name: ptr("Acme Ltd")}, meta)
	must(t, err)
	w.closeSignUp()
	w.field("badge", domain.UserFieldInteger, visible)
	v, token := w.inviteToken(service.InvitationInput{Name: ptr("Grace"), Fields: sent("badge", "42"),
		RoleIDs: []string{w.role(w.tenant.ID, "editor").ID}}, rootMeta)
	stored, events := w.storedInvitation(v.ID), len(w.trail(w.tenant.ID))
	for range 2 { // it does not use the token up
		got, err := w.inspect(w.app, token)
		must(t, err)
		// The whole struct: no role, group, field or sender can be in it.
		if want := (service.InvitationInfo{TenantName: "Acme Ltd", Email: invitee, Name: "Grace", ExpiresAt: v.ExpiresAt}); *got != want {
			t.Errorf("got %+v, want %+v", *got, want)
		}
	}
	if !reflect.DeepEqual(w.storedInvitation(v.ID), stored) || len(w.trail(w.tenant.ID)) != events {
		t.Error("inspecting changed the invitation or was audited")
	}
	w.wantToken("inspected", token, v.ID)
}

const nextPassword = "a second good passphrase"

func (w *world) accept(app *domain.Application, in service.AcceptInput) (*service.UserView, error) {
	if in.Password == "" {
		in.Password = password
	}
	return w.Svc.AcceptInvitation(ctx, app, in, meta)
}

// wantBadToken wants exactly the answer that every bad token gets, from inspect
// and from accept, whatever else is wrong with the request.
func (w *world) wantBadToken(what string, app *domain.Application, token string) {
	w.t.Helper()
	users := w.userCount()
	_, err := w.inspect(app, token)
	errs := map[string]error{"inspect": err}
	for name, in := range map[string]service.AcceptInput{
		"accept": {}, "accept with a short password": {Password: "x"}, "accept with a bad name": {Name: ptr("a\nb")},
		"accept with an unknown field": {Fields: sent("nope", "1")},
	} {
		in.Token = token
		_, errs[name] = w.accept(app, in)
	}
	want := &domain.Error{Kind: domain.KindInvalid, Code: "invalid_verification_token", Message: "verification token is invalid or expired"}
	for name, err := range errs {
		if !reflect.DeepEqual(err, error(want)) {
			w.t.Errorf("%s, %s: got %#v", what, name, err)
		}
	}
	if n := w.userCount(); n != users {
		w.t.Errorf("%s: %d users, want %d", what, n, users)
	}
}

func (w *world) roleNamesOf(userID string) []string {
	w.t.Helper()
	roles, err := w.Svc.ListUserRoles(ctx, w.tenant.ID, userID)
	must(w.t, err)
	var names []string
	for _, r := range roles {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	return names
}

func TestAcceptInvitation(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	w.closeSignUp() // an invitation is the way in
	editor, viewer := w.role(tid, "editor", "doc:write"), w.role(tid, "viewer", "doc:read")
	staff := w.groupWith("staff", viewer)
	_, token := w.inviteToken(service.InvitationInput{Name: ptr("Grace"), RoleIDs: []string{editor.ID}, GroupIDs: []string{staff.ID}}, rootMeta)
	w.Clock.Advance(time.Hour)
	u, err := w.accept(w.app, service.AcceptInput{Token: token})
	must(t, err)
	now := w.Clock.Now()
	if u.TenantID != tid || u.Email != invitee || u.Name != "Grace" || u.Status != domain.StatusActive || !u.CreatedAt.Equal(now) || u.LastLoginAt != nil {
		t.Errorf("accepted %+v", u.User)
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
	inv := w.storedInvitation(w.invitationIDs(tid, domain.InvitationAccepted)[0])
	if inv.UserID != u.ID || inv.ClosedAt == nil || !inv.ClosedAt.Equal(now) {
		t.Errorf("the invitation %+v", inv)
	}
	tok, view, err := w.Svc.Login(ctx, w.app, invitee, password, meta)
	must(t, err)
	if view.ID != u.ID {
		t.Error("another user signed in")
	}
	w.wantTokenGrants("the invited user", tok, []string{"editor", "viewer"}, []string{"doc:read", "doc:write"})

	for name, want := range map[string]string{" Rear Admiral Hopper ": "Rear Admiral Hopper", "": ""} {
		email := fmt.Sprintf("n%d@example.com", len(name))
		_, token := w.inviteToken(service.InvitationInput{Email: email, Name: ptr("Grace")}, rootMeta)
		u, err := w.accept(w.app, service.AcceptInput{Token: token, Name: &name})
		must(t, err)
		if u.Name != want {
			t.Errorf("sent the name %q, got %q", name, u.Name)
		}
	}
}

func TestInvitationWorksOnce(t *testing.T) {
	w := newWorld(t, nil)
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-start
			_, errs[i] = w.accept(w.app, service.AcceptInput{Token: token})
		})
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, domain.ErrInvalidVerification) {
			t.Errorf("a loser got %v", err)
		}
	}
	if won != 1 || w.userCount() != 1 {
		t.Errorf("%d accepted, %d users", won, w.userCount())
	}
	w.wantBadToken("used", w.app, token)
}

func TestInvitationBadTokensLookTheSame(t *testing.T) {
	for what, spoil := range map[string]func(w *world, id, token string) (*domain.Application, string){
		"random": func(w *world, _, _ string) (*domain.Application, string) { return w.app, security.NewToken("chi_") },
		"empty":  func(w *world, _, _ string) (*domain.Application, string) { return w.app, "" },
		"the hash": func(w *world, _, token string) (*domain.Application, string) {
			return w.app, security.HashToken(token)
		},
		"used": func(w *world, _, token string) (*domain.Application, string) {
			_, err := w.accept(w.app, service.AcceptInput{Token: token})
			must(w.t, err)
			return w.app, token
		},
		"expired": func(w *world, _, token string) (*domain.Application, string) {
			w.Clock.Advance(7 * 24 * time.Hour)
			return w.app, token
		},
		"revoked": func(w *world, id, token string) (*domain.Application, string) {
			must(w.t, w.Svc.RevokeInvitation(ctx, w.tenant.ID, id, rootMeta))
			return w.app, token
		},
		"replaced": func(w *world, _, token string) (*domain.Application, string) {
			w.invite(service.InvitationInput{}, rootMeta)
			return w.app, token
		},
		"resent": func(w *world, id, token string) (*domain.Application, string) {
			_, _, err := w.Svc.ResendInvitation(ctx, w.tenant.ID, id, service.ResendInput{}, rootMeta)
			must(w.t, err)
			return w.app, token
		},
		"another tenant's client": func(w *world, _, token string) (*domain.Application, string) {
			_, app, _ := w.newTenant("globex")
			return app, token
		},
		"former administrator": func(w *world, id, _ string) (*domain.Application, string) {
			boss, sender := w.role(w.tenant.ID, "boss", domain.PermissionAdmin), w.register("sender@example.com")
			_, token := w.inviteToken(service.InvitationInput{Email: "other@example.com", RoleIDs: []string{boss.ID}}, as(sender))
			return w.app, token
		},
	} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t, nil)
			v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
			app, bad := spoil(w, v.ID, token)
			w.wantBadToken(what, app, bad)
		})
	}
}

func TestInvitationFromFormerAdmin(t *testing.T) {
	// The sender is an administrator through a role of their own and, in another
	// case, only through a group. The invitation gives chabi:admin by a role or
	// by a group.
	type scene struct {
		*world
		boss, plain    *domain.Role
		bosses, others *domain.Group
		sender         *domain.User
	}
	direct := func(s *scene) { must(s.t, s.Svc.AssignRole(ctx, s.tenant.ID, s.sender.ID, s.boss.ID, meta)) }
	grouped := func(s *scene) { s.join(s.sender, s.bosses) }
	byRole := func(s *scene) service.InvitationInput { return service.InvitationInput{RoleIDs: []string{s.boss.ID}} }
	byGroup := func(s *scene) service.InvitationInput {
		return service.InvitationInput{GroupIDs: []string{s.others.ID}}
	}
	plain := func(s *scene) service.InvitationInput { return service.InvitationInput{RoleIDs: []string{s.plain.ID}} }
	loseRole := func(s *scene) { must(s.t, s.Svc.UnassignRole(ctx, s.tenant.ID, s.sender.ID, s.boss.ID, meta)) }
	for what, c := range map[string]struct {
		first func(*scene)
		in    func(*scene) service.InvitationInput
		root  bool
		then  func(*scene)
		ok    bool
	}{
		"lost a direct role":          {direct, byRole, false, loseRole, false},
		"lost it, the group gives it": {direct, byGroup, false, loseRole, false},
		"left the group":              {grouped, byRole, false, func(s *scene) { s.leave(s.sender, s.bosses) }, false},
		"the group lost its role":     {grouped, byRole, false, func(s *scene) { must(s.t, s.Svc.UnassignGroupRole(ctx, s.tenant.ID, s.bosses.ID, s.boss.ID, meta)) }, false},
		"disabled": {direct, byRole, false, func(s *scene) {
			_, err := s.Svc.UpdateUser(ctx, s.tenant.ID, s.sender.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(s.t, err)
		}, false},
		"deleted": {direct, byRole, false, func(s *scene) { must(s.t, s.Svc.DeleteUser(ctx, s.tenant.ID, s.sender.ID, meta)) }, false},
		"a role gained the right afterwards": {nil, plain, false, func(s *scene) {
			_, err := s.Svc.SetRolePermissions(ctx, s.tenant.ID, s.plain.ID, []string{domain.PermissionAdmin}, meta)
			must(s.t, err)
		}, false},
		"a group gained the right afterwards": {nil, func(s *scene) service.InvitationInput {
			return service.InvitationInput{GroupIDs: []string{s.group(s.tenant.ID, "late").ID}}
		}, false, func(s *scene) {
			must(s.t, s.Svc.AssignGroupRole(ctx, s.tenant.ID, s.storedInvitation(s.invitationIDs(s.tenant.ID, "")[0]).GroupIDs[0], s.boss.ID, meta))
		}, false},

		"still an administrator":                {direct, byRole, false, nil, true},
		"an administrator only through a group": {grouped, byGroup, false, nil, true},
		"the root key":                          {nil, byRole, true, nil, true},
		"an ordinary invitation":                {direct, plain, false, loseRole, true},
		"an ordinary one from a deleted sender": {direct, plain, false, func(s *scene) { must(s.t, s.Svc.DeleteUser(ctx, s.tenant.ID, s.sender.ID, meta)) }, true},
	} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t, nil)
			s := &scene{world: w, boss: w.role(w.tenant.ID, "boss", domain.PermissionAdmin), plain: w.role(w.tenant.ID, "plain", "doc:read"),
				sender: w.register("sender@example.com")}
			s.bosses, s.others = w.groupWith("bosses", s.boss), w.groupWith("others", s.boss)
			if c.first != nil {
				c.first(s)
			}
			m := as(s.sender)
			if c.root {
				m = rootMeta
			}
			v, token := w.inviteToken(c.in(s), m)
			if c.then != nil {
				c.then(s)
			}
			if !c.ok {
				w.wantBadToken(what, w.app, token)
				w.wantInvitationStatus(what, v.ID, domain.InvitationPending)
				for _, e := range w.auditEvents(w.tenant.ID, "invitation.refused") {
					if e.TargetID != v.ID || !reflect.DeepEqual(e.Metadata, map[string]string{"reason": "sender_not_admin"}) {
						t.Errorf("audited %+v", e)
					}
				}
				if n := w.events("invitation.refused"); n != 5 { // the calls of wantBadToken
					t.Errorf("%d refusals audited, want 5", n)
				}
				return
			}
			_, err := w.inspect(w.app, token)
			must(t, err)
			_, err = w.accept(w.app, service.AcceptInput{Token: token})
			must(t, err)
			if n := w.events("invitation.refused"); n != 0 {
				t.Errorf("%d refusals audited", n)
			}
		})
	}
}

func TestInvitationNeverChangesAnAccount(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.inviteToken(service.InvitationInput{Name: ptr("Grace"), RoleIDs: []string{w.role(w.tenant.ID, "editor").ID}}, rootMeta)
	w.register(invitee)
	owner, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, invitee)
	must(t, err)
	mails := len(w.Mail.Messages)
	_, err = w.accept(w.app, service.AcceptInput{Token: token, Password: nextPassword})
	wantErr(t, err, domain.ErrEmailTaken)
	if got := w.storedUser(owner.ID); !reflect.DeepEqual(got, owner) || len(w.roleNamesOf(owner.ID)) != 0 || w.userCount() != 1 {
		t.Errorf("the account changed: %+v", got)
	}
	w.login(invitee) // with the old password
	w.wantInvitationStatus("after email_taken", v.ID, domain.InvitationPending)
	w.wantToken("after email_taken", token, v.ID)
	if len(w.Mail.Messages) != mails || w.events("invitation.accepted") != 0 || w.events("user.registered") != 1 {
		t.Error("a refused acceptance was mailed or audited")
	}
}

func TestInvitationVerifiesOnlyMailedToken(t *testing.T) {
	for what, c := range map[string]struct {
		create bool
		resend *bool
		want   bool
	}{
		"mailed":                      {true, nil, true},
		"not mailed":                  {false, nil, false},
		"mailed, resent without mail": {true, ptr(false), false},
		"not mailed, resent by mail":  {false, ptr(true), true},
	} {
		w := newWorld(t, nil)
		v, token := w.invite(service.InvitationInput{SendEmail: &c.create}, rootMeta)
		if c.resend != nil {
			var err error
			_, token, err = w.Svc.ResendInvitation(ctx, w.tenant.ID, v.ID, service.ResendInput{SendEmail: c.resend}, rootMeta)
			must(t, err)
		}
		if token == "" {
			token = w.lastToken("chi_")
		}
		mails := len(w.Mail.Messages)
		u, err := w.accept(w.app, service.AcceptInput{Token: token})
		must(t, err)
		if stored := w.storedUser(u.ID); u.EmailVerified != c.want || stored.EmailVerified != c.want {
			t.Errorf("%s: verified %v, stored %v", what, u.EmailVerified, stored.EmailVerified)
		}
		if c.want {
			if len(w.Mail.Messages) != mails {
				t.Errorf("%s: another mail went out", what)
			}
			continue
		}
		if len(w.Mail.Messages) != mails+1 {
			t.Fatalf("%s: %d mails, want a verification mail", what, len(w.Mail.Messages)-mails)
		}
		must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta))
		if !w.storedUser(u.ID).EmailVerified {
			t.Errorf("%s: the verification mail does not verify", what)
		}
	}
}

func TestInvitationPasswordRulesAtAcceptance(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	// The invited address is no password, however long it is.
	w.setPolicy(w.tenant.ID, service.TenantPolicyInput{PasswordMinLength: ptr(8)})
	for _, bad := range []string{invitee, strings.ToUpper(invitee)} {
		_, err := w.accept(w.app, service.AcceptInput{Token: token, Password: bad})
		if want := domain.Invalid("password", "must not be the same as the email address"); !reflect.DeepEqual(err, error(want)) {
			t.Errorf("%s as the password: got %v", bad, err)
		}
	}
	w.setPolicy(w.tenant.ID, service.TenantPolicyInput{PasswordMinLength: ptr(len(nextPassword))}) // raised after sending
	for _, bad := range []string{"x", password, invitee, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		_, err := w.accept(w.app, service.AcceptInput{Token: token, Password: bad})
		wantOnlyField(t, err, "password")
	}
	_, err := w.accept(w.app, service.AcceptInput{Token: token, Password: nextPassword, Name: ptr("a\nb")})
	wantOnlyField(t, err, "name")
	w.wantToken("after the refusals", token, v.ID)
	_, err = w.accept(w.app, service.AcceptInput{Token: token, Password: nextPassword})
	must(t, err)
}

func TestInvitationFields(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	secret := w.field("secret", domain.UserFieldInteger, hidden)
	badge := w.field("badge", domain.UserFieldInteger, visible)
	phone := w.field("phone", domain.UserFieldString, requiredField)
	nick := w.field("nick", domain.UserFieldString, userEditable)
	gone := w.field("gone", domain.UserFieldInteger, visible)
	filled := sent("secret", "7654321", "badge", "42", "phone", `"by admin"`, "nick", `"Amazing"`, "gone", "1")

	v, token := w.inviteToken(service.InvitationInput{Fields: filled}, rootMeta)
	must(t, w.Svc.DeleteUserField(ctx, tid, gone.ID, meta))
	// The declaration gets narrower: what the administrator wrote still counts.
	_, err := w.Svc.UpdateUserField(ctx, tid, phone.ID, service.UserFieldInput{MaxLength: ptr(3)}, meta)
	must(t, err)

	const notYours = "is not a field you can set"
	for name, message := range map[string]string{"secret": notYours, "badge": notYours, "nope": notYours, "gone": notYours} {
		_, err := w.accept(w.app, service.AcceptInput{Token: token, Fields: sent(name, "5")})
		wantFieldError(t, err, name, message)
		_, err = w.accept(w.app, service.AcceptInput{Token: token, Fields: sent(name, "null")})
		wantFieldError(t, err, name, message)
	}
	_, err = w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("phone", "null")})
	wantFieldError(t, err, "phone", "is required")
	_, err = w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("phone", `"1234"`)})
	wantFieldError(t, err, "phone", "must be at most 3 characters")
	w.wantToken("after the refusals", token, v.ID)
	if n := w.userCount(); n != 0 {
		t.Fatalf("%d users after the refusals", n)
	}

	u, err := w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("nick", "null")})
	must(t, err)
	// A new user has a hidden value here for the first time: it is not shown.
	wantValues(t, "the answer", u.Fields, map[string]string{"badge": "42", "phone": `"by admin"`})
	if raw, err := json.Marshal(u); err != nil || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "7654321") || u.User.Fields != nil {
		t.Errorf("the answer shows the hidden field: %s, %v", raw, err)
	}
	w.wantStored("accepted", u.ID, map[string]string{secret.ID: "7654321", badge.ID: "42", phone.ID: `"by admin"`})
	if got := w.storedInvitation(v.ID); len(got.Fields) != 0 {
		t.Errorf("the invitation keeps %v", got.Fields)
	}

	// Never filled in: the person must send it, and may send the others.
	_, token = w.inviteToken(service.InvitationInput{Email: "second@example.com"}, rootMeta)
	_, err = w.accept(w.app, service.AcceptInput{Token: token})
	wantFieldError(t, err, "phone", "is required")
	u, err = w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("phone", `"123"`, "nick", `"Bo"`)})
	must(t, err)
	wantValues(t, "the answer", u.Fields, map[string]string{"phone": `"123"`, "nick": `"Bo"`})
	w.wantStored("accepted", u.ID, map[string]string{phone.ID: `"123"`, nick.ID: `"Bo"`})
}

// administratorsValuesAreNotTold: what the person may send does not depend on what
// the administrator filled in, whether in a field for administrators, seen or not,
// in one that the person could have set, or in one that is the person's only since.
// The largest values fit and the refusal of larger ones is the same as with an
// empty invitation. try accepts, or starts to, with these values.
func administratorsValuesAreNotTold(w *world, try func(token string, fields raws) error) {
	w.t.Helper()
	w.declareFillers("mine", userEditable)
	w.declareFillers("filled", userEditable)
	w.declareFillers("admins", everyOtherVisible())
	w.declareFillers("moved", everyOtherVisible())
	i, tokens := 0, map[string]string{}
	for _, prefix := range []string{"", "filled", "admins", "moved"} {
		var fields raws
		if prefix != "" {
			fields = filler(prefix, 2048)
		}
		i++
		_, tokens[prefix] = w.inviteToken(service.InvitationInput{Email: fmt.Sprintf("u%d@example.com", i), Fields: fields}, rootMeta)
	}
	for n := range 5 {
		w.changeField(fmt.Sprint("moved", n), service.UserFieldInput{Edit: ptr(domain.UserFieldEditUser)})
	}
	_, want := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "self@example.com", Password: password, Fields: filler("mine", 2049)}, meta)
	wantTooLarge(w.t, want, theUserSets)
	for prefix, token := range tokens {
		if err := try(token, filler("mine", 2049)); !reflect.DeepEqual(err, want) {
			w.t.Errorf("filled in %q, 2049 bytes: got %v, want %v", prefix, err, want)
		}
		if err := try(token, filler("mine", 2048)); err != nil {
			w.t.Errorf("filled in %q, 2048 bytes: %v", prefix, err)
		}
	}
}

func TestInvitationAdministratorsValuesAreNotTold(t *testing.T) {
	w := newWorld(t, nil)
	administratorsValuesAreNotTold(w, func(token string, fields raws) error {
		u, err := w.accept(w.app, service.AcceptInput{Token: token, Fields: fields})
		if err != nil {
			return err
		}
		n := 0
		for _, value := range w.storedUser(u.ID).Fields {
			n += len(value)
		}
		if u.Email == "u1@example.com" && n != 2048 || u.Email != "u1@example.com" && n != 4096 {
			t.Errorf("%s has %d bytes of values", u.Email, n)
		}
		// Over the limit or not, the user can go on as any user: change, not grow.
		must(t, w.userSets(u.User, sent("mine0", quoted(strings.Repeat("y", 500)))))
		wantTooLarge(t, w.userSets(u.User, sent("mine4", quoted(strings.Repeat("y", 39)))), theUserSets)
		return nil
	})
}

// A damaged value stops the acceptance before anything is used up, shown to the
// person or not. The error names the invitation and the field, never the value.
func TestDamagedValueStopsAnAcceptance(t *testing.T) {
	for what, mod := range map[string]func(*service.UserFieldInput){"visible": userEditable, "hidden": hidden} {
		w := newWorld(t, nil)
		f := w.field("number", domain.UserFieldInteger, mod)
		now, token := w.Clock.Now(), security.NewToken("chi_")
		_, err := w.Store.CreateInvitation(ctx, &domain.Invitation{ID: "damaged", TenantID: w.tenant.ID, Email: invitee, TokenHash: security.HashToken(token),
			InvitedByType: "root", Fields: raws{f.ID: json.RawMessage("7654321.5")}, ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now})
		must(t, err)
		_, err = w.accept(w.app, service.AcceptInput{Token: token})
		wantDamaged(t, what, err, "damaged", f.ID, "7654321.5")
		w.wantToken(what, token, "damaged")
		if n := w.userCount(); n != 0 {
			t.Errorf("%s: %d users", what, n)
		}
		if what == "visible" { // the person can replace their own
			_, err = w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("number", "5")})
			must(t, err)
		}
	}
}

func TestInvitationAcceptAudited(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	boss, editor := w.role(tid, "boss", domain.PermissionAdmin), w.role(tid, "editor")
	w.field("badge", domain.UserFieldInteger, visible)
	w.field("nick", domain.UserFieldString, userEditable)
	for email, c := range map[string]struct {
		role   *domain.Role
		mailed bool
	}{"a@example.com": {boss, true}, "b@example.com": {editor, false}} {
		v, token := w.invite(service.InvitationInput{Email: email, RoleIDs: []string{c.role.ID}, Fields: sent("badge", "42"), SendEmail: &c.mailed}, rootMeta)
		if c.mailed {
			token = w.lastToken("chi_")
		}
		u, err := w.accept(w.app, service.AcceptInput{Token: token, Fields: sent("nick", `"Bo"`)})
		must(t, err)
		w.wantEvent("invitation.accepted", v.ID, marked(map[string]string{"user_id": u.ID, "email_verified": fmt.Sprint(c.mailed)}, c.role == boss))
		w.wantEvent("user.registered", u.ID, map[string]string{"client_id": w.app.ClientID, "flow": "invitation", "fields": "badge nick"})
		for _, typ := range []string{"invitation.accepted", "user.registered"} {
			for _, e := range w.auditEvents(tid, typ) {
				if (e.TargetID == v.ID || e.TargetID == u.ID) && (e.ActorType != "user" || e.ActorID != u.ID) {
					t.Errorf("%s: the actor is %s %s", typ, e.ActorType, e.ActorID)
				}
			}
		}
	}
}

func TestInvitationSkippedRolesAudited(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	kept, gone, group := w.role(tid, "kept"), w.role(tid, "gone", domain.PermissionAdmin), w.group(tid, "gone")
	v, token := w.inviteToken(service.InvitationInput{RoleIDs: []string{gone.ID, kept.ID}, GroupIDs: []string{group.ID}}, rootMeta)
	must(t, w.Svc.DeleteRole(ctx, tid, gone.ID, meta))
	must(t, w.Svc.DeleteGroup(ctx, tid, group.ID, meta))
	u, err := w.accept(w.app, service.AcceptInput{Token: token})
	must(t, err)
	if got := w.roleNamesOf(u.ID); !slices.Equal(got, []string{"kept"}) {
		t.Errorf("roles %v", got)
	}
	w.wantEvent("invitation.accepted", v.ID, map[string]string{"user_id": u.ID, "email_verified": "false",
		"skipped_roles": gone.ID, "skipped_groups": group.ID})
}

// acceptStore answers an acceptance as a test says.
type acceptStore struct {
	*invitationStore
	accept func(store.InvitationAcceptance) (store.InvitationOutcome, error)
	// judged runs once, when the fields are read: the token has been judged by then,
	// and the password is not hashed yet.
	judged func()
}

func (s *acceptStore) AcceptInvitation(c context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	if s.accept != nil {
		return s.accept(a)
	}
	return s.Store.AcceptInvitation(c, a)
}

func (s *acceptStore) ListUserFields(c context.Context, tenantID string) ([]*domain.UserField, error) {
	if f := s.judged; f != nil {
		s.judged = nil
		f()
	}
	if err := s.check("ListUserFields"); err != nil {
		return nil, err
	}
	return s.Store.ListUserFields(c, tenantID)
}

func (s *acceptStore) GetTenant(c context.Context, id string) (*domain.Tenant, error) {
	if err := s.check("GetTenant"); err != nil {
		return nil, err
	}
	return s.Store.GetTenant(c, id)
}

func (s *acceptStore) GetUser(c context.Context, tenantID, id string) (*domain.User, error) {
	if err := s.check("GetUser"); err != nil {
		return nil, err
	}
	return s.Store.GetUser(c, tenantID, id)
}

func newAcceptWorld(t *testing.T) (*world, *acceptStore) {
	t.Helper()
	st := &acceptStore{invitationStore: &invitationStore{failReadStore: failReadStore{Store: memory.New()}}}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st
}

// An earlier attempt had made the user and stopped before it closed the
// invitation: that acceptance is audited now, and the caller has an account.
func TestInvitationRecoveredIsAudited(t *testing.T) {
	w, st := newAcceptWorld(t)
	w.field("badge", domain.UserFieldInteger, visible)
	boss := w.role(w.tenant.ID, "boss", domain.PermissionAdmin)
	v, token := w.inviteToken(service.InvitationInput{RoleIDs: []string{boss.ID}, Fields: sent("badge", "42")}, rootMeta)
	id := ""
	st.accept = func(a store.InvitationAcceptance) (store.InvitationOutcome, error) {
		first := *a.User
		first.ID = security.NewID()
		id = first.ID
		must(t, st.Store.CreateUser(ctx, &first))
		return store.InvitationOutcome{RecoveredUserID: id}, domain.ErrConflict
	}
	mails := len(w.Mail.Messages)
	_, err := w.accept(w.app, service.AcceptInput{Token: token})
	wantErr(t, err, domain.ErrEmailTaken)
	w.wantEvent("invitation.accepted", v.ID, map[string]string{"user_id": id, "email_verified": "false", "grants_admin": "true", "recovered": "true"})
	w.wantEvent("user.registered", id, map[string]string{"client_id": w.app.ClientID, "flow": "invitation", "fields": "badge", "recovered": "true"})
	if len(w.Mail.Messages) != mails {
		t.Error("a mail went out")
	}
}

// The user of an earlier attempt cannot be read: the acceptance is audited all the
// same, without what only the user tells.
func TestInvitationRecoveredUserNotRead(t *testing.T) {
	w, st := newAcceptWorld(t)
	w.field("badge", domain.UserFieldInteger, visible)
	v, token := w.inviteToken(service.InvitationInput{Fields: sent("badge", "42")}, rootMeta)
	id := security.NewID()
	st.accept = func(store.InvitationAcceptance) (store.InvitationOutcome, error) {
		st.fail = "GetUser"
		return store.InvitationOutcome{RecoveredUserID: id}, domain.ErrConflict
	}
	_, err := w.accept(w.app, service.AcceptInput{Token: token})
	wantErr(t, err, domain.ErrEmailTaken)
	w.wantEvent("invitation.accepted", v.ID, map[string]string{"user_id": id, "recovered": "true"})
	w.wantEvent("user.registered", id, map[string]string{"client_id": w.app.ClientID, "flow": "invitation", "recovered": "true"})
}

// changedMeanwhile runs finish, which accepts with token, while an administrator
// resends or revokes the invitation after the token was judged, before the hash or
// at the last moment: only the token that was judged can be used up, so there is no
// user, and a new token works.
func changedMeanwhile(t *testing.T, w *world, st *acceptStore, prepare func(token string) (finish func() error)) {
	t.Helper()
	for _, c := range []struct{ resend, late bool }{{true, false}, {true, true}, {false, false}, {false, true}} {
		what := fmt.Sprintf("%+v", c)
		// The old token was mailed and would verify the address; the new one is not.
		v, _ := w.invite(service.InvitationInput{}, rootMeta)
		finish, renewed, ran := prepare(w.lastToken("chi_")), "", false
		change := func() {
			ran = true
			var err error
			if c.resend {
				_, renewed, err = w.Svc.ResendInvitation(ctx, w.tenant.ID, v.ID, service.ResendInput{SendEmail: ptr(false)}, rootMeta)
			} else {
				err = w.Svc.RevokeInvitation(ctx, w.tenant.ID, v.ID, rootMeta)
			}
			must(t, err)
		}
		if c.late {
			st.accept = func(a store.InvitationAcceptance) (store.InvitationOutcome, error) {
				st.accept = nil
				change()
				return st.Store.AcceptInvitation(ctx, a)
			}
		} else {
			st.judged = change
		}
		wantUsedToken(t, what, finish())
		if n := w.userCount(); n != 0 || !ran {
			t.Fatalf("%s: %d users, changed %v", what, n, ran)
		}
		if !c.resend {
			w.wantInvitationStatus(what, v.ID, domain.InvitationRevoked)
			continue
		}
		w.wantToken(what, renewed, v.ID)
		u, err := w.accept(w.app, service.AcceptInput{Token: renewed})
		must(t, err)
		if u.EmailVerified {
			t.Errorf("%s: the new token was not mailed and verifies the address", what)
		}
		must(t, w.Svc.DeleteUser(ctx, w.tenant.ID, u.ID, meta))
	}
}

func TestInvitationChangedDuringTheHash(t *testing.T) {
	w, st := newAcceptWorld(t)
	changedMeanwhile(t, w, st, func(token string) func() error {
		return func() error {
			_, err := w.accept(w.app, service.AcceptInput{Token: token})
			return err
		}
	})
}

func TestInvitationAcceptStoreErrors(t *testing.T) {
	w, st := newAcceptWorld(t)
	w.field("badge", domain.UserFieldInteger, visible)
	v, token := w.inviteToken(service.InvitationInput{RoleIDs: []string{w.role(w.tenant.ID, "editor").ID}, Fields: sent("badge", "42")}, rootMeta)
	for name, c := range map[string]struct{ store, want error }{
		"busy": {store.ErrInvitationBusy, domain.ErrInvitationInProgress}, "used meanwhile": {domain.ErrNotFound, domain.ErrInvalidVerification},
		"address taken": {domain.ErrConflict, domain.ErrEmailTaken}, "broken": {errRead, errRead},
	} {
		st.accept = func(store.InvitationAcceptance) (store.InvitationOutcome, error) {
			return store.InvitationOutcome{}, c.store
		}
		if _, err := w.accept(w.app, service.AcceptInput{Token: token}); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	st.accept = nil
	for _, read := range []string{"GetRole", "GetTenant", "ListUserFields"} {
		st.fail = read
		if _, err := w.accept(w.app, service.AcceptInput{Token: token}); !errors.Is(err, errRead) {
			t.Errorf("with a failing %s: got %v", read, err)
		}
	}
	st.fail = ""
	w.wantToken("after the failures", token, v.ID)
	if w.userCount() != 0 || len(w.Mail.Messages) != 0 || w.events("invitation.accepted")+w.events("user.registered") != 0 {
		t.Error("a failure left a user, a mail or an event")
	}

	// Once the account exists, no read can turn the answer into an error.
	st.accept = func(a store.InvitationAcceptance) (store.InvitationOutcome, error) {
		out, err := st.Store.AcceptInvitation(ctx, a)
		st.fail = "ListUserFields"
		return out, err
	}
	u, err := w.accept(w.app, service.AcceptInput{Token: token})
	must(t, err)
	wantValues(t, "the answer", u.Fields, map[string]string{"badge": "42"})
}

// The time of an acceptance is taken after the slow hash, right before the store
// call: the claim of a store without transactions counts from it.
func TestInvitationAcceptedAfterTheHash(t *testing.T) {
	st := &acceptStore{invitationStore: &invitationStore{failReadStore: failReadStore{Store: memory.New()}}}
	w := &world{Env: testutil.NewEnv(t, st, func(o *service.Options) { o.Clock, o.PBKDF2Iterations = time.Now, 1_000_000 }), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	_, token := w.inviteToken(service.InvitationInput{}, rootMeta)
	start := time.Now()
	st.accept = func(a store.InvitationAcceptance) (store.InvitationOutcome, error) {
		if all, late := time.Since(start), time.Since(a.At); all < 20*time.Millisecond || late > all/2 {
			t.Errorf("the time is %v old, of %v in all", late, all)
		}
		return st.Store.AcceptInvitation(ctx, a)
	}
	_, err := w.accept(w.app, service.AcceptInput{Token: token})
	must(t, err)
}

func TestInvitationAcceptAuditHasNoSecrets(t *testing.T) {
	const name, value = "Grace Hopper-Unusual", "a value nobody else has"
	w, _ := newHookWorld(t)
	w.pokeHook(w.tenant.ID)
	w.field("note", domain.UserFieldString, nil)
	w.field("nick", domain.UserFieldString, userEditable)
	boss, sender := w.role(w.tenant.ID, "boss", domain.PermissionAdmin), w.register("sender@example.com")
	_, refused := w.inviteToken(service.InvitationInput{Email: "refused@example.com", Name: ptr(name), RoleIDs: []string{boss.ID}}, as(sender))
	w.wantBadToken("refused", w.app, refused)
	_, token := w.inviteToken(service.InvitationInput{Name: ptr(name), Fields: sent("note", quoted(value))}, rootMeta)
	u, err := w.accept(w.app, service.AcceptInput{Token: token, Password: nextPassword, Fields: sent("nick", `"Amazing-Unusual"`)})
	must(t, err)
	secrets := []string{invitee, "refused@example.com", name, "Hopper", value, "Amazing-Unusual", nextPassword, w.storedUser(u.ID).PasswordHash,
		token, security.HashToken(token), refused, security.HashToken(refused), w.lastToken("chv_")}
	seen := map[string]int{}
	clean := func(typ, text string) {
		t.Helper()
		seen[typ]++
		for _, s := range secrets {
			if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
				t.Errorf("%s holds %q", typ, s)
			}
		}
	}
	for _, e := range w.trail(w.tenant.ID) {
		raw, err := json.Marshal(e)
		must(t, err)
		clean(e.Type, string(raw))
	}
	for _, o := range w.outbox() {
		clean(o.Type, o.Payload)
	}
	for typ, want := range map[string]int{"invitation.accepted": 2, "invitation.refused": 10, "user.registered": 4} {
		if seen[typ] != want {
			t.Errorf("%d %s in the trail and the outbox, want %d", seen[typ], typ, want)
		}
	}
}

// Nothing of the token, the password or the person is logged by inspect and
// accept, whether they work, refuse or cannot send the verification mail.
func TestInvitationAcceptLogHasNoSecrets(t *testing.T) {
	const name, value = "Grace Hopper-Unusual", "a value nobody else has"
	w, logs := newInvitationLogWorld(t, failingMail{})
	w.field("note", domain.UserFieldString, nil)
	_, token := w.inviteToken(service.InvitationInput{Name: ptr(name), Fields: sent("note", quoted(value))}, rootMeta)
	boss, sender := w.role(w.tenant.ID, "boss", domain.PermissionAdmin), w.register("sender@example.com")
	_, refused := w.inviteToken(service.InvitationInput{Email: "refused@example.com", RoleIDs: []string{boss.ID}}, as(sender))
	secrets := []string{invitee, "refused@example.com", name, "Hopper", value, password, nextPassword, "chi_", "chv_", security.HashToken(token), security.HashToken(refused)}
	logs.Reset()

	w.wantBadToken("refused", w.app, refused)
	wantNoSecrets(t, "a refusal", logs, secrets...)
	_, err := w.inspect(w.app, token)
	must(t, err)
	wantNoSecrets(t, "inspect", logs, secrets...)
	for _, in := range []service.AcceptInput{{Token: token, Password: "x"}, {Token: token, Fields: sent("note", quoted(value))}} {
		if _, err := w.accept(w.app, in); err == nil {
			t.Fatal("accepted")
		}
	}
	wantNoSecrets(t, "a refused input", logs, secrets...)
	_, err = w.accept(w.app, service.AcceptInput{Token: token, Password: nextPassword})
	must(t, err)
	if n := strings.Count(logs.String(), "email delivery failed"); n != 1 {
		t.Errorf("%d failed mails in the log", n)
	}
	wantNoSecrets(t, "accept", logs, secrets...)
}
