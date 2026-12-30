package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const invitee = "grace@example.com"

// rootMeta is a request with the root key, and as one by a user, as access.Gate
// makes them.
var rootMeta = service.Meta{IP: meta.IP, UserAgent: meta.UserAgent, RequestID: meta.RequestID, ActorType: "root", ActorID: "admin-key"}

func as(u *domain.User) service.Meta {
	m := rootMeta
	m.ActorType, m.ActorID = "user", u.ID
	return m
}

func (w *world) invite(in service.InvitationInput, m service.Meta) (*service.InvitationView, string) {
	w.t.Helper()
	if in.Email == "" {
		in.Email = invitee
	}
	v, token, err := w.Svc.CreateInvitation(ctx, w.tenant.ID, in, m)
	must(w.t, err)
	return v, token
}

// storedInvitation is the record as the store has it.
func (w *world) storedInvitation(id string) *domain.Invitation {
	w.t.Helper()
	inv, err := w.Store.GetInvitation(ctx, w.tenant.ID, id, w.Clock.Now())
	must(w.t, err)
	return inv
}

// wantToken checks whether the token opens the invitation, or nothing if id is "".
func (w *world) wantToken(what, token, id string) {
	w.t.Helper()
	inv, err := w.Store.GetInvitationByTokenHash(ctx, security.HashToken(token), w.Clock.Now())
	if id == "" {
		if !errors.Is(err, domain.ErrNotFound) {
			w.t.Errorf("%s: the token still works (%v)", what, err)
		}
		return
	}
	if err != nil || inv.ID != id {
		w.t.Errorf("%s: the token does not open the invitation: %v", what, err)
	}
}

func (w *world) wantInvitationStatus(what, id, status string) {
	w.t.Helper()
	v, err := w.Svc.GetInvitation(ctx, w.tenant.ID, id)
	must(w.t, err)
	if v.Status != status || v.Invitation.Status != status {
		w.t.Errorf("%s: status %q and %q, want %q", what, v.Status, v.Invitation.Status, status)
	}
}

// invitationIDs lists the tenant's invitations with a status, sorted.
func (w *world) invitationIDs(tenantID, status string) []string {
	w.t.Helper()
	list, info, err := w.Svc.ListInvitations(ctx, tenantID, status, service.PageRequest{})
	must(w.t, err)
	if info.Total != len(list) {
		w.t.Errorf("total %d of %d invitations", info.Total, len(list))
	}
	ids := []string{}
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	slices.Sort(ids)
	return ids
}

func TestCreateInvitation(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	editor, staff := w.role(tid, "editor", "doc:write"), w.group(tid, "staff")
	badge := w.field("badge", domain.UserFieldInteger, nil) // for administrators only, and hidden

	v, token := w.invite(service.InvitationInput{Email: " Grace@Example.COM ", Name: ptr(" Grace "),
		RoleIDs: []string{editor.ID, editor.ID}, GroupIDs: []string{staff.ID, staff.ID}, Fields: sent("badge", "42")}, rootMeta)
	now := w.Clock.Now()
	if token != "" {
		t.Error("the token was mailed and returned")
	}
	if v.ID == "" || v.TenantID != tid || v.Email != invitee || v.Name != "Grace" || v.Status != domain.InvitationPending || !v.Mailed ||
		!slices.Equal(v.RoleIDs, []string{editor.ID}) || !slices.Equal(v.GroupIDs, []string{staff.ID}) ||
		v.InvitedByType != "root" || v.InvitedBy != "admin-key" || !v.CreatedAt.Equal(now) || !v.ExpiresAt.Equal(now.Add(7*24*time.Hour)) {
		t.Errorf("created %+v", v.Invitation)
	}
	if string(v.Fields["badge"]) != "42" || len(v.Fields) != 1 || v.Invitation.Fields != nil || v.TokenHash != "" {
		t.Errorf("the view holds %v, raw %v, hash %q", v.Fields, v.Invitation.Fields, v.TokenHash)
	}
	if got := w.storedInvitation(v.ID); string(got.Fields[badge.ID]) != "42" {
		t.Errorf("stored values %v", got.Fields)
	}
	read, err := w.Svc.GetInvitation(ctx, tid, v.ID)
	must(t, err)
	if !reflect.DeepEqual(read, v) {
		t.Errorf("read %+v %+v, created %+v %+v", read, read.Invitation, v, v.Invitation)
	}
	w.wantEvent("invitation.created", v.ID, map[string]string{"mailed": "true", "roles": editor.ID, "groups": staff.ID, "fields": "badge"})

	// Nothing but the address is needed, and the lists are never nil.
	plain, _ := w.invite(service.InvitationInput{Email: "plain@example.com"}, rootMeta)
	if plain.RoleIDs == nil || plain.GroupIDs == nil || plain.Fields == nil {
		t.Errorf("nil in %+v", plain)
	}
	w.wantEvent("invitation.created", plain.ID, map[string]string{"mailed": "true"})

	for _, seconds := range []int64{3600, 2592000} {
		v, _ := w.invite(service.InvitationInput{ExpiresIn: &seconds}, rootMeta)
		if got := v.ExpiresAt.Sub(v.CreatedAt); got != time.Duration(seconds)*time.Second {
			t.Errorf("%d seconds: lasts %v", seconds, got)
		}
	}

	other, _, _ := w.newTenant("globex")
	foreignRole, foreignGroup := w.role(other.ID, "editor"), w.group(other.ID, "staff")
	numberedRoles := func(n int) (ids []string) {
		for i := range n {
			ids = append(ids, fmt.Sprint("r", i))
		}
		return ids
	}
	open, mails, events := w.invitationIDs(tid, domain.InvitationPending), len(w.Mail.Messages), w.events("invitation.created")
	for name, c := range map[string]struct {
		field string
		in    service.InvitationInput
	}{
		"no address":     {"email", service.InvitationInput{Email: " "}},
		"bad address":    {"email", service.InvitationInput{Email: "grace"}},
		"bad name":       {"name", service.InvitationInput{Name: ptr("a\nb")}},
		"3599":           {"expires_in_seconds", service.InvitationInput{ExpiresIn: ptr(int64(3599))}},
		"2592001":        {"expires_in_seconds", service.InvitationInput{ExpiresIn: ptr(int64(2592001))}},
		"overflow":       {"expires_in_seconds", service.InvitationInput{ExpiresIn: ptr(int64(1) << 62)}},
		"51 roles":       {"role_ids", service.InvitationInput{RoleIDs: numberedRoles(51)}},
		"51 groups":      {"group_ids", service.InvitationInput{GroupIDs: numberedRoles(51)}},
		"unknown role":   {"role_ids", service.InvitationInput{RoleIDs: []string{editor.ID, "nope"}}},
		"foreign role":   {"role_ids", service.InvitationInput{RoleIDs: []string{editor.ID, foreignRole.ID}}},
		"unknown group":  {"group_ids", service.InvitationInput{GroupIDs: []string{staff.ID, "nope"}}},
		"foreign group":  {"group_ids", service.InvitationInput{GroupIDs: []string{staff.ID, foreignGroup.ID}}},
		"bad value":      {"fields.badge", service.InvitationInput{Fields: sent("badge", `"x"`)}},
		"unknown field":  {"fields.nope", service.InvitationInput{Fields: sent("nope", "1")}},
		"malformed JSON": {"fields.badge", service.InvitationInput{Fields: sent("badge", "{")}},
	} {
		if c.in.Email == "" {
			c.in.Email = "new@example.com"
		}
		v, token, err := w.Svc.CreateInvitation(ctx, tid, c.in, rootMeta)
		if v != nil || token != "" {
			t.Errorf("%s: an answer beside the error", name)
		}
		t.Run(name, func(t *testing.T) { wantOnlyField(t, err, c.field) })
	}
	// An ID of another tenant is refused exactly as one that does not exist.
	for _, ids := range [][2]service.InvitationInput{
		{{RoleIDs: []string{"nope"}}, {RoleIDs: []string{foreignRole.ID}}},
		{{GroupIDs: []string{"nope"}}, {GroupIDs: []string{foreignGroup.ID}}},
	} {
		var errs [2]error
		for i, in := range ids {
			in.Email = "new@example.com"
			_, _, errs[i] = w.Svc.CreateInvitation(ctx, tid, in, rootMeta)
		}
		if errs[0] == nil || !reflect.DeepEqual(errs[0], errs[1]) {
			t.Errorf("unknown: %+v, of another tenant: %+v", errs[0], errs[1])
		}
	}
	if got := w.invitationIDs(tid, domain.InvitationPending); !slices.Equal(got, open) || len(w.Mail.Messages) != mails || w.events("invitation.created") != events {
		t.Error("a refused invitation left something")
	}

	// 50 of each pass, and duplicates do not count.
	var roles, groups []string
	for i := range 50 {
		roles = append(roles, w.role(tid, fmt.Sprint("role", i)).ID)
		groups = append(groups, w.group(tid, fmt.Sprint("group", i)).ID)
	}
	v, _ = w.invite(service.InvitationInput{RoleIDs: append(slices.Clone(roles), roles...), GroupIDs: append(slices.Clone(groups), groups...)}, rootMeta)
	if !slices.Equal(v.RoleIDs, roles) || !slices.Equal(v.GroupIDs, groups) {
		t.Errorf("%d roles and %d groups", len(v.RoleIDs), len(v.GroupIDs))
	}

	_, _, err = w.Svc.CreateInvitation(ctx, "nope", service.InvitationInput{Email: invitee}, rootMeta)
	wantErr(t, err, domain.ErrNotFound)
}

func TestInvitationEmailTaken(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	u := w.register(invitee)
	for _, status := range []string{domain.StatusActive, domain.StatusDisabled} {
		_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Status: &status}, meta)
		must(t, err)
		_, _, err = w.Svc.CreateInvitation(ctx, w.tenant.ID, service.InvitationInput{Email: strings.ToUpper(invitee)}, rootMeta)
		wantErr(t, err, domain.ErrEmailTaken)
		_, _, err = w.Svc.ResendInvitation(ctx, w.tenant.ID, v.ID, service.ResendInput{}, rootMeta)
		wantErr(t, err, domain.ErrEmailTaken)
	}
	w.wantToken("after the refused resend", token, v.ID)
	if w.events("invitation.created") != 1 || w.events("invitation.resent") != 0 {
		t.Error("a refusal was audited as done")
	}

	// An account in another tenant is nothing to this one.
	other, _, _ := w.newTenant("globex")
	_, _, err := w.Svc.CreateInvitation(ctx, other.ID, service.InvitationInput{Email: invitee}, rootMeta)
	must(t, err)
}

func TestInvitationReplaces(t *testing.T) {
	w := newWorld(t, nil)
	first, old := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	second, token := w.invite(service.InvitationInput{Email: strings.ToUpper(invitee), SendEmail: ptr(false)}, rootMeta)
	w.wantToken("replaced", old, "")
	w.wantToken("new", token, second.ID)
	w.wantInvitationStatus("replaced", first.ID, domain.InvitationRevoked)
	w.wantInvitationStatus("new", second.ID, domain.InvitationPending)
	w.wantEvent("invitation.created", second.ID, map[string]string{"mailed": "false", "replaced": first.ID})
}

func TestInvitationTokenReturnedOnlyWhenNotMailed(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	id := ""
	for name, send := range map[string]func(*bool) (*service.InvitationView, string, error){
		"create": func(mail *bool) (*service.InvitationView, string, error) {
			return w.Svc.CreateInvitation(ctx, tid, service.InvitationInput{Email: invitee, SendEmail: mail}, rootMeta)
		},
		"resend": func(mail *bool) (*service.InvitationView, string, error) {
			return w.Svc.ResendInvitation(ctx, tid, id, service.ResendInput{SendEmail: mail}, rootMeta)
		},
	} {
		v, _ := w.invite(service.InvitationInput{}, rootMeta)
		id = v.ID
		for _, mail := range []*bool{nil, ptr(true), ptr(false)} {
			before := len(w.Mail.Messages)
			v, token, err := send(mail)
			must(t, err)
			mailed := len(w.Mail.Messages) - before
			if stored := w.storedInvitation(v.ID); stored.Mailed != v.Mailed {
				t.Errorf("%s: mailed is stored as %v, answered as %v", name, stored.Mailed, v.Mailed)
			}
			if mail != nil && !*mail {
				if mailed != 0 || v.Mailed || !strings.HasPrefix(token, "chi_") {
					t.Errorf("%s without mail: %d mails, mailed %v, token %q", name, mailed, v.Mailed, token)
				}
				w.wantToken(name, token, v.ID)
				continue
			}
			if mailed != 1 || !v.Mailed || token != "" {
				t.Errorf("%s by mail: %d mails, mailed %v, a token returned: %v", name, mailed, v.Mailed, token != "")
			}
			w.wantToken(name, w.lastToken("chi_"), v.ID)
		}
	}
}

func TestInvitationMailLink(t *testing.T) {
	for _, c := range []struct{ template, before, after string }{
		{"", "\n\n", "\n\n"},
		{"https://app.example.com/i?t={token}", "\nhttps://app.example.com/i?t=", "\n"},
		{"https://{tenant}.example.com/{tenant}/i?t={token}&x=1", "\nhttps://acme.example.com/acme/i?t=", "&x=1\n"},
	} {
		w := newWorld(t, func(o *service.Options) { o.InvitationURL = c.template })
		_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Name: ptr("Acme Ltd")}, meta)
		must(t, err)
		role := w.role(w.tenant.ID, "secret-role")
		send := func(what string, call func() (*service.InvitationView, string, error)) {
			t.Helper()
			v, _, err := call()
			must(t, err)
			m, ok := w.Mail.Last(invitee)
			if !ok || strings.ContainsAny(m.Body, "{}") {
				t.Fatalf("%s: mail %+v", what, m)
			}
			_, rest, found := strings.Cut(m.Body, c.before+"chi_")
			if !found {
				t.Fatalf("%s with %q: no link in %q", what, c.template, m.Body)
			}
			end := strings.Index(rest, c.after)
			if end < 0 {
				t.Fatalf("%s with %q: the link does not end in %q: %q", what, c.template, c.after, m.Body)
			}
			w.wantToken(what, "chi_"+rest[:end], v.ID)
			if !strings.Contains(m.Body, "Acme Ltd") || !strings.Contains(m.Body, v.ExpiresAt.Format(time.RFC1123)) {
				t.Errorf("%s: the mail names no tenant or no expiry: %q", what, m.Body)
			}
			for _, secret := range []string{"secret-role", role.ID, "Grace"} {
				if strings.Contains(m.Body+m.Subject, secret) {
					t.Errorf("%s: the mail holds %q", what, secret)
				}
			}
		}
		var id string
		send("create", func() (*service.InvitationView, string, error) {
			v, token, err := w.Svc.CreateInvitation(ctx, w.tenant.ID, service.InvitationInput{Email: invitee, Name: ptr("Grace"), RoleIDs: []string{role.ID}}, rootMeta)
			must(t, err)
			id = v.ID
			return v, token, err
		})
		send("resend", func() (*service.InvitationView, string, error) {
			return w.Svc.ResendInvitation(ctx, w.tenant.ID, id, service.ResendInput{}, rootMeta)
		})
	}
}

func TestResendInvitation(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	boss, admin := w.role(tid, "boss", domain.PermissionAdmin), w.register("admin@example.com")
	badge := w.field("badge", domain.UserFieldInteger, nil)
	v, old := w.invite(service.InvitationInput{Name: ptr("Grace"), RoleIDs: []string{boss.ID}, Fields: sent("badge", "42"), SendEmail: ptr(false)}, rootMeta)

	w.Clock.Advance(time.Hour)
	now := w.Clock.Now()
	got, token, err := w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{ExpiresIn: ptr(int64(7200)), SendEmail: ptr(false)}, as(admin))
	must(t, err)
	w.wantToken("old", old, "")
	w.wantToken("new", token, v.ID)
	if got.ID != v.ID || got.InvitedByType != "user" || got.InvitedBy != admin.ID || !got.ExpiresAt.Equal(now.Add(2*time.Hour)) ||
		!got.CreatedAt.Equal(v.CreatedAt) || !got.UpdatedAt.Equal(now) || got.Name != "Grace" || string(got.Fields["badge"]) != "42" {
		t.Errorf("resent %+v with %v", got.Invitation, got.Fields)
	}
	read, err := w.Svc.GetInvitation(ctx, tid, v.ID)
	must(t, err)
	if !reflect.DeepEqual(read, got) {
		t.Errorf("read %+v, resent %+v", read.Invitation, got.Invitation)
	}
	w.wantEvent("invitation.resent", v.ID, map[string]string{"mailed": "false", "grants_admin": "true", "roles": boss.ID, "fields": "badge"})

	for _, seconds := range []int64{3599, 2592001} {
		_, _, err := w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{ExpiresIn: &seconds}, rootMeta)
		wantOnlyField(t, err, "expires_in_seconds")
	}
	w.wantToken("after the refusals", token, v.ID)

	// An expired one comes back without its values.
	w.Clock.Advance(2 * time.Hour)
	w.wantInvitationStatus("at its expiry", v.ID, domain.InvitationExpired)
	if read, err := w.Svc.GetInvitation(ctx, tid, v.ID); err != nil || len(read.Fields) != 0 {
		t.Errorf("read at its expiry: %v, %v", read.Fields, err)
	}
	got, token, err = w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{SendEmail: ptr(false)}, rootMeta)
	must(t, err)
	w.wantToken("resent after expiry", token, v.ID)
	if got.Status != domain.InvitationPending || len(got.Fields) != 0 || !got.ExpiresAt.Equal(w.Clock.Now().Add(7*24*time.Hour)) {
		t.Errorf("resent after expiry %+v with %v", got.Invitation, got.Fields)
	}
	if _, ok := w.storedInvitation(v.ID).Fields[badge.ID]; ok {
		t.Error("the values of an expired invitation came back")
	}

	must(t, w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta))
	_, _, err = w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{}, rootMeta)
	wantErr(t, err, domain.ErrInvitationClosed)
	accepted, token := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	w.acceptStored(accepted.ID, token)
	must(t, w.Store.DeleteUser(ctx, tid, w.storedInvitation(accepted.ID).UserID)) // so that the address is free
	_, _, err = w.Svc.ResendInvitation(ctx, tid, accepted.ID, service.ResendInput{}, rootMeta)
	wantErr(t, err, domain.ErrInvitationClosed)
	wantErr(t, w.Svc.RevokeInvitation(ctx, tid, accepted.ID, rootMeta), domain.ErrInvitationClosed)
	w.wantInvitationStatus("accepted", accepted.ID, domain.InvitationAccepted)
}

// acceptStored accepts an invitation in the store.
func (w *world) acceptStored(id, token string) {
	w.t.Helper()
	now := w.Clock.Now()
	_, err := w.Store.AcceptInvitation(ctx, store.InvitationAcceptance{InvitationID: id, TokenHash: security.HashToken(token), At: now,
		User: &domain.User{ID: security.NewID(), TenantID: w.tenant.ID, Email: w.storedInvitation(id).Email, Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}})
	must(w.t, err)
}

func TestRevokeInvitation(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	w.field("badge", domain.UserFieldInteger, nil)
	v, token := w.invite(service.InvitationInput{Fields: sent("badge", "42"), SendEmail: ptr(false)}, rootMeta)
	w.Clock.Advance(time.Hour)
	must(t, w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta))
	w.wantToken("revoked", token, "")
	w.wantInvitationStatus("revoked", v.ID, domain.InvitationRevoked)
	if got := w.storedInvitation(v.ID); len(got.Fields) != 0 || got.ClosedAt == nil || !got.ClosedAt.Equal(w.Clock.Now()) {
		t.Errorf("revoked: %+v", got)
	}
	w.wantEvent("invitation.revoked", v.ID, nil)
	wantErr(t, w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta), domain.ErrInvitationClosed)
	wantErr(t, w.Svc.RevokeInvitation(ctx, tid, "nope", rootMeta), domain.ErrNotFound)

	expired, _ := w.invite(service.InvitationInput{ExpiresIn: ptr(int64(3600))}, rootMeta)
	w.Clock.Advance(time.Hour)
	must(t, w.Svc.RevokeInvitation(ctx, tid, expired.ID, rootMeta))
	w.wantInvitationStatus("expired, then revoked", expired.ID, domain.InvitationRevoked)
	if n := w.events("invitation.revoked"); n != 2 {
		t.Errorf("%d events, want 2", n)
	}
}

func TestListInvitations(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	w.field("badge", domain.UserFieldInteger, nil)
	want := map[string][]string{}
	add := func(status string, in service.InvitationInput) (*service.InvitationView, string) {
		in.Email, in.SendEmail, in.Fields = status+"@example.com", ptr(false), sent("badge", "42")
		v, token := w.invite(in, rootMeta)
		want[status], want[""] = append(want[status], v.ID), append(want[""], v.ID)
		return v, token
	}
	add(domain.InvitationExpired, service.InvitationInput{ExpiresIn: ptr(int64(3600))})
	w.Clock.Advance(time.Hour)
	add(domain.InvitationPending, service.InvitationInput{})
	v, _ := add(domain.InvitationRevoked, service.InvitationInput{})
	must(t, w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta))
	v, token := add(domain.InvitationAccepted, service.InvitationInput{})
	w.acceptStored(v.ID, token)
	for status, ids := range want {
		slices.Sort(ids)
		if got := w.invitationIDs(tid, status); !slices.Equal(got, ids) {
			t.Errorf("%q: %v, want %v", status, got, ids)
		}
	}
	list, info, err := w.Svc.ListInvitations(ctx, tid, "", service.PageRequest{Limit: 3})
	must(t, err)
	rest, _, err := w.Svc.ListInvitations(ctx, tid, "", service.PageRequest{Limit: 3, Cursor: info.NextCursor})
	must(t, err)
	if len(list) != 3 || len(rest) != 1 {
		t.Fatalf("pages of %d and %d", len(list), len(rest))
	}
	for _, v := range append(list, rest...) {
		if v.Email != v.Status+"@example.com" || v.TokenHash != "" || (string(v.Fields["badge"]) == "42") != (v.Status == domain.InvitationPending) {
			t.Errorf("listed %+v with %v", v.Invitation, v.Fields)
		}
	}
	_, _, err = w.Svc.ListInvitations(ctx, tid, domain.InvitationPending, service.PageRequest{Limit: 1, Cursor: info.NextCursor})
	wantOnlyField(t, err, "cursor")
	_, _, err = w.Svc.ListInvitations(ctx, tid, "open", service.PageRequest{})
	wantOnlyField(t, err, "status")
}

// An invitation of another tenant answers like one that does not exist.
func TestInvitationOtherTenant(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	closed, _ := w.invite(service.InvitationInput{Email: "closed@example.com"}, rootMeta)
	must(t, w.Svc.RevokeInvitation(ctx, w.tenant.ID, closed.ID, rootMeta))
	other, _, _ := w.newTenant("globex")
	for name, call := range map[string]func(id string) error{
		"get": func(id string) error { _, err := w.Svc.GetInvitation(ctx, other.ID, id); return err },
		"resend": func(id string) error {
			_, _, err := w.Svc.ResendInvitation(ctx, other.ID, id, service.ResendInput{}, rootMeta)
			return err
		},
		"revoke": func(id string) error { return w.Svc.RevokeInvitation(ctx, other.ID, id, rootMeta) },
	} {
		for _, id := range []string{v.ID, closed.ID, "nope"} {
			if err := call(id); !reflect.DeepEqual(err, error(domain.ErrNotFound)) {
				t.Errorf("%s %s: got %v", name, id, err)
			}
		}
	}
	if got := w.invitationIDs(other.ID, ""); len(got) != 0 {
		t.Errorf("the other tenant lists %v", got)
	}
	// The same address in the other tenant replaces nothing here.
	_, _, err := w.Svc.CreateInvitation(ctx, other.ID, service.InvitationInput{Email: invitee}, rootMeta)
	must(t, err)
	w.wantToken("after all of it", token, v.ID)
	if n := len(w.auditEvents(other.ID, "invitation.resent")) + len(w.auditEvents(other.ID, "invitation.revoked")); n != 0 {
		t.Errorf("%d events in the other tenant", n)
	}
}

func TestInvitationMachineSenderRefused(t *testing.T) {
	w := newWorld(t, nil)
	v, token := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	for _, m := range []service.Meta{{}, {ActorType: "application", ActorID: w.app.ClientID}, {ActorType: "system", ActorID: "webhooks"},
		{ActorType: "anonymous"}, {ActorType: "user"}, {ActorType: "root"}} {
		_, _, err := w.Svc.CreateInvitation(ctx, w.tenant.ID, service.InvitationInput{Email: "new@example.com"}, m)
		wantErr(t, err, domain.ErrForbidden)
		_, _, err = w.Svc.ResendInvitation(ctx, w.tenant.ID, v.ID, service.ResendInput{}, m)
		wantErr(t, err, domain.ErrForbidden)
	}
	w.wantToken("after the refusals", token, v.ID)
	if got := w.invitationIDs(w.tenant.ID, ""); !slices.Equal(got, []string{v.ID}) {
		t.Errorf("invitations %v", got)
	}
}

func TestInvitationAuditHasNoSecrets(t *testing.T) {
	w, _ := newHookWorld(t)
	w.pokeHook(w.tenant.ID)
	tid := w.tenant.ID
	const name, value = "Grace Hopper-Unusual", "a value nobody else has"
	w.field("note", domain.UserFieldString, nil)
	secrets := []string{invitee, name, "Hopper", value}
	token := func(tok string) {
		secrets = append(secrets, tok, security.HashToken(tok))
	}
	v, _ := w.invite(service.InvitationInput{Name: ptr(name), Fields: sent("note", quoted(value))}, rootMeta)
	token(w.lastToken("chi_"))
	_, tok, err := w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{SendEmail: ptr(false)}, rootMeta)
	must(t, err)
	token(tok)
	_, tok = w.invite(service.InvitationInput{Name: ptr(name), Fields: sent("note", quoted(value)), SendEmail: ptr(false)}, rootMeta)
	token(tok)
	must(t, w.Svc.RevokeInvitation(ctx, tid, w.invitationIDs(tid, domain.InvitationPending)[0], rootMeta))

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
	for _, e := range w.trail(tid) {
		raw, err := json.Marshal(e)
		must(t, err)
		clean(e.Type, string(raw))
	}
	for _, o := range w.outbox() {
		clean(o.Type, o.Payload)
	}
	for typ, want := range map[string]int{"invitation.created": 4, "invitation.resent": 2, "invitation.revoked": 2} {
		if seen[typ] != want {
			t.Errorf("%d %s in the trail and the outbox, want %d", seen[typ], typ, want)
		}
	}
}

func TestPurgeInvitations(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	badge := w.field("badge", domain.UserFieldInteger, nil)
	hour := ptr(int64(3600))
	expiring, _ := w.invite(service.InvitationInput{ExpiresIn: hour, Fields: sent("badge", "42")}, rootMeta)
	pending, _ := w.invite(service.InvitationInput{Email: "pending@example.com", ExpiresIn: ptr(int64(2592000)), Fields: sent("badge", "42")}, rootMeta)
	// hasValue looks at a moment when nothing had expired, so that the store
	// does not hide the value.
	created := w.Clock.Now()
	hasValue := func(id string) bool {
		t.Helper()
		inv, err := w.Store.GetInvitation(ctx, tid, id, created)
		must(t, err)
		return inv.Fields[badge.ID] != nil
	}
	purge := func(want int) {
		t.Helper()
		n, err := w.Svc.PurgeExpired(ctx)
		must(t, err)
		if n != want {
			t.Errorf("purged %d, want %d", n, want)
		}
	}
	w.Clock.Advance(time.Hour - time.Second)
	purge(0)
	if !hasValue(expiring.ID) {
		t.Error("the values were cleared before the expiry")
	}
	w.Clock.Advance(time.Second) // now, not a day later
	purge(0)
	if hasValue(expiring.ID) || !hasValue(pending.ID) {
		t.Error("the values of the expired invitation stayed, or those of the other went")
	}
	w.Clock.Advance(domain.InvitationRetention - time.Second)
	purge(0)
	w.Clock.Advance(time.Second)
	purge(1)
	if _, err := w.Svc.GetInvitation(ctx, tid, expiring.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("30 days after the expiry: %v", err)
	}
	w.wantInvitationStatus("the other", pending.ID, domain.InvitationExpired)
}

func TestInvitationGrantsAdmin(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	boss, plain := w.role(tid, "boss", "doc:read", domain.PermissionAdmin), w.role(tid, "administrator", "doc:read")
	bosses, staff := w.groupWith("bosses", plain, boss), w.groupWith("staff", plain)
	other, _, _ := w.newTenant("globex")
	foreign := w.role(other.ID, "boss", domain.PermissionAdmin)
	check := func(what string, want bool, roles, groups []string) {
		t.Helper()
		got, err := service.InvitationGrantsAdmin(w.Svc, ctx, &domain.Invitation{TenantID: tid, RoleIDs: roles, GroupIDs: groups})
		must(t, err)
		if got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	check("nothing", false, nil, nil)
	check("other rights", false, []string{plain.ID}, []string{staff.ID})
	check("a role", true, []string{plain.ID, boss.ID}, nil)
	check("a group", true, nil, []string{staff.ID, bosses.ID})
	check("deleted ones", false, []string{"gone"}, []string{"gone"})
	check("deleted ones beside", true, []string{"gone", boss.ID}, []string{"gone"})
	check("another tenant", false, []string{foreign.ID}, nil)
	for name, c := range map[string]struct {
		in    service.InvitationInput
		admin bool
	}{
		"role@example.com":  {service.InvitationInput{RoleIDs: []string{boss.ID}}, true},
		"group@example.com": {service.InvitationInput{GroupIDs: []string{bosses.ID}}, true},
		"plain@example.com": {service.InvitationInput{RoleIDs: []string{plain.ID}, GroupIDs: []string{staff.ID}}, false},
	} {
		c.in.Email = name
		v, _ := w.invite(c.in, rootMeta)
		md := map[string]string{"mailed": "true"}
		if len(c.in.RoleIDs) > 0 {
			md["roles"] = c.in.RoleIDs[0]
		}
		if len(c.in.GroupIDs) > 0 {
			md["groups"] = c.in.GroupIDs[0]
		}
		w.wantEvent("invitation.created", v.ID, marked(md, c.admin))
	}

	// It is what they give now.
	must(t, w.Svc.UnassignGroupRole(ctx, tid, bosses.ID, boss.ID, meta))
	check("the group lost its role", false, nil, []string{bosses.ID})
	_, err := w.Svc.SetRolePermissions(ctx, tid, plain.ID, []string{domain.PermissionAdmin}, meta)
	must(t, err)
	check("the role gained the right", true, []string{plain.ID}, nil)
	check("the group's role gained the right", true, nil, []string{staff.ID})
}

func TestSenderIsAdmin(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	boss, plain := w.role(tid, "boss", domain.PermissionAdmin), w.role(tid, "plain", "doc:read")
	bosses := w.groupWith("bosses", boss)
	check := func(what string, want bool, inv domain.Invitation) {
		t.Helper()
		if inv.TenantID == "" {
			inv.TenantID = tid
		}
		got, err := service.SenderIsAdmin(w.Svc, ctx, &inv)
		must(t, err)
		if got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	by := func(u *domain.User) domain.Invitation {
		return domain.Invitation{InvitedByType: "user", InvitedBy: u.ID}
	}
	user := func(name string) *domain.User { return w.register(name + "@example.com") }

	check("the root key", true, domain.Invitation{InvitedByType: "root", InvitedBy: "admin-key"})
	check("no user", false, domain.Invitation{InvitedByType: "user", InvitedBy: "nope"})

	direct, grouped := user("direct"), user("grouped")
	must(t, w.Svc.AssignRole(ctx, tid, direct.ID, plain.ID, meta))
	check("other rights", false, by(direct))
	must(t, w.Svc.AssignRole(ctx, tid, direct.ID, boss.ID, meta))
	check("a direct role", true, by(direct))
	w.join(grouped, bosses)
	check("through a group only", true, by(grouped))
	for _, typ := range []string{"application", "system", "anonymous", ""} {
		check("actor type "+typ, false, domain.Invitation{InvitedByType: typ, InvitedBy: direct.ID})
	}
	other, _, _ := w.newTenant("globex")
	check("an administrator of another tenant", false, domain.Invitation{TenantID: other.ID, InvitedByType: "user", InvitedBy: direct.ID})

	must(t, w.Svc.UnassignRole(ctx, tid, direct.ID, boss.ID, meta))
	check("the role was taken away", false, by(direct))
	w.leave(grouped, bosses)
	check("left the group", false, by(grouped))
	w.join(grouped, bosses)
	must(t, w.Svc.UnassignGroupRole(ctx, tid, bosses.ID, boss.ID, meta))
	check("the group lost the role", false, by(grouped))
	must(t, w.Svc.AssignGroupRole(ctx, tid, bosses.ID, boss.ID, meta))
	check("the group has it again", true, by(grouped))
	_, err := w.Svc.UpdateUser(ctx, tid, grouped.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
	must(t, err)
	check("disabled", false, by(grouped))
	must(t, w.Svc.DeleteUser(ctx, tid, grouped.ID, meta))
	check("deleted", false, by(grouped))
}

// invitationStore fails the calls that a test names.
type invitationStore struct {
	failReadStore
	write  error  // of create, resend and revoke
	before func() // runs before a resend
}

func (s *invitationStore) CreateInvitation(c context.Context, inv *domain.Invitation) (string, error) {
	if s.write != nil {
		return "", s.write
	}
	return s.Store.CreateInvitation(c, inv)
}

func (s *invitationStore) ResendInvitation(c context.Context, inv *domain.Invitation, oldHash string) error {
	if s.write != nil {
		return s.write
	}
	if s.before != nil {
		s.before()
	}
	return s.Store.ResendInvitation(c, inv, oldHash)
}

func (s *invitationStore) RevokeInvitation(c context.Context, tenantID, id string, at time.Time) error {
	if s.write != nil {
		return s.write
	}
	return s.Store.RevokeInvitation(c, tenantID, id, at)
}

func (s *invitationStore) DeleteExpired(c context.Context, before time.Time) (int, error) {
	if err := s.check("DeleteExpired"); err != nil {
		return 0, err
	}
	return s.Store.DeleteExpired(c, before)
}

func (s *invitationStore) PurgeInvitations(c context.Context, now time.Time) (int, error) {
	if err := s.check("PurgeInvitations"); err != nil {
		return 0, err
	}
	return s.Store.PurgeInvitations(c, now)
}

func newInvitationStoreWorld(t *testing.T) (*world, *invitationStore) {
	t.Helper()
	st := &invitationStore{failReadStore: failReadStore{Store: memory.New()}}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st
}

// What the answer, the mail and the audit event need is read before the write,
// and a write that fails sends and records nothing.
func TestInvitationFailuresLeaveNothing(t *testing.T) {
	w, st := newInvitationStoreWorld(t)
	tid := w.tenant.ID
	in := service.InvitationInput{Email: "new@example.com", RoleIDs: []string{w.role(tid, "editor").ID}, GroupIDs: []string{w.group(tid, "staff").ID}}
	v, token := w.invite(service.InvitationInput{RoleIDs: in.RoleIDs, GroupIDs: in.GroupIDs, SendEmail: ptr(false)}, rootMeta)
	calls := map[string]func() error{
		"create": func() error { _, _, err := w.Svc.CreateInvitation(ctx, tid, in, rootMeta); return err },
		"resend": func() error {
			_, _, err := w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{}, rootMeta)
			return err
		},
		"revoke": func() error { return w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta) },
	}
	check := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", what, err, want)
		}
		w.wantToken(what, token, v.ID)
		if got := w.invitationIDs(tid, ""); !slices.Equal(got, []string{v.ID}) || len(w.Mail.Messages) != 0 ||
			w.events("invitation.created") != 1 || w.events("invitation.resent")+w.events("invitation.revoked") != 0 {
			t.Errorf("%s left something: %v, %d mails", what, got, len(w.Mail.Messages))
		}
	}
	for _, read := range []string{"GetRole", "GetGroup", "ListGroupRoles"} {
		st.fail = read
		for _, name := range []string{"create", "resend"} {
			check(name+" with a failing "+read, calls[name](), errRead)
		}
		st.fail = ""
	}
	for name, call := range calls {
		st.write = errRead
		check(name+" that fails", call(), errRead)
		st.write = store.ErrInvitationBusy
		check(name+" while it is being accepted", call(), domain.ErrInvitationInProgress)
		st.write = nil
	}
	st.write = domain.ErrConflict
	err := calls["create"]()
	check("a race of creates", err, domain.ErrConflict)
	if errors.Is(err, domain.ErrEmailTaken) || err.Error() == domain.ErrConflict.Error() {
		t.Errorf("a race of creates answers %v", err)
	}
	st.write = nil
	for _, name := range slices.Sorted(maps.Keys(calls)) { // create, resend, revoke
		must(t, calls[name]())
	}
}

// Of two resends at once one succeeds, and the token that it sent works.
func TestResendInvitationRace(t *testing.T) {
	w, st := newInvitationStoreWorld(t)
	v, _ := w.invite(service.InvitationInput{SendEmail: ptr(false)}, rootMeta)
	resend := func() (string, error) {
		_, token, err := w.Svc.ResendInvitation(ctx, w.tenant.ID, v.ID, service.ResendInput{SendEmail: ptr(false)}, rootMeta)
		return token, err
	}
	var first string
	st.before = func() {
		st.before = nil
		var err error
		first, err = resend()
		must(t, err)
	}
	token, err := resend()
	wantCode(t, err, domain.KindConflict, "conflict")
	if token != "" {
		t.Error("the loser has a token")
	}
	w.wantToken("the winner's", first, v.ID)

	st.before = func() {
		st.before = nil
		must(t, w.Svc.RevokeInvitation(ctx, w.tenant.ID, v.ID, rootMeta))
	}
	_, err = resend()
	wantErr(t, err, domain.ErrInvitationClosed)
	if n := w.events("invitation.resent"); n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

// Expired field values are cleared also when the rest of the purge fails.
func TestPurgeInvitationsAfterAFailure(t *testing.T) {
	w, st := newInvitationStoreWorld(t)
	v, _ := w.invite(service.InvitationInput{ExpiresIn: ptr(int64(3600))}, rootMeta)
	w.Clock.Advance(time.Hour + domain.InvitationRetention)
	st.fail = "DeleteExpired"
	n, err := w.Svc.PurgeExpired(ctx)
	if n != 1 || !errors.Is(err, errRead) {
		t.Errorf("purged %d with error %v", n, err)
	}
	if _, err := w.Svc.GetInvitation(ctx, w.tenant.ID, v.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("after the purge: %v", err)
	}
}

// An invitation purge that fails is reported, with what the rest deleted.
func TestPurgeReportsFailedInvitations(t *testing.T) {
	w, st := newInvitationStoreWorld(t)
	w.register("ada@example.com") // leaves a verification token
	w.Clock.Advance(72 * time.Hour)
	st.fail = "PurgeInvitations"
	if n, err := w.Svc.PurgeExpired(ctx); n == 0 || !errors.Is(err, errRead) {
		t.Errorf("purged %d with error %v", n, err)
	}
}

type failingMail struct{}

func (failingMail) Send(context.Context, mailer.Message) error { return errors.New("no relay") }

// newInvitationLogWorld is a world with the given mailer and a log, of every
// level, that the test can read.
func newInvitationLogWorld(t *testing.T, mail mailer.Mailer, mods ...func(*service.Options)) (*world, *bytes.Buffer) {
	t.Helper()
	var opt service.Options
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) { opt = *o })
	opt.Clock = env.Clock.Now
	for _, mod := range mods {
		mod(&opt)
	}
	logs := &bytes.Buffer{}
	svc, err := service.New(env.Store, testutil.KeyRing(t), mail, opt,
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must(t, err)
	env.Svc = svc
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, logs
}

// wantNoSecrets looks for secrets in the log, whatever their case, and empties it.
func wantNoSecrets(t *testing.T, what string, logs *bytes.Buffer, secrets ...string) {
	t.Helper()
	text := strings.ToLower(logs.String())
	logs.Reset()
	for _, s := range secrets {
		if s == "" || strings.Contains(text, strings.ToLower(s)) {
			t.Errorf("%s: the log holds %q: %s", what, s, text)
		}
	}
}

// Neither a call that works nor a mail that fails puts anything of the person or
// the token in the log, and a mail that fails does not fail the call.
func TestInvitationLogHasNoSecrets(t *testing.T) {
	const name, value = "Grace Hopper-Unusual", "a value nobody else has"
	for what, mail := range map[string]mailer.Mailer{"mail works": &mailer.Recorder{}, "mail fails": failingMail{}} {
		w, logs := newInvitationLogWorld(t, mail)
		w.field("note", domain.UserFieldString, nil)
		tid := w.tenant.ID
		secrets := []string{invitee, name, "Hopper", value, "chi_"}
		in := service.InvitationInput{Name: ptr(name), Fields: sent("note", quoted(value))}
		v, _ := w.invite(in, rootMeta)
		secrets = append(secrets, w.storedInvitation(v.ID).TokenHash)
		_, _, err := w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{}, rootMeta)
		must(t, err)
		secrets = append(secrets, w.storedInvitation(v.ID).TokenHash)
		in.SendEmail = ptr(false)
		v, _ = w.invite(in, rootMeta)
		must(t, w.Svc.RevokeInvitation(ctx, tid, v.ID, rootMeta))
		_, _, err = w.Svc.ResendInvitation(ctx, tid, v.ID, service.ResendInput{}, rootMeta)
		wantErr(t, err, domain.ErrInvitationClosed)
		if n := strings.Count(logs.String(), "email delivery failed"); (n == 2) != (what == "mail fails") {
			t.Errorf("%s: %d failed mails in the log", what, n)
		}
		wantNoSecrets(t, what, logs, secrets...)
	}
}

// A damaged value in an invitation does not stop an administrator: the answer
// leaves it out, and the log names the invitation and the field.
func TestDamagedValueInAnInvitation(t *testing.T) {
	w, logs := newInvitationLogWorld(t, &mailer.Recorder{})
	tid, now := w.tenant.ID, w.Clock.Now()
	secret, good := w.field("secret", domain.UserFieldInteger, nil), w.field("good", domain.UserFieldInteger, nil)
	_, err := w.Store.CreateInvitation(ctx, &domain.Invitation{ID: "damaged", TenantID: tid, Email: invitee, TokenHash: "old", InvitedByType: "root",
		InvitedBy: "admin-key", Fields: raws{secret.ID: json.RawMessage("7654321.5"), good.ID: json.RawMessage("1")}, ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now})
	must(t, err)
	for what, call := range map[string]func() (*service.InvitationView, error){
		"get": func() (*service.InvitationView, error) { return w.Svc.GetInvitation(ctx, tid, "damaged") },
		"list": func() (*service.InvitationView, error) {
			list, _, err := w.Svc.ListInvitations(ctx, tid, "", service.PageRequest{})
			must(t, err)
			return list[0], nil
		},
		"resend": func() (*service.InvitationView, error) {
			v, _, err := w.Svc.ResendInvitation(ctx, tid, "damaged", service.ResendInput{}, rootMeta)
			return v, err
		},
	} {
		logs.Reset()
		v, err := call()
		must(t, err)
		wantValues(t, what, v.Fields, map[string]string{"good": "1"})
		if text := logs.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "invitation_id=damaged field_id="+secret.ID) || strings.Contains(text, "7654321") {
			t.Errorf("%s: the log %s", what, text)
		}
	}
	must(t, w.Svc.RevokeInvitation(ctx, tid, "damaged", rootMeta))
}
