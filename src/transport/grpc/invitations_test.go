package grpcapi_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// invite creates an invitation without mail and returns its token too.
func (h *harness) invite(req *chabipb.CreateInvitationRequest) (*chabipb.Invitation, string) {
	h.t.Helper()
	req.SendEmail = proto.Bool(false)
	r := must(h.invites.CreateInvitation(h.root(), req))(h.t)
	if !strings.HasPrefix(r.GetToken(), "chi_") || r.GetInvitation().GetMailed() {
		h.t.Fatalf("no token for an invitation that is not mailed: %v", r)
	}
	h.note("invitation token", r.GetToken())
	return r.GetInvitation(), r.GetToken()
}

// mailedInvitation reads the token from the last email to the address.
func (h *harness) mailedInvitation(email string) string {
	h.t.Helper()
	msg, ok := h.env.Mail.Last(email)
	if !ok || !strings.Contains(msg.Body, "chi_") {
		h.t.Fatal("no invitation email")
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "chi_"):])[0]
	h.note("invitation token", token)
	return token
}

func (h *harness) startInvitation(ctx context.Context, token string) (*chabipb.StartOPAQUEInvitationResponse, error) {
	return h.auth.StartOPAQUEInvitation(ctx, &chabipb.StartOPAQUEInvitationRequest{Token: token, RegistrationRequest: paketest.RegistrationRequest()})
}

func (h *harness) finishInvitation(ctx context.Context, token, id string, record []byte) (*chabipb.FinishOPAQUEInvitationResponse, error) {
	return h.auth.FinishOPAQUEInvitation(ctx, &chabipb.FinishOPAQUEInvitationRequest{Token: token, RegistrationId: id, Record: record})
}

func (h *harness) getInvitation(tenantID, id string) *chabipb.Invitation {
	h.t.Helper()
	return must(h.invites.GetInvitation(h.root(), &chabipb.GetInvitationRequest{TenantId: tenantID, Id: id}))(h.t).GetInvitation()
}

// personRPC is one of the four RPCs of the invited person, with a request that
// is right but for what a test makes wrong.
type personRPC struct {
	name string
	call func(h *harness, ctx context.Context, c client, token string) error
}

var personRPCs = []personRPC{
	{"InspectInvitation", func(h *harness, ctx context.Context, c client, token string) error {
		return second(h.auth.InspectInvitation(ctx, &chabipb.InspectInvitationRequest{ClientId: c.id, ClientSecret: c.secret, Token: token}))
	}},
	// The password is bad: a bad token must be refused before it.
	{"AcceptInvitation", func(h *harness, ctx context.Context, c client, token string) error {
		return second(h.auth.AcceptInvitation(ctx, &chabipb.AcceptInvitationRequest{ClientId: c.id, ClientSecret: c.secret, Token: token, Password: "x"}))
	}},
	{"StartOPAQUEInvitation", func(h *harness, ctx context.Context, c client, token string) error {
		return second(h.auth.StartOPAQUEInvitation(ctx, &chabipb.StartOPAQUEInvitationRequest{ClientId: c.id, ClientSecret: c.secret, Token: token,
			RegistrationRequest: paketest.RegistrationRequest()}))
	}},
	{"FinishOPAQUEInvitation", func(h *harness, ctx context.Context, c client, token string) error {
		return second(h.auth.FinishOPAQUEInvitation(ctx, &chabipb.FinishOPAQUEInvitationRequest{ClientId: c.id, ClientSecret: c.secret, Token: token,
			RegistrationId: "x", Record: []byte("rec:x")}))
	}},
}

func TestInvitationsOverGRPC(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	h.closeSignUp(tid)
	h.declare(tid)
	role := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "reader"}))(t).GetRole().GetId()
	group := must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "crew"}))(t).GetGroup().GetId()
	now := h.env.Clock.Now()

	made := must(h.invites.CreateInvitation(h.root(), &chabipb.CreateInvitationRequest{TenantId: tid, Email: "Grace@Example.com", Name: strp("Grace"),
		RoleIds: []string{role, role}, GroupIds: []string{group}, Fields: bothValues, ExpiresInSeconds: proto.Int64(7200)}))(t)
	if made.Token != nil {
		t.Fatal("the answer has a token that was mailed")
	}
	inv := made.GetInvitation()
	want := &chabipb.Invitation{Id: inv.GetId(), TenantId: tid, Email: "grace@example.com", Name: "Grace", Status: "pending",
		RoleIds: []string{role}, GroupIds: []string{group}, Fields: bothValues, InvitedByType: "root", InvitedBy: inv.GetInvitedBy(), Mailed: true,
		ExpiresAt: timestamppb.New(now.Add(2 * time.Hour)), CreatedAt: timestamppb.New(now), UpdatedAt: timestamppb.New(now)}
	if inv.GetId() == "" || inv.GetInvitedBy() == "" || !proto.Equal(inv, want) {
		t.Fatalf("created %v\nwant %v", inv, want)
	}
	if inv.UserId != nil || inv.ClosedAt != nil {
		t.Fatalf("an open invitation has a user or an end: %v", inv)
	}
	if got := h.getInvitation(tid, inv.GetId()); !proto.Equal(got, want) {
		t.Fatalf("read %v\nwant %v", got, want)
	}
	if l := must(h.invites.ListInvitations(h.root(), &chabipb.ListInvitationsRequest{TenantId: tid}))(t); l.GetTotal() != 1 || len(l.GetInvitations()) != 1 ||
		!proto.Equal(l.GetInvitations()[0], want) || l.GetNextCursor() != "" {
		t.Fatalf("list: %v", l)
	}

	// Resend: another token, another lifetime.
	first := h.mailedInvitation("grace@example.com")
	h.env.Clock.Advance(time.Minute)
	again := must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: inv.GetId(), ExpiresInSeconds: proto.Int64(3600)}))(t)
	want.UpdatedAt, want.ExpiresAt = timestamppb.New(now.Add(time.Minute)), timestamppb.New(now.Add(61*time.Minute))
	if again.Token != nil || !proto.Equal(again.GetInvitation(), want) {
		t.Fatalf("resent %v\nwant %v", again, want)
	}
	token := h.mailedInvitation("grace@example.com")
	expect(t, personRPCs[0].call(h, h.ctx(), c, first), codes.InvalidArgument, "invalid_verification_token")

	info := must(h.auth.InspectInvitation(h.basic(c), &chabipb.InspectInvitationRequest{Token: token}))(t)
	if !proto.Equal(info, &chabipb.InspectInvitationResponse{TenantName: "acme", Email: "grace@example.com", Name: "Grace", ExpiresAt: want.GetExpiresAt()}) {
		t.Fatalf("inspected: %v", info)
	}

	// A refused password does not use the token up.
	_, err := h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: "x"})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["password"] == "" {
		t.Fatalf("refused without naming the password: %v", md)
	}
	u := must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password}))(t).GetUser()
	if u.GetEmail() != "grace@example.com" || u.GetName() != "Grace" || u.GetTenantId() != tid || !u.GetEmailVerified() || u.GetStatus() != "active" ||
		!maps.EqualFunc(u.GetFields(), visibleValue, func(a, b *chabipb.FieldValue) bool { return proto.Equal(a, b) }) {
		t.Fatalf("the new user: %v", u)
	}
	if r := must(h.users.ListUserRoles(h.root(), &chabipb.ListUserRolesRequest{TenantId: tid, UserId: u.GetId()}))(t).GetRoles(); len(r) != 1 || r[0].GetId() != role {
		t.Fatalf("roles: %v", r)
	}
	if g := must(h.groups.ListUserGroups(h.root(), &chabipb.ListUserGroupsRequest{TenantId: tid, UserId: u.GetId()}))(t).GetGroups(); len(g) != 1 || g[0].GetId() != group {
		t.Fatalf("groups: %v", g)
	}
	must(h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "grace@example.com", Password: password}))(t)

	closed := h.getInvitation(tid, inv.GetId())
	if closed.GetStatus() != "accepted" || closed.GetUserId() != u.GetId() || closed.ClosedAt == nil || len(closed.GetFields()) != 0 {
		t.Fatalf("after accepting: %v", closed)
	}
	for typ, target := range map[string]string{"invitation.created": inv.GetId(), "invitation.resent": inv.GetId(), "invitation.accepted": inv.GetId(), "user.registered": u.GetId()} {
		e := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: typ}))(t).GetEvents()
		if len(e) != 1 || e[0].GetTargetId() != target || e[0].GetRequestId() == "" || e[0].GetIp() != "bufconn" {
			t.Errorf("%s: %v", typ, e)
		}
	}
}

func TestInvitationOPAQUE(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	h.closeSignUp(tid)
	h.declare(tid)
	inv, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "ada@example.com", Name: strp("Ada"), Fields: bothValues})
	_, other := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com"})
	id, record := h.registered(must(h.auth.StartOPAQUEInvitation(h.basic(c), &chabipb.StartOPAQUEInvitationRequest{Token: token,
		RegistrationRequest: paketest.RegistrationRequest(), Fields: map[string]*chabipb.FieldValue{"visible_field": text("mine")}}))(t))
	// The registration belongs to the token it was started with.
	_, err := h.finishInvitation(h.basic(c), other, id, record)
	expect(t, err, codes.InvalidArgument, "invalid_input")
	u := must(h.finishInvitation(h.basic(c), token, id, record))(t).GetUser()
	if u.GetEmail() != "ada@example.com" || u.GetName() != "Ada" || u.GetEmailVerified() || len(u.GetFields()) != 1 || u.GetFields()["visible_field"].GetStringValue() != "mine" {
		t.Fatalf("the new user: %v", u)
	}
	if got := h.getInvitation(tid, inv.GetId()); got.GetUserId() != u.GetId() {
		t.Fatalf("after accepting: %v", got)
	}
	h.opaqueSignIn(c, "ada@example.com")
	_, err = h.finishInvitation(h.basic(c), token, id, record)
	expect(t, err, codes.InvalidArgument, "invalid_verification_token")
}

// An absent name keeps the invitation's, an empty one replaces it with none.
func TestInvitationNamePresence(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	for i, row := range []struct {
		how              string
		invited, sent    *string
		inInvite, inUser string
	}{
		{"absent, absent", nil, nil, "", ""},
		{"empty, absent", strp(""), nil, "", ""},
		{"set, absent", strp("Grace"), nil, "Grace", "Grace"},
		{"set, empty", strp("Grace"), strp(""), "Grace", ""},
		{"set, set", strp("Grace"), strp("Amazing"), "Grace", "Amazing"},
		{"absent, set", nil, strp("Amazing"), "", "Amazing"},
	} {
		for _, opaque := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, opaque %v", row.how, opaque), func(t *testing.T) {
				inv, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: fmt.Sprintf("u%d-%v@example.com", i, opaque), Name: row.invited})
				if inv.GetName() != row.inInvite {
					t.Fatalf("invited as %q, want %q", inv.GetName(), row.inInvite)
				}
				var u *chabipb.User
				if opaque {
					id, record := h.registered(must(h.auth.StartOPAQUEInvitation(h.basic(c), &chabipb.StartOPAQUEInvitationRequest{Token: token, Name: row.sent,
						RegistrationRequest: paketest.RegistrationRequest()}))(t))
					u = must(h.finishInvitation(h.basic(c), token, id, record))(t).GetUser()
				} else {
					u = must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password, Name: row.sent}))(t).GetUser()
				}
				if u.GetName() != row.inUser {
					t.Fatalf("the user is %q, want %q", u.GetName(), row.inUser)
				}
			})
		}
	}
}

// Absent and true mail the token and leave it out of the answer; false gives it
// to the caller and mails nothing.
func TestInvitationSendEmailPresence(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	for name, send := range map[string]*bool{"absent": nil, "true": proto.Bool(true), "false": proto.Bool(false)} {
		t.Run(name, func(t *testing.T) {
			email, mails := name+"@example.com", send == nil || *send
			made := must(h.invites.CreateInvitation(h.root(), &chabipb.CreateInvitationRequest{TenantId: tid, Email: email, SendEmail: send}))(t)
			_, mailed := h.env.Mail.Last(email)
			if mailed != mails || made.GetInvitation().GetMailed() != mails || (made.Token == nil) != mails {
				t.Fatalf("created %v, mailed %v; want mailed %v", made, mailed, mails)
			}
			// The resend decides for itself, whatever the create did.
			for _, before := range []*bool{proto.Bool(false), proto.Bool(true)} {
				must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: made.GetInvitation().GetId(), SendEmail: before}))(t)
				last, _ := h.env.Mail.Last(email)
				again := must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: made.GetInvitation().GetId(), SendEmail: send}))(t)
				now, _ := h.env.Mail.Last(email)
				if (now.Body != last.Body) != mails || again.GetInvitation().GetMailed() != mails || (again.Token == nil) != mails {
					t.Fatalf("resent after %v: %v, new mail %v; want mailed %v", *before, again, now.Body != last.Body, mails)
				}
			}
		})
	}
}

func TestInvitationLifetime(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	inv, _ := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "ada@example.com"})
	for name, call := range map[string]func(*int64) (*chabipb.Invitation, error){
		"create": func(s *int64) (*chabipb.Invitation, error) {
			r, err := h.invites.CreateInvitation(h.root(), &chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com", ExpiresInSeconds: s})
			return r.GetInvitation(), err
		},
		"resend": func(s *int64) (*chabipb.Invitation, error) {
			r, err := h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: inv.GetId(), ExpiresInSeconds: s})
			return r.GetInvitation(), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			// 0 is a lifetime that is too short, not an absent one.
			for _, bad := range []int64{-1, 0, 3599, 2592001} {
				_, err := call(&bad)
				if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["expires_in_seconds"] == "" {
					t.Errorf("%d: refused without naming expires_in_seconds: %v", bad, md)
				}
			}
			for want, s := range map[time.Duration]*int64{7 * 24 * time.Hour: nil, time.Hour: proto.Int64(3600), 30 * 24 * time.Hour: proto.Int64(2592000)} {
				if got := must(call(s))(t).GetExpiresAt().AsTime().Sub(h.env.Clock.Now()); got != want {
					t.Errorf("lifetime %v, want %v", got, want)
				}
			}
		})
	}
}

// What the person sends: an absent field stays, null clears, a value replaces.
func TestInvitationFieldPresence(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	h.declare(tid)
	must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "team", Label: "x", Type: "integer",
		Edit: strp("user"), RequiredAtSignUp: proto.Bool(true)}))(t)
	null := &chabipb.FieldValue{Kind: &chabipb.FieldValue_NullValue{}}
	given := map[string]*chabipb.FieldValue{"visible_field": text("given"), "hidden_field": text("HIDDEN-CANARY"), "team": number(7)}
	type sent map[string]*chabipb.FieldValue
	for name, row := range map[string]struct {
		sent    sent
		want    string // the visible field and the team
		refused string
	}{
		"absent":         {nil, `"given" 7`, ""},
		"set":            {sent{"visible_field": text("mine"), "team": number(8)}, `"mine" 8`, ""},
		"null":           {sent{"visible_field": null}, `"" 7`, ""},
		"required null":  {sent{"team": null}, "", "fields.team"},
		"administrators": {sent{"hidden_field": text("x")}, "", "fields.hidden_field"},
		"no kind":        {sent{"visible_field": {}}, "", "fields.visible_field"},
	} {
		for _, opaque := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, opaque %v", name, opaque), func(t *testing.T) {
				_, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Fields: given,
					Email: fmt.Sprintf("%s-%v@example.com", strings.ReplaceAll(name, " ", "-"), opaque)})
				accept := func() (*chabipb.User, error) {
					if !opaque {
						r, err := h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password, Fields: row.sent})
						return r.GetUser(), err
					}
					r, err := h.auth.StartOPAQUEInvitation(h.basic(c), &chabipb.StartOPAQUEInvitationRequest{Token: token, Fields: row.sent,
						RegistrationRequest: paketest.RegistrationRequest()})
					if err != nil {
						return nil, err
					}
					id, record := h.registered(r)
					f, err := h.finishInvitation(h.basic(c), token, id, record)
					return f.GetUser(), err
				}
				u, err := accept()
				if row.refused != "" {
					if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md[row.refused] == "" {
						t.Fatalf("refused without naming %s: %v", row.refused, md)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := fmt.Sprintf("%q %d", u.GetFields()["visible_field"].GetStringValue(), u.GetFields()["team"].GetIntegerValue()); got != row.want {
					t.Errorf("fields %v, want %s", u.GetFields(), row.want)
				}
				all := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: u.GetId()}))(t).GetUser().GetFields()
				if all["hidden_field"].GetStringValue() != "HIDDEN-CANARY" {
					t.Errorf("the administrator's value is gone: %v", all)
				}
			})
		}
	}
}

// Every token that does not work gets the same answer, message and metadata
// included, and before the password is looked at.
func TestInvitationBadTokensLookTheSame(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	otherID, _ := h.tenant("beta")
	invite := func(tenantID, email string) (*chabipb.Invitation, string) {
		return h.invite(&chabipb.CreateInvitationRequest{TenantId: tenantID, Email: email, ExpiresInSeconds: proto.Int64(3600)})
	}
	_, expired := invite(tid, "expired@example.com")
	h.env.Clock.Advance(time.Hour)
	_, used := invite(tid, "used@example.com")
	must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: used, Password: password}))(t)
	gone, revoked := invite(tid, "revoked@example.com")
	must(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: gone.GetId()}))(t)
	_, replaced := invite(tid, "replaced@example.com")
	invite(tid, "replaced@example.com")
	resent, before := invite(tid, "resent@example.com")
	must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: resent.GetId()}))(t)
	_, foreign := invite(otherID, "foreign@example.com")

	message := ""
	for name, token := range map[string]string{"empty": "", "unknown": "chi_x", "expired": expired, "used": used, "revoked": revoked,
		"replaced": replaced, "resent": before, "another tenant's": foreign} {
		for _, rpc := range personRPCs {
			t.Run(rpc.name+"/"+name, func(t *testing.T) {
				err := rpc.call(h, h.ctx(), c, token)
				md := expect(t, err, codes.InvalidArgument, "invalid_verification_token")
				if message == "" {
					message = status.Convert(err).Message()
				}
				if status.Convert(err).Message() != message || len(md) != 1 || md["request_id"] == "" {
					t.Fatalf("told apart: %v %v, want %q", err, md, message)
				}
			})
		}
	}
}

// inviteStore can make one operation fail or panic.
type inviteStore struct {
	store.Store
	fault atomic.Pointer[inviteFault]
}

type inviteFault struct {
	op    string
	err   error
	panic string
}

func (s *inviteStore) meet(op string) error {
	f := s.fault.Load()
	if f == nil || f.op != op {
		return nil
	}
	if f.panic != "" {
		panic(f.panic)
	}
	return f.err
}

func (s *inviteStore) CreateInvitation(ctx context.Context, inv *domain.Invitation) (string, error) {
	if err := s.meet("create"); err != nil {
		return "", err
	}
	return s.Store.CreateInvitation(ctx, inv)
}

func (s *inviteStore) ResendInvitation(ctx context.Context, inv *domain.Invitation, oldHash string) error {
	if err := s.meet("resend"); err != nil {
		return err
	}
	return s.Store.ResendInvitation(ctx, inv, oldHash)
}

func (s *inviteStore) RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error {
	if err := s.meet("revoke"); err != nil {
		return err
	}
	return s.Store.RevokeInvitation(ctx, tenantID, id, at)
}

func (s *inviteStore) GetInvitationByTokenHash(ctx context.Context, hash string, now time.Time) (*domain.Invitation, error) {
	if err := s.meet("find"); err != nil {
		return nil, err
	}
	return s.Store.GetInvitationByTokenHash(ctx, hash, now)
}

func (s *inviteStore) AcceptInvitation(ctx context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	if err := s.meet("accept"); err != nil {
		return store.InvitationOutcome{}, err
	}
	return s.Store.AcceptInvitation(ctx, a)
}

func TestInvitationCodes(t *testing.T) {
	st := &inviteStore{Store: memory.New()}
	h := newHarness(t, func(s *setup) { withOPAQUE(true)(s); s.store = st })
	tid, c := h.tenant("acme")
	h.user(c, "taken@example.com")
	create := func(req *chabipb.CreateInvitationRequest) error {
		req.TenantId = tid
		if req.Email == "" {
			req.Email = "ada@example.com"
		}
		return second(h.invites.CreateInvitation(h.root(), req))
	}
	resend := func(id string) error {
		return second(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: id}))
	}
	revoke := func(id string) error {
		return second(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: id}))
	}

	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprint(i)
	}
	for field, req := range map[string]*chabipb.CreateInvitationRequest{
		"email": {Email: "nobody"}, "name": {Name: strp("a\nb")}, "role_ids": {RoleIds: []string{"unknown"}}, "group_ids": {GroupIds: many},
		"fields.nope": {Fields: map[string]*chabipb.FieldValue{"nope": text("x")}},
	} {
		if md := expect(t, create(req), codes.InvalidArgument, "validation_failed"); md[field] == "" {
			t.Errorf("refused without naming %s: %v", field, md)
		}
	}
	_, err := h.invites.ListInvitations(h.root(), &chabipb.ListInvitationsRequest{TenantId: tid, Status: "open"})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["status"] == "" {
		t.Errorf("refused without naming the status: %v", md)
	}

	expect(t, create(&chabipb.CreateInvitationRequest{Email: "taken@example.com"}), codes.AlreadyExists, "email_taken")
	_, err = h.invites.CreateInvitation(h.root(), &chabipb.CreateInvitationRequest{TenantId: "unknown", Email: "ada@example.com"})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.invites.GetInvitation(h.root(), &chabipb.GetInvitationRequest{TenantId: tid, Id: "unknown"})
	expect(t, err, codes.NotFound, "not_found")
	expect(t, resend("unknown"), codes.NotFound, "not_found")
	expect(t, revoke("unknown"), codes.NotFound, "not_found")

	inv, _ := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "closed@example.com"})
	if err := revoke(inv.GetId()); err != nil {
		t.Fatal(err)
	}
	if got := h.getInvitation(tid, inv.GetId()); got.GetStatus() != "revoked" || got.ClosedAt == nil || got.UserId != nil {
		t.Fatalf("revoked: %v", got)
	}
	expect(t, revoke(inv.GetId()), codes.AlreadyExists, "invitation_closed")
	expect(t, resend(inv.GetId()), codes.AlreadyExists, "invitation_closed")

	// The address got an account after the invitation.
	inv, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "late@example.com"})
	h.user(c, "late@example.com")
	expect(t, resend(inv.GetId()), codes.AlreadyExists, "email_taken")
	accept := func(token string) error {
		return second(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password}))
	}
	expect(t, accept(token), codes.AlreadyExists, "email_taken")
	expect(t, second(h.startInvitation(h.basic(c), token)), codes.AlreadyExists, "email_taken")
	// The store says ErrNotFound when another call changed the pending invitation.
	pending, _ := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "pending@example.com"})
	for op, call := range map[string]func(string) error{"resend": resend, "revoke": revoke} {
		st.fault.Store(&inviteFault{op: op, err: store.ErrInvitationBusy})
		expect(t, call(pending.GetId()), codes.AlreadyExists, "invitation_in_progress")
		st.fault.Store(&inviteFault{op: op, err: domain.ErrNotFound})
		expect(t, call(pending.GetId()), codes.AlreadyExists, "conflict")
	}
	st.fault.Store(nil)
	_, late := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "slow@example.com"})
	id, record := h.registered(must(h.startInvitation(h.basic(c), late))(t))
	st.fault.Store(&inviteFault{op: "accept", err: store.ErrInvitationBusy})
	expect(t, second(h.finishInvitation(h.basic(c), late, id, record)), codes.AlreadyExists, "invitation_in_progress")
	st.fault.Store(nil)
	h.user(c, "slow@example.com")
	expect(t, second(h.finishInvitation(h.basic(c), late, id, record)), codes.AlreadyExists, "email_taken")

	// What only other calls at the same moment can cause.
	_, token = h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "busy@example.com"})
	st.fault.Store(&inviteFault{op: "accept", err: store.ErrInvitationBusy})
	expect(t, accept(token), codes.AlreadyExists, "invitation_in_progress")
	st.fault.Store(&inviteFault{op: "create", err: store.ErrInvitationBusy})
	expect(t, create(&chabipb.CreateInvitationRequest{}), codes.AlreadyExists, "invitation_in_progress")
	st.fault.Store(&inviteFault{op: "create", err: domain.ErrConflict})
	expect(t, create(&chabipb.CreateInvitationRequest{}), codes.AlreadyExists, "conflict")
	st.fault.Store(nil)
	if err := accept(token); err != nil {
		t.Fatal(err)
	}
}

func TestListInvitationsOverGRPC(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	ids := map[string]string{}
	tokens := map[string]string{}
	var newest []string
	for _, name := range []string{"expired", "pending", "accepted", "revoked"} {
		h.env.Clock.Advance(time.Second)
		req := &chabipb.CreateInvitationRequest{TenantId: tid, Email: name + "@example.com"}
		if name == "expired" {
			req.ExpiresInSeconds = proto.Int64(3600)
		}
		inv, token := h.invite(req)
		ids[name], tokens[name] = inv.GetId(), token
		newest = append(newest, inv.GetId())
	}
	slices.Reverse(newest)
	must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: tokens["accepted"], Password: password}))(t)
	must(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: ids["revoked"]}))(t)
	h.env.Clock.Advance(time.Hour)
	list := func(req *chabipb.ListInvitationsRequest) (*chabipb.ListInvitationsResponse, error) {
		req.TenantId = tid
		return h.invites.ListInvitations(h.root(), req)
	}
	for state, id := range ids {
		l := must(list(&chabipb.ListInvitationsRequest{Status: state}))(t)
		if l.GetTotal() != 1 || len(l.GetInvitations()) != 1 || l.GetInvitations()[0].GetId() != id || l.GetInvitations()[0].GetStatus() != state {
			t.Errorf("%s: %v", state, l)
		}
	}
	var cursor *string
	for i, id := range newest {
		l := must(list(&chabipb.ListInvitationsRequest{Limit: 1, Cursor: cursor}))(t)
		if l.GetTotal() != 4 || len(l.GetInvitations()) != 1 || l.GetInvitations()[0].GetId() != id || (l.GetNextCursor() == "") != (i == 3) {
			t.Fatalf("page %d: %v, want %s", i, l, id)
		}
		if o := must(list(&chabipb.ListInvitationsRequest{Limit: 1, Offset: int32(i)}))(t); o.GetInvitations()[0].GetId() != id {
			t.Fatalf("offset %d: %v, want %s", i, o, id)
		}
		cursor = proto.String(l.GetNextCursor())
	}
	next := must(list(&chabipb.ListInvitationsRequest{Limit: 1}))(t).GetNextCursor()
	for name, req := range map[string]*chabipb.ListInvitationsRequest{
		"empty cursor": {Cursor: strp("")}, "cursor and offset": {Cursor: &next, Offset: 1}, "another filter's cursor": {Cursor: &next, Status: "pending"},
		"limit too large": {Limit: 101}, "negative limit": {Limit: -1},
	} {
		_, err := list(req)
		t.Run(name, func(t *testing.T) { expect(t, err, codes.InvalidArgument, "validation_failed") })
	}
}

// A tenant's administrator is the sender of what they send, and reaches nothing
// of another tenant. A machine client is refused as by the group RPCs.
func TestInvitationAccess(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	otherID, _ := h.tenant("beta")
	adminID, tok := h.user(c, "admin@example.com")
	h.makeAdmin(tid, adminID)
	admin := h.bearer(tok.GetAccessToken())
	theirs, _ := h.invite(&chabipb.CreateInvitationRequest{TenantId: otherID, Email: "victim@example.com"})
	roleB := h.adminRole(otherID)

	made := must(h.invites.CreateInvitation(admin, &chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com", RoleIds: []string{h.adminRole(tid)}}))(t).GetInvitation()
	if made.GetInvitedByType() != "user" || made.GetInvitedBy() != adminID {
		t.Fatalf("sent by %s %s, want the administrator", made.GetInvitedByType(), made.GetInvitedBy())
	}
	again := must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: made.GetId()}))(t).GetInvitation()
	if again.GetInvitedByType() != "root" {
		t.Fatalf("resent by %s, want root", again.GetInvitedByType())
	}
	must(h.invites.GetInvitation(admin, &chabipb.GetInvitationRequest{TenantId: tid, Id: made.GetId()}))(t)
	must(h.invites.ListInvitations(admin, &chabipb.ListInvitationsRequest{TenantId: tid}))(t)
	must(h.invites.RevokeInvitation(admin, &chabipb.RevokeInvitationRequest{TenantId: tid, Id: made.GetId()}))(t)

	for _, row := range []struct {
		tenant string
		code   codes.Code
		reason string
	}{{otherID, codes.PermissionDenied, "forbidden"}, {tid, codes.NotFound, "not_found"}} {
		_, err := h.invites.GetInvitation(admin, &chabipb.GetInvitationRequest{TenantId: row.tenant, Id: theirs.GetId()})
		expect(t, err, row.code, row.reason)
		_, err = h.invites.ResendInvitation(admin, &chabipb.ResendInvitationRequest{TenantId: row.tenant, Id: theirs.GetId()})
		expect(t, err, row.code, row.reason)
		_, err = h.invites.RevokeInvitation(admin, &chabipb.RevokeInvitationRequest{TenantId: row.tenant, Id: theirs.GetId()})
		expect(t, err, row.code, row.reason)
	}
	_, err := h.invites.CreateInvitation(admin, &chabipb.CreateInvitationRequest{TenantId: tid, Email: "eve@example.com", RoleIds: []string{roleB}})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	if l := must(h.invites.ListInvitations(admin, &chabipb.ListInvitationsRequest{TenantId: tid}))(t); l.GetTotal() != 1 {
		t.Fatalf("the list shows more than the tenant's own: %v", l)
	}
	if got := h.getInvitation(otherID, theirs.GetId()); !proto.Equal(got, theirs) {
		t.Fatalf("refused calls changed %v to %v", theirs, got)
	}

	machine := h.bearer(must(h.oauth.Token(h.basic(c), &chabipb.TokenRequest{GrantType: "client_credentials"}))(t).GetTokens().GetAccessToken())
	_, likeGroups := h.groups.ListGroups(machine, &chabipb.ListGroupsRequest{TenantId: tid})
	for i, m := 0, chabipb.File_chabi_v1_invitation_proto.Services().Get(0).Methods(); i < m.Len(); i++ {
		err := h.invoke(machine, m.Get(i), tid)
		expect(t, err, status.Code(likeGroups), errorInfo(likeGroups).GetReason())
		if status.Code(err) == codes.OK {
			t.Fatalf("a machine client called %s", m.Get(i).Name())
		}
	}
}

// The person's RPCs identify the application as Register does.
func TestInvitationClient(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	_, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "ada@example.com"})
	spa := client{id: h.publicApp(tid)}
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "off"}))(t)
	disabled := client{app.GetApplication().GetClientId(), app.GetClientSecret()}
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetApplication().GetId(), Status: strp("disabled")}))(t)
	refused := func(name string, ctx context.Context, by client, code codes.Code, reason string) {
		t.Helper()
		for _, rpc := range personRPCs {
			err := rpc.call(h, ctx, by, token)
			t.Run(rpc.name+"/"+name, func(t *testing.T) { expect(t, err, code, reason) })
		}
	}
	refused("nobody", h.ctx(), client{}, codes.Unauthenticated, "invalid_client")
	refused("wrong secret", h.ctx(), client{c.id, "wrong"}, codes.Unauthenticated, "invalid_client")
	refused("another origin", h.ctx("origin", "https://evil.example"), spa, codes.PermissionDenied, "origin_not_allowed")
	refused("disabled application", h.ctx(), disabled, codes.Unauthenticated, "invalid_client")
	must(h.auth.InspectInvitation(h.ctx("origin", rpOrigin), &chabipb.InspectInvitationRequest{ClientId: spa.id, Token: token}))(t)

	setTenant := func(s string) {
		must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Status: &s}))(t)
	}
	setTenant("suspended")
	refused("disabled tenant", h.ctx(), c, codes.Unauthenticated, "invalid_client")
	// A good password too: nothing was accepted, and the token still works.
	_, err := h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password})
	expect(t, err, codes.Unauthenticated, "invalid_client")
	setTenant("active")
	must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password}))(t)
}

// Each of the person's RPCs spends the limit on credential requests, also with
// a good token.
func TestInvitationRPCsAreThrottled(t *testing.T) {
	for _, rpc := range personRPCs {
		t.Run(rpc.name, func(t *testing.T) {
			limiter := ratelimit.New(60, 5)
			limiter.SetClock(testutil.NewClock().Now) // stands still
			h := newHarness(t, func(s *setup) { withOPAQUE(true)(s); s.limiter = limiter })
			tid, c := h.tenant("acme")
			_, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "ada@example.com"})
			for i := range 5 {
				if err := rpc.call(h, h.ctx(), c, token); status.Code(err) == codes.ResourceExhausted {
					t.Fatalf("call %d: %v", i, err)
				}
			}
			if md := expect(t, rpc.call(h, h.ctx(), c, token), codes.ResourceExhausted, "rate_limited"); md["retry_after_seconds"] == "" {
				t.Fatalf("no retry_after_seconds: %v", md)
			}
			h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com"}) // management is not limited
		})
	}
}

// A token is in no log line, audit event, status message or detail, and in no
// answer but the one of the create or resend that made it.
func TestInvitationTokenIsNotShown(t *testing.T) {
	audits := &auditStore{Store: memory.New()}
	st := &inviteStore{Store: audits}
	h := newHarness(t, func(s *setup) { withOPAQUE(true)(s); s.store = st })
	tid, c := h.tenant("acme")
	inv, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "ada@example.com"})
	_, opaque := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com"})
	must(h.invites.CreateInvitation(h.root(), &chabipb.CreateInvitationRequest{TenantId: tid, Email: "eve@example.com"}))(t)
	mailed := h.mailedInvitation("eve@example.com")
	again, _ := h.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "sam@example.com"})
	resent := must(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: again.GetId(), SendEmail: proto.Bool(false)}))(t).GetToken()
	h.note("invitation token", resent)

	for _, rpc := range personRPCs {
		for _, tok := range []string{token, mailed, resent, "chi_unknown"} {
			rpc.call(h, h.ctx(), c, tok)
			rpc.call(h, h.ctx(), client{c.id, "wrong"}, tok)
		}
		st.fault.Store(&inviteFault{op: "find", err: errors.New(internalDetail)})
		expect(t, rpc.call(h, h.ctx(), c, token), codes.Internal, "internal_error")
		st.fault.Store(&inviteFault{op: "find", panic: internalDetail})
		expect(t, rpc.call(h, h.ctx(), c, token), codes.Internal, "internal_error")
		st.fault.Store(nil)
	}
	id, record := h.registered(must(h.startInvitation(h.basic(c), opaque))(t))
	must(h.finishInvitation(h.basic(c), opaque, id, record))(t)
	must(h.auth.AcceptInvitation(h.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password}))(t)
	h.getInvitation(tid, inv.GetId())
	must(h.invites.ListInvitations(h.root(), &chabipb.ListInvitationsRequest{TenantId: tid}))(t)
	h.note("invitation token", "chi_unknown")

	logs, trail := h.logs.String(), audits.all()
	if !strings.Contains(logs, "FinishOPAQUEInvitation") || !strings.Contains(logs, "panic recovered") || !strings.Contains(trail, "invitation.accepted") ||
		len(h.seen["invitation token"]) != 6 {
		t.Fatal("the log, the audit trail or the tokens are missing, so the check would prove nothing")
	}
	must(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: again.GetId()}))(t)
	for _, tok := range h.seen["invitation token"] {
		maker := "/chabi.v1.InvitationService/CreateInvitation "
		if tok == resent {
			maker = "/chabi.v1.InvitationService/ResendInvitation "
		}
		for _, secret := range []string{tok, security.HashToken(tok)} {
			if strings.Contains(logs, secret) {
				t.Errorf("the log has %s", secret)
			}
			if strings.Contains(trail, secret) {
				t.Errorf("the audit trail has %s", secret)
			}
			shown := 0
			for _, a := range h.recorded() {
				if !strings.Contains(a, secret) {
					continue
				}
				shown++
				if !strings.HasPrefix(a, maker) {
					t.Errorf("an answer has %s: %s", secret, a)
				}
			}
			if want := map[bool]int{true: 1}[secret == tok && tok != mailed && tok != "chi_unknown"]; shown != want {
				t.Errorf("%s is in %d answers, want %d", secret, shown, want)
			}
		}
	}
}

// Every refusal has the code and the details that REST gives for the same
// request.
func TestInvitationRefusalsAreREST(t *testing.T) {
	st := &inviteStore{Store: memory.New()}
	h := newHarness(t, func(s *setup) { withOPAQUE(true)(s); s.store = st })
	rest := h.rest()
	tid, c := h.tenant("acme")
	otherID, _ := h.tenant("beta")
	h.declare(tid)
	base := "/api/v1/tenants/" + tid + "/invitations"
	_, plainTok := h.user(c, "taken@example.com")
	plain := plainTok.GetAccessToken()
	invite := func(tenantID, email string) (string, string) {
		inv, token := h.invite(&chabipb.CreateInvitationRequest{TenantId: tenantID, Email: email})
		return inv.GetId(), token
	}
	foreign, foreignToken := invite(otherID, "ada@example.com")
	closed, revoked := invite(tid, "closed@example.com")
	must(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: closed}))(t)
	open, token := invite(tid, "ada@example.com")
	regID, record := h.registered(must(h.startInvitation(h.basic(c), token))(t))
	late, lateToken := invite(tid, "late@example.com")
	lateID, lateRecord := h.registered(must(h.startInvitation(h.basic(c), lateToken))(t))
	h.user(c, "late@example.com")
	next := must(h.invites.ListInvitations(h.root(), &chabipb.ListInvitationsRequest{TenantId: tid, Limit: 1}))(t).GetNextCursor()

	type body = map[string]any
	type row struct {
		name   string
		code   codes.Code
		reason string
		grpc   error
		rest   restAnswer
	}
	check := func(rows ...row) {
		t.Helper()
		for _, r := range rows {
			t.Run(r.name, func(t *testing.T) { sameAsREST(t, r.grpc, r.code, r.reason, r.rest) })
		}
	}
	const invalid, exists, denied, missing = codes.InvalidArgument, codes.AlreadyExists, codes.PermissionDenied, codes.NotFound

	create := func(name string, code codes.Code, reason, auth string, req *chabipb.CreateInvitationRequest, b body) {
		t.Helper()
		if req.Email == "" {
			req.Email, b["email"] = "new@example.com", "new@example.com"
		}
		req.TenantId = tid
		check(row{"create " + name, code, reason, second(h.invites.CreateInvitation(h.bearer(auth), req)), rest.do("POST", base, auth, b)})
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprint(i)
	}
	create("by a user", denied, "forbidden", plain, &chabipb.CreateInvitationRequest{}, body{})
	create("email", invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{Email: "nobody"}, body{"email": "nobody"})
	create("name", invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{Name: strp("a\nb")}, body{"name": "a\nb"})
	create("role", invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{RoleIds: []string{"x"}}, body{"role_ids": []string{"x"}})
	create("groups", invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{GroupIds: many}, body{"group_ids": many})
	create("field", invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{Fields: map[string]*chabipb.FieldValue{"visible_field": number(1)}},
		body{"fields": body{"visible_field": 1}})
	create("taken", exists, "email_taken", adminKey, &chabipb.CreateInvitationRequest{Email: "taken@example.com"}, body{"email": "taken@example.com"})
	for _, s := range []int64{0, 3599, 2592001} {
		create(fmt.Sprint("lifetime ", s), invalid, "validation_failed", adminKey, &chabipb.CreateInvitationRequest{ExpiresInSeconds: &s}, body{"expires_in_seconds": s})
	}

	list := func(name, query string, req *chabipb.ListInvitationsRequest) {
		t.Helper()
		req.TenantId = tid
		check(row{"list " + name, invalid, "validation_failed", second(h.invites.ListInvitations(h.root(), req)), rest.do("GET", base+query, adminKey, nil)})
	}
	list("status", "?status=open", &chabipb.ListInvitationsRequest{Status: "open"})
	list("limit", "?limit=101", &chabipb.ListInvitationsRequest{Limit: 101})
	list("empty cursor", "?cursor=", &chabipb.ListInvitationsRequest{Cursor: strp("")})
	list("cursor and offset", "?offset=1&cursor="+url.QueryEscape(next), &chabipb.ListInvitationsRequest{Offset: 1, Cursor: &next})
	list("another filter's cursor", "?status=pending&cursor="+url.QueryEscape(next), &chabipb.ListInvitationsRequest{Status: "pending", Cursor: &next})

	one := func(name, id string, code codes.Code, reason, auth string) {
		t.Helper()
		ctx := h.bearer(auth)
		check(row{"get " + name, code, reason, second(h.invites.GetInvitation(ctx, &chabipb.GetInvitationRequest{TenantId: tid, Id: id})),
			rest.do("GET", base+"/"+id, auth, nil)})
	}
	resend := func(name, id string, code codes.Code, reason string, seconds *int64) {
		t.Helper()
		b := body{}
		if seconds != nil {
			b["expires_in_seconds"] = *seconds
		}
		check(row{"resend " + name, code, reason, second(h.invites.ResendInvitation(h.root(), &chabipb.ResendInvitationRequest{TenantId: tid, Id: id, ExpiresInSeconds: seconds})),
			rest.do("POST", base+"/"+id+"/resend", adminKey, b)})
	}
	revoke := func(name, id string, code codes.Code, reason string) {
		t.Helper()
		check(row{"revoke " + name, code, reason, second(h.invites.RevokeInvitation(h.root(), &chabipb.RevokeInvitationRequest{TenantId: tid, Id: id})),
			rest.do("DELETE", base+"/"+id, adminKey, nil)})
	}
	one("by a user", open, denied, "forbidden", plain)
	for name, id := range map[string]string{"unknown": "unknown", "of another tenant": foreign} {
		one(name, id, missing, "not_found", adminKey)
		resend(name, id, missing, "not_found", nil)
		revoke(name, id, missing, "not_found")
	}
	resend("closed", closed, exists, "invitation_closed", nil)
	revoke("closed", closed, exists, "invitation_closed")
	resend("lifetime", open, invalid, "validation_failed", proto.Int64(3599))
	resend("taken", late, exists, "email_taken", nil)

	b64 := base64.RawURLEncoding.EncodeToString
	request := b64(paketest.RegistrationRequest())
	basic := basicAuthOf(c)
	inspect := func(name string, code codes.Code, reason string, by client, token string) {
		t.Helper()
		check(row{"inspect " + name, code, reason, second(h.auth.InspectInvitation(h.basic(by), &chabipb.InspectInvitationRequest{Token: token})),
			rest.do("POST", "/api/v1/auth/invitations/inspect", basicAuthOf(by), body{"token": token})})
	}
	accept := func(name string, code codes.Code, reason string, req *chabipb.AcceptInvitationRequest, b body) {
		t.Helper()
		if req.Password == "" {
			req.Password = password
		}
		b["token"], b["password"] = req.Token, req.Password
		check(row{"accept " + name, code, reason, second(h.auth.AcceptInvitation(h.basic(c), req)), rest.do("POST", "/api/v1/auth/invitations/accept", basic, b)})
	}
	start := func(name string, code codes.Code, reason string, req *chabipb.StartOPAQUEInvitationRequest, b body) {
		t.Helper()
		req.RegistrationRequest = paketest.RegistrationRequest()
		b["token"], b["registration_request"] = req.Token, request
		check(row{"opaque start " + name, code, reason, second(h.auth.StartOPAQUEInvitation(h.basic(c), req)), rest.do("POST", "/api/v1/auth/opaque/invitation/start", basic, b)})
	}
	finish := func(name string, code codes.Code, reason, token, id string, record []byte) {
		t.Helper()
		check(row{"opaque finish " + name, code, reason, second(h.finishInvitation(h.basic(c), token, id, record)),
			rest.do("POST", "/api/v1/auth/opaque/invitation/finish", basic, body{"token": token, "registration_id": id, "record": b64(record)})})
	}
	for name, bad := range map[string]string{"empty token": "", "unknown token": "chi_x", "revoked token": revoked, "another tenant's token": foreignToken} {
		inspect(name, invalid, "invalid_verification_token", c, bad)
		accept(name, invalid, "invalid_verification_token", &chabipb.AcceptInvitationRequest{Token: bad, Password: "x"}, body{})
		start(name, invalid, "invalid_verification_token", &chabipb.StartOPAQUEInvitationRequest{Token: bad}, body{})
		finish(name, invalid, "invalid_verification_token", bad, regID, record)
	}
	inspect("wrong secret", codes.Unauthenticated, "invalid_client", client{c.id, "wrong"}, token)
	accept("password", invalid, "validation_failed", &chabipb.AcceptInvitationRequest{Token: token, Password: "x"}, body{})
	accept("name", invalid, "validation_failed", &chabipb.AcceptInvitationRequest{Token: token, Name: strp("a\nb")}, body{"name": "a\nb"})
	start("name", invalid, "validation_failed", &chabipb.StartOPAQUEInvitationRequest{Token: token, Name: strp("a\nb")}, body{"name": "a\nb"})
	hidden := map[string]*chabipb.FieldValue{"hidden_field": text("x")}
	accept("administrators' field", invalid, "validation_failed", &chabipb.AcceptInvitationRequest{Token: token, Fields: hidden}, body{"fields": body{"hidden_field": "x"}})
	start("administrators' field", invalid, "validation_failed", &chabipb.StartOPAQUEInvitationRequest{Token: token, Fields: hidden}, body{"fields": body{"hidden_field": "x"}})
	finish("another token's registration", invalid, "invalid_input", token, lateID, lateRecord)
	accept("taken", exists, "email_taken", &chabipb.AcceptInvitationRequest{Token: lateToken}, body{})
	start("taken", exists, "email_taken", &chabipb.StartOPAQUEInvitationRequest{Token: lateToken}, body{})
	finish("taken", exists, "email_taken", lateToken, lateID, lateRecord)

	// What only other calls at the same moment can cause.
	st.fault.Store(&inviteFault{op: "accept", err: store.ErrInvitationBusy})
	accept("busy", exists, "invitation_in_progress", &chabipb.AcceptInvitationRequest{Token: token}, body{})
	finish("busy", exists, "invitation_in_progress", token, regID, record)
	for reason, errs := range map[string]map[string]error{
		"invitation_in_progress": {"create": store.ErrInvitationBusy, "resend": store.ErrInvitationBusy, "revoke": store.ErrInvitationBusy},
		"conflict":               {"create": domain.ErrConflict, "resend": domain.ErrNotFound, "revoke": domain.ErrNotFound},
	} {
		st.fault.Store(&inviteFault{op: "create", err: errs["create"]})
		create(reason, exists, reason, adminKey, &chabipb.CreateInvitationRequest{}, body{})
		st.fault.Store(&inviteFault{op: "resend", err: errs["resend"]})
		resend(reason, open, exists, reason, nil)
		st.fault.Store(&inviteFault{op: "revoke", err: errs["revoke"]})
		revoke(reason, open, exists, reason)
	}
	st.fault.Store(nil)
	if got := h.getInvitation(tid, open); got.GetStatus() != "pending" { // no refusal above used it up
		t.Fatalf("after the refusals: %v", got)
	}

	// While OPAQUE is off, its RPCs are not_found whoever asks.
	off := newHarness(t, nil)
	offREST := off.rest()
	_, err := off.startInvitation(off.ctx(), "chi_x")
	sameAsREST(t, err, missing, "not_found", offREST.do("POST", "/api/v1/auth/opaque/invitation/start", "", body{"token": "chi_x", "registration_request": request}))
	_, err = off.finishInvitation(off.ctx(), "chi_x", "x", []byte("rec:x"))
	sameAsREST(t, err, missing, "not_found", offREST.do("POST", "/api/v1/auth/opaque/invitation/finish", "", body{"token": "chi_x", "registration_id": "x", "record": b64([]byte("rec:x"))}))
}
