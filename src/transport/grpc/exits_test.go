package grpcapi_test

import (
	"context"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Who reads the answer of an RPC that gives out a user, and so which of the two
// fields of plant it shows.
type reader int

const (
	theUser        reader = iota // the visible one
	administrators               // both
	noFields                     // neither: a description of a token or of its user
)

// planted is a user with a value for a field that users can see and one for a
// field that they cannot.
type planted struct {
	*harness
	userID              string
	visibleID, hiddenID string
}

func text(s string) *chabipb.FieldValue {
	return &chabipb.FieldValue{Kind: &chabipb.FieldValue_StringValue{StringValue: s}}
}

func number(n int64) *chabipb.FieldValue {
	return &chabipb.FieldValue{Kind: &chabipb.FieldValue_IntegerValue{IntegerValue: n}}
}

func boolean(b bool) *chabipb.FieldValue {
	return &chabipb.FieldValue{Kind: &chabipb.FieldValue_BooleanValue{BooleanValue: b}}
}

// What a request sends to give a user the values: only an administrator can
// send the second one.
var (
	visibleValue = map[string]*chabipb.FieldValue{"visible_field": text("VISIBLE-CANARY")}
	bothValues   = map[string]*chabipb.FieldValue{"visible_field": text("VISIBLE-CANARY"), "hidden_field": text("HIDDEN-CANARY")}
)

// declare makes the two fields and returns their IDs.
func (h *harness) declare(tenantID string) (visibleID, hiddenID string) {
	h.t.Helper()
	create := func(name, edit string) string {
		return must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tenantID, Name: name, Label: "x",
			Type: "string", Edit: &edit}))(h.t).GetUserField().GetId()
	}
	return create("visible_field", "user"), create("hidden_field", "admin")
}

func (h *harness) plant(tenantID, userID string) planted {
	h.t.Helper()
	visible, hidden := h.declare(tenantID)
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tenantID, Id: userID, Fields: bothValues}))(h.t)
	return planted{h, userID, visible, hidden}
}

// unfilled is a tenant with the fields and no user.
func unfilled(t *testing.T, mod func(*setup)) (p planted, tenantID string, c client) {
	t.Helper()
	h := newHarness(t, mod)
	tenantID, c = h.tenant("acme")
	p.harness = h
	p.visibleID, p.hiddenID = h.declare(tenantID)
	return p, tenantID, c
}

// lists makes the application list both fields, past the check that refuses the
// hidden one.
func (p planted) lists(c client) {
	p.t.Helper()
	ctx := context.Background()
	app := must(p.env.Store.GetApplicationByClientID(ctx, c.id))(p.t)
	app.TokenFields = []string{p.visibleID, p.hiddenID}
	if err := p.env.Store.UpdateApplication(ctx, app, time.Time{}); err != nil {
		p.t.Fatal(err)
	}
}

// verifiedEmail makes a sign-up with a taken address answer as a new one.
func verifiedEmail(s *setup) {
	prev := s.service
	s.service = func(o *service.Options) {
		if prev != nil {
			prev(o)
		}
		o.RequireEmailVerification = true
	}
}

// takenBy gives the owner of an address values that no answer to someone else
// may show, also not the one of the visible field.
func (p planted) takenBy(tenantID, ownerID string) {
	p.t.Helper()
	must(p.users.UpdateUser(p.root(), &chabipb.UpdateUserRequest{TenantId: tenantID, Id: ownerID,
		Fields: map[string]*chabipb.FieldValue{"visible_field": text("HIDDEN-CANARY"), "hidden_field": text("HIDDEN-CANARY")}}))(p.t)
}

// opaqueSignUpWith registers ada with OPAQUE and the values.
func (h *harness) opaqueSignUpWith(c client, values map[string]*chabipb.FieldValue) string {
	h.t.Helper()
	id, record := h.registered(must(h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{Email: "ada@example.com",
		RegistrationRequest: paketest.RegistrationRequest(), Fields: values}))(h.t))
	return must(h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record}))(h.t).GetUser().GetId()
}

// plantedCode is ada with the values, and an application for the authorization
// code flow.
func plantedCode(t *testing.T) (p planted, spa string) {
	t.Helper()
	h, tid, _, spa := pkceSetup(t)
	return h.plantAda(tid), spa
}

// plantAda is plant for the only user of a tenant.
func (h *harness) plantAda(tenantID string) planted {
	h.t.Helper()
	return h.plant(tenantID, must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tenantID}))(h.t).GetUsers()[0].GetId())
}

// redeem exchanges the code of a request with the scope openid. The ID token
// must describe the user and have none of the fields, whatever the application
// lists.
func (p planted) redeem(clientID, code string) {
	p.t.Helper()
	parts := strings.Split(must(p.oauth.Token(p.ctx(), exchange(clientID, code)))(p.t).GetTokens().GetIdToken(), ".")
	if len(parts) != 3 {
		p.t.Fatal("no ID token")
	}
	claims := string(must(base64.RawURLEncoding.DecodeString(parts[1]))(p.t))
	if !strings.Contains(claims, `"sub":"`+p.userID) {
		p.t.Fatalf("not an ID token of the user: %s", claims)
	}
	for _, s := range []string{"visible_field", "VISIBLE-CANARY", "hidden_field", "HIDDEN-CANARY", p.visibleID, p.hiddenID, `"fields"`} {
		if strings.Contains(claims, s) {
			p.t.Errorf("the ID token has %s: %s", s, claims)
		}
	}
}

// plantedUser is ada with the values, and her tokens.
func plantedUser(t *testing.T, mod func(*setup)) (p planted, tenantID string, c client, tok *chabipb.Tokens) {
	t.Helper()
	h := newHarness(t, mod)
	tenantID, c = h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	return h.plant(tenantID, uid), tenantID, c, tok
}

// ask signs ada in with her password, which asks for a second step, and returns
// the mfa_token.
func (h *harness) ask(c client) string {
	h.t.Helper()
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	return challenge(h.t, err)
}

// userExit is one way to get an answer from method. The last answer of method
// is the one that counts.
type userExit struct {
	method, how string
	reader      reader
	run         func(t *testing.T) planted
}

var userExits = []userExit{
	{"AuthService/Register", "", theUser, func(t *testing.T) planted {
		p, _, c := unfilled(t, nil)
		p.userID = must(p.auth.Register(p.basic(c), &chabipb.RegisterRequest{Email: "bob@example.com", Password: password, Fields: visibleValue}))(t).GetUser().GetId()
		return p
	}},
	{"AuthService/Register", "taken address", theUser, func(t *testing.T) planted {
		p, tid, c := unfilled(t, verifiedEmail)
		p.takenBy(tid, must(p.auth.Register(p.basic(c), &chabipb.RegisterRequest{Email: "ada@example.com", Password: password}))(t).GetUser().GetId())
		p.userID = must(p.auth.Register(p.basic(c), &chabipb.RegisterRequest{Email: "ada@example.com", Password: password, Fields: visibleValue}))(t).GetUser().GetId()
		return p
	}},
	{"AuthService/Login", "", theUser, func(t *testing.T) planted {
		p, _, c, _ := plantedUser(t, nil)
		must(p.auth.Login(p.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t)
		return p
	}},
	{"AuthService/LoginMFA", "code", theUser, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, withMFA)
		secret, _ := p.enrol(tok.GetAccessToken())
		must(p.auth.LoginMFA(p.basic(c), &chabipb.LoginMFARequest{MfaToken: p.ask(c), MfaCode: totp(p.harness, secret)}))(t)
		return p
	}},
	{"AuthService/LoginMFA", "recovery code", theUser, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, withMFA)
		_, recovery := p.enrol(tok.GetAccessToken())
		must(p.auth.LoginMFA(p.basic(c), &chabipb.LoginMFARequest{MfaToken: p.ask(c), MfaCode: recovery[0]}))(t)
		return p
	}},
	{"AuthService/LoginMFA", "security key", theUser, func(t *testing.T) planted {
		p, tid, c, tok := plantedUser(t, withWebAuthn(true))
		p.setRP(tid, "web")
		secret, _ := p.enrol(tok.GetAccessToken())
		p.addKey(tok.GetAccessToken(), secret, "YubiKey", "key-1")
		token := p.ask(c)
		id, opts := p.startLogin(p.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
		must(p.auth.LoginMFA(p.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: id,
			WebauthnCredentialJson: assertion(opts, rpOrigin, "key-1", 1)}))(t)
		return p
	}},
	{"AuthService/LoginMFA", "enrolment", theUser, func(t *testing.T) planted {
		p, tid, c, _ := plantedUser(t, withMFA)
		must(p.tenants.UpdateTenantPolicy(p.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("all")}))(t)
		_, err := p.auth.Login(p.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
		token := expect(t, err, codes.Unauthenticated, "mfa_enrollment_required")["enrollment_token"]
		secret := enrollmentSecret(t, must(p.auth.BeginMFAEnrollment(p.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token}))(t))
		must(p.auth.LoginMFA(p.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: totp(p.harness, secret)}))(t)
		return p
	}},
	{"AuthService/FinishPasskeyLogin", "", theUser, func(t *testing.T) planted {
		e := newPasskeyEnv(t, true, nil)
		pk, _ := e.add("Laptop", "pk-1")
		p := e.plant(e.tenant, e.userID)
		id, opts := e.start()
		must(e.finish(id, passkeyAssertion(pk, opts, rpOrigin), rpOrigin))(t)
		return p
	}},
	{"AuthService/FinishOPAQUELogin", "", theUser, func(t *testing.T) planted {
		h := newHarness(t, withOPAQUE(true))
		tid, c := h.tenant("acme")
		p := h.plant(tid, h.opaqueSignUp(c, "ada@example.com"))
		h.opaqueSignIn(c, "ada@example.com")
		return p
	}},
	{"AuthService/FinishOPAQUERegister", "", theUser, func(t *testing.T) planted {
		p, _, c := unfilled(t, withOPAQUE(true))
		p.userID = p.opaqueSignUpWith(c, visibleValue)
		return p
	}},
	{"AuthService/FinishOPAQUERegister", "taken address", theUser, func(t *testing.T) planted {
		p, tid, c := unfilled(t, func(s *setup) { withOPAQUE(true)(s); verifiedEmail(s) })
		p.takenBy(tid, p.opaqueSignUpWith(c, nil))
		p.userID = p.opaqueSignUpWith(c, visibleValue)
		return p
	}},
	{"AuthService/AcceptInvitation", "", theUser, func(t *testing.T) planted {
		p, tid, c := unfilled(t, nil)
		_, token := p.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com", Fields: bothValues})
		must(p.auth.InspectInvitation(p.basic(c), &chabipb.InspectInvitationRequest{Token: token}))(t)
		p.userID = must(p.auth.AcceptInvitation(p.basic(c), &chabipb.AcceptInvitationRequest{Token: token, Password: password}))(t).GetUser().GetId()
		return p
	}},
	{"AuthService/FinishOPAQUEInvitation", "", theUser, func(t *testing.T) planted {
		p, tid, c := unfilled(t, withOPAQUE(true))
		_, token := p.invite(&chabipb.CreateInvitationRequest{TenantId: tid, Email: "bob@example.com", Fields: bothValues})
		id, record := p.registered(must(p.startInvitation(p.basic(c), token))(t))
		p.userID = must(p.finishInvitation(p.basic(c), token, id, record))(t).GetUser().GetId()
		return p
	}},
	{"AuthService/FinishExternalLogin", "google", theUser, func(t *testing.T) planted {
		h := newSocialHarness(t, true, nil)
		h.configure("google", true)
		return h.signInTwice("google", googleGrace)
	}},
	{"AuthService/FinishExternalLogin", "generic provider", theUser, func(t *testing.T) planted {
		h := newGenericHarness(t, true)
		req := h.oidcRequest()
		req.TrustEmailVerified, req.AllowSignUp = proto.Bool(true), proto.Bool(true)
		must(h.putOIDC("acme-sso", req))(t)
		return h.signInTwice("acme-sso", socialtest.OIDCUser{Sub: "s-grace", Name: "Grace", Email: "grace@example.com", EmailVerified: true})
	}},
	{"AuthService/Introspect", "", noFields, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, nil)
		must(p.auth.Introspect(p.basic(c), &chabipb.IntrospectRequest{Token: tok.GetAccessToken()}))(t)
		return p
	}},
	{"OAuthService/UserInfo", "nothing in token_fields", noFields, func(t *testing.T) planted {
		p, _, _, tok := plantedUser(t, nil)
		must(p.oauth.UserInfo(p.bearer(tok.GetAccessToken()), &chabipb.UserInfoRequest{}))(t)
		return p
	}},
	{"AuthService/Login", "listed in token_fields", theUser, func(t *testing.T) planted {
		p, _, c, _ := plantedUser(t, nil)
		p.lists(c)
		must(p.auth.Login(p.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t)
		return p
	}},
	{"AuthService/Refresh", "listed in token_fields", theUser, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, nil)
		p.lists(c)
		must(p.auth.Refresh(p.basic(c), &chabipb.RefreshRequest{RefreshToken: tok.GetRefreshToken()}))(t)
		return p
	}},
	{"AuthService/Refresh", "nothing in token_fields", noFields, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, nil)
		must(p.auth.Refresh(p.basic(c), &chabipb.RefreshRequest{RefreshToken: tok.GetRefreshToken()}))(t)
		return p
	}},
	{"OAuthService/Token", "listed in token_fields", theUser, func(t *testing.T) planted {
		p, spa := plantedCode(t)
		p.lists(client{id: spa})
		req := authorizeRequest(spa)
		req.Scope = "openid profile"
		p.redeem(spa, must(p.oauth.Authorize(p.ctx(), req))(t).GetCode())
		return p
	}},
	{"OAuthService/Token", "nothing in token_fields", noFields, func(t *testing.T) planted {
		p, spa := plantedCode(t)
		req := authorizeRequest(spa)
		req.Scope = "openid profile"
		p.redeem(spa, must(p.oauth.Authorize(p.ctx(), req))(t).GetCode())
		return p
	}},
	{"OAuthService/Token", "listed in token_fields, shared sign-in", theUser, func(t *testing.T) planted {
		w := ssoSetup(t, nil)
		p := w.h.plantAda(w.tenantID)
		p.lists(client{id: w.target})
		shared := must(p.sso.Authorize(p.basic(w.signIn), w.request(withLogin)))(t).GetSsoToken()
		p.redeem(w.target, must(p.sso.Authorize(p.basic(w.signIn), w.request(func(r *chabipb.SSOAuthorizeRequest) {
			r.SsoToken, r.Scope = shared, "openid profile"
		})))(t).GetCode())
		return p
	}},
	{"AuthService/Introspect", "listed in token_fields", noFields, func(t *testing.T) planted {
		p, _, c, _ := plantedUser(t, nil)
		p.lists(c)
		tok := must(p.auth.Login(p.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t).GetTokens()
		must(p.auth.Introspect(p.basic(c), &chabipb.IntrospectRequest{Token: tok.GetAccessToken()}))(t)
		return p
	}},
	{"OAuthService/UserInfo", "listed in token_fields", theUser, func(t *testing.T) planted {
		p, _, c, tok := plantedUser(t, nil)
		p.lists(c)
		must(p.oauth.UserInfo(p.bearer(tok.GetAccessToken()), &chabipb.UserInfoRequest{}))(t)
		return p
	}},
	{"AccountService/GetMe", "", theUser, func(t *testing.T) planted {
		p, _, _, tok := plantedUser(t, nil)
		must(p.account.GetMe(p.bearer(tok.GetAccessToken()), &chabipb.GetMeRequest{}))(t)
		return p
	}},
	{"AccountService/UpdateMe", "", theUser, func(t *testing.T) planted {
		p, _, _, tok := plantedUser(t, nil)
		must(p.account.UpdateMe(p.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Name: strp("Ada L.")}))(t)
		return p
	}},
	{"UserService/CreateUser", "", administrators, func(t *testing.T) planted {
		p, tid, _ := unfilled(t, nil)
		p.userID = must(p.users.CreateUser(p.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password, Fields: bothValues}))(t).GetUser().GetId()
		return p
	}},
	{"UserService/CreateUser", "replayed", administrators, func(t *testing.T) planted {
		p, tid, _ := unfilled(t, nil)
		req := &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password, Fields: bothValues, IdempotencyKey: strp("k")}
		must(p.users.CreateUser(p.root(), req))(t)
		again := must(p.users.CreateUser(p.root(), req))(t)
		if !again.GetReplayed() {
			t.Fatalf("not a replay: %v", again)
		}
		p.userID = again.GetUser().GetId()
		return p
	}},
	{"UserService/ListUsers", "", administrators, func(t *testing.T) planted {
		p, tid, _, _ := plantedUser(t, nil)
		must(p.users.ListUsers(p.root(), &chabipb.ListUsersRequest{TenantId: tid}))(t)
		return p
	}},
	{"UserService/GetUser", "", administrators, func(t *testing.T) planted {
		p, tid, _, _ := plantedUser(t, nil)
		must(p.users.GetUser(p.root(), &chabipb.GetUserRequest{TenantId: tid, Id: p.userID}))(t)
		return p
	}},
	{"UserService/UpdateUser", "", administrators, func(t *testing.T) planted {
		p, tid, _, _ := plantedUser(t, nil)
		must(p.users.UpdateUser(p.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: p.userID, Name: strp("Ada L.")}))(t)
		return p
	}},
	{"UserService/UnlockUser", "", administrators, func(t *testing.T) planted {
		p, tid, _, _ := plantedUser(t, nil)
		must(p.users.UnlockUser(p.root(), &chabipb.UnlockUserRequest{TenantId: tid, Id: p.userID}))(t)
		return p
	}},
	{"GroupService/ListGroupMembers", "", administrators, func(t *testing.T) planted {
		p, tid, _, _ := plantedUser(t, nil)
		g := must(p.groups.CreateGroup(p.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "crew"}))(t).GetGroup().GetId()
		must(p.groups.AddGroupMember(p.root(), &chabipb.AddGroupMemberRequest{TenantId: tid, GroupId: g, UserId: p.userID}))(t)
		must(p.groups.ListGroupMembers(p.root(), &chabipb.ListGroupMembersRequest{TenantId: tid, GroupId: g}))(t)
		return p
	}},
}

// signInTwice signs up user at the provider, gives them the values, and signs
// them in.
func (h *socialHarness) signInTwice(provider string, user any) planted {
	h.t.Helper()
	signIn := func() string {
		st := h.startSignIn(provider)
		return must(h.finishSignIn(provider, st, h.consent(st, user)))(h.t).GetUser().GetId()
	}
	p := h.plant(h.tenantID, signIn())
	h.env.Clock.Advance(time.Minute)
	if again := signIn(); again != p.userID {
		h.t.Fatalf("signed in %s, want %s", again, p.userID)
	}
	return p
}

// givesOutAUser is whether a message holds a user or their tokens, or describes
// a user as UserInfo and Introspect do.
func givesOutAUser(m protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
	switch m.FullName() {
	case "chabi.v1.User", "chabi.v1.Tokens", "chabi.v1.UserInfoResponse", "chabi.v1.IntrospectResponse":
		return true
	}
	if seen[m.FullName()] {
		return false
	}
	seen[m.FullName()] = true
	for i := range m.Fields().Len() {
		if f := m.Fields().Get(i).Message(); f != nil && givesOutAUser(f, seen) {
			return true
		}
	}
	return false
}

var (
	jwtRe = regexp.MustCompile(`(eyJ[\w-]+)\.([\w-]+)\.[\w-]+`)
	// The services that answer an application or a user, not an administrator.
	userServiceRe = regexp.MustCompile(`^/chabi\.v1\.(Auth|OAuth|Account|SSO)Service/`)
)

// recorded are the answers so far, errors too, one for each call: the method,
// the message or error, the metadata, and the content of the tokens in them.
func (h *harness) recorded() []string {
	h.t.Helper()
	var out []string
	for answer := range strings.Lines(h.answers.String()) {
		for _, token := range jwtRe.FindAllStringSubmatch(answer, -1) {
			for _, part := range token[1:] {
				b, err := base64.RawURLEncoding.DecodeString(part)
				if err != nil {
					h.t.Fatalf("not a token: %v", err)
				}
				answer += string(b)
			}
		}
		out = append(out, answer)
	}
	return out
}

// lastAnswer is the last answer of a method.
func (h *harness) lastAnswer(method string) (answer string) {
	h.t.Helper()
	for _, a := range h.recorded() {
		if strings.HasPrefix(a, "/chabi.v1."+method+" ") {
			answer = a
		}
	}
	return answer
}

// TestGRPCNoUserSeesAHiddenField is the list of every RPC that gives out a user
// or their tokens, and what each shows to whom. The list comes from the API
// definition: an RPC that is not in userExits fails the test. Nothing that was
// answered to an application or a user on the way there shows the hidden field.
func TestGRPCNoUserSeesAHiddenField(t *testing.T) {
	var defined []string
	protoregistry.GlobalFiles.RangeFilesByPackage("chabi.v1", func(f protoreflect.FileDescriptor) bool {
		for _, m := range methodsOf([]protoreflect.FileDescriptor{f}) {
			if givesOutAUser(m.Output(), map[protoreflect.FullName]bool{}) {
				defined = append(defined, string(m.Parent().Name())+"/"+string(m.Name()))
			}
		}
		return true
	})
	for _, method := range defined {
		if !slices.ContainsFunc(userExits, func(e userExit) bool { return e.method == method }) {
			t.Errorf("%s gives out a user and is not in userExits: say who reads it", method)
		}
	}
	signIns := 0
	for _, e := range userExits {
		if !slices.Contains(defined, e.method) {
			t.Errorf("%s is in userExits and gives out no user", e.method)
		}
		t.Run(strings.TrimSuffix(e.method+"/"+e.how, "/"), func(t *testing.T) {
			p := e.run(t)
			answer := p.lastAnswer(e.method)
			if p.userID == "" || !strings.Contains(answer, p.userID) {
				t.Fatalf("not an answer about the user: %s", answer)
			}
			if strings.Contains(answer, `"sub":"`+p.userID) {
				signIns++
			}
			visible, hidden := []string{"visible_field", "VISIBLE-CANARY"}, []string{"hidden_field", "HIDDEN-CANARY"}
			var want []string
			switch e.reader {
			case theUser:
				want = visible
			case administrators:
				want = append(visible, hidden...)
			}
			for _, s := range slices.Concat(visible, hidden, []string{p.visibleID, p.hiddenID}) {
				if got := strings.Contains(answer, s); got != slices.Contains(want, s) {
					t.Errorf("the answer has %s: %v, want %v: %s", s, got, !got, answer)
				}
			}
			for _, a := range p.recorded() {
				for _, s := range append(hidden, p.hiddenID) {
					if userServiceRe.MatchString(a) && strings.Contains(a, s) {
						t.Errorf("an answer has %s: %s", s, a)
					}
				}
			}
		})
	}
	// Login twice, LoginMFA four times, passkey, OPAQUE, the two providers,
	// Refresh twice and Token three times.
	if signIns != 15 {
		t.Errorf("read the access tokens of %d answers, want 15", signIns)
	}
}
