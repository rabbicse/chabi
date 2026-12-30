package grpcapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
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

// declare makes the two fields and returns their IDs and the values.
func (h *harness) declare(tenantID string) (visibleID, hiddenID string, values map[string]json.RawMessage) {
	h.t.Helper()
	create := func(name string, visible bool) string {
		return must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tenantID, Name: name, Label: "x",
			Type: "string", VisibleToUser: &visible}))(h.t).GetUserField().GetId()
	}
	visibleID, hiddenID = create("visible_field", true), create("hidden_field", false)
	return visibleID, hiddenID, map[string]json.RawMessage{visibleID: json.RawMessage(`"VISIBLE-CANARY"`), hiddenID: json.RawMessage(`"HIDDEN-CANARY"`)}
}

func (h *harness) plant(tenantID, userID string) planted {
	h.t.Helper()
	visible, hidden, values := h.declare(tenantID)
	h.setValues(tenantID, userID, values)
	return planted{h, userID, visible, hidden}
}

// fillingStore gives every new user the values, so that the answers which
// create a user have something to show.
type fillingStore struct {
	store.Store
	values map[string]json.RawMessage
}

func (s *fillingStore) CreateUser(ctx context.Context, u *domain.User) error {
	u.Fields = s.values
	return s.Store.CreateUser(ctx, u)
}

// filled is a harness on such a store.
func filled(t *testing.T, mod func(*setup)) (p planted, tenantID string, c client) {
	t.Helper()
	st := &fillingStore{Store: memory.New()}
	h := newHarness(t, func(s *setup) {
		if mod != nil {
			mod(s)
		}
		s.store = st
	})
	tenantID, c = h.tenant("acme")
	p.harness = h
	p.visibleID, p.hiddenID, st.values = h.declare(tenantID)
	return p, tenantID, c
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
		p, _, c := filled(t, nil)
		p.userID = must(p.auth.Register(p.basic(c), &chabipb.RegisterRequest{Email: "bob@example.com", Password: password}))(t).GetUser().GetId()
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
		p, _, c := filled(t, withOPAQUE(true))
		p.userID = p.opaqueSignUp(c, "ada@example.com")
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
		p, tid, _ := filled(t, nil)
		p.userID = must(p.users.CreateUser(p.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password}))(t).GetUser().GetId()
		return p
	}},
	{"UserService/CreateUser", "replayed", administrators, func(t *testing.T) planted {
		p, tid, _ := filled(t, nil)
		req := &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password, IdempotencyKey: strp("k")}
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

// givesOutAUser is whether a message holds a user, or describes one as UserInfo
// and Introspect do.
func givesOutAUser(m protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
	switch m.FullName() {
	case "chabi.v1.User", "chabi.v1.UserInfoResponse", "chabi.v1.IntrospectResponse":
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

var jwtRe = regexp.MustCompile(`(eyJ[\w-]+)\.([\w-]+)\.[\w-]+`)

// lastAnswer is the last answer of a method, with its metadata, followed by the
// content of the tokens in it.
func (h *harness) lastAnswer(method string) string {
	h.t.Helper()
	var answer string
	for line := range strings.Lines(h.answers.String()) {
		if strings.HasPrefix(line, "/chabi.v1."+method+" ") {
			answer = line
		}
	}
	for _, token := range jwtRe.FindAllStringSubmatch(answer, -1) {
		for _, part := range token[1:] {
			b, err := base64.RawURLEncoding.DecodeString(part)
			if err != nil {
				h.t.Fatalf("not a token: %v", err)
			}
			answer += string(b)
		}
	}
	return answer
}

// TestGRPCNoUserSeesAHiddenField is the list of every RPC that gives out a user,
// and what each shows to whom. The list comes from the API definition: an RPC
// that is not in userExits fails the test.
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
		})
	}
	// Login, LoginMFA four times, passkey, OPAQUE and the two providers.
	if signIns != 9 {
		t.Errorf("read the access tokens of %d answers, want 9", signIns)
	}
}
