package grpcapi_test

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// closeSignUp sets the tenant's sign_up to invited.
func (h *harness) closeSignUp(tenantID string) {
	h.t.Helper()
	must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tenantID, SignUp: strp("invited")}))(h.t)
}

// TestSignUpSetting: a tenant's administrator closes and opens sign-up in the
// policy and reads it back there and on the tenant. An administrator of
// another tenant cannot. Reasons and metadata are REST's codes and details.
func TestSignUpSetting(t *testing.T) {
	h := newHarness(t, nil)
	rest := h.rest()
	tid, c := h.tenant("acme")
	tp := "/api/v1/tenants/" + tid + "/policy"
	adminID, adminTok := h.user(c, "admin@example.com")
	h.makeAdmin(tid, adminID)
	admin := h.bearer(adminTok.GetAccessToken())
	otherID, other := h.tenant("beta")
	foreignID, foreignTok := h.user(other, "admin@example.com")
	h.makeAdmin(otherID, foreignID)

	check := func(want string) {
		t.Helper()
		p := must(h.tenants.GetTenantPolicy(admin, &chabipb.GetTenantPolicyRequest{TenantId: tid}))(t).GetPolicy()
		tn := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant()
		if p.GetSignUp() != want || p.GetEffective().GetSignUp() != want || tn.GetSignUp() != want || tn.GetEtag() != p.GetEtag() {
			t.Fatalf("policy %v, tenant %v; want sign_up %q", p, tn, want)
		}
	}
	set := func(ctx context.Context, v string) (*chabipb.UpdateTenantPolicyResponse, error) {
		return h.tenants.UpdateTenantPolicy(ctx, &chabipb.UpdateTenantPolicyRequest{TenantId: tid, SignUp: &v})
	}
	register := func(c client, email string) error {
		_, err := h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: email, Password: password, Name: "Bob"})
		return err
	}

	check("open")
	_, err := set(h.bearer(foreignTok.GetAccessToken()), "invited")
	sameAsREST(t, err, codes.PermissionDenied, "forbidden", rest.do("PATCH", tp, foreignTok.GetAccessToken(), map[string]any{"sign_up": "invited"}))
	for _, bad := range []string{"", "closed"} {
		_, err = set(admin, bad)
		if md := sameAsREST(t, err, codes.InvalidArgument, "validation_failed",
			rest.do("PATCH", tp, adminTok.GetAccessToken(), map[string]any{"sign_up": bad})); md["sign_up"] == "" {
			t.Fatalf("%q: refused without naming the field: %v", bad, md)
		}
	}
	if p := must(set(admin, "invited"))(t).GetPolicy(); p.GetSignUp() != "invited" {
		t.Fatalf("the update does not show its change: %v", p)
	}
	check("invited")

	fresh, taken := register(c, "bob@example.com"), register(c, "admin@example.com")
	sameAsREST(t, fresh, codes.PermissionDenied, "sign_up_closed",
		rest.do("POST", "/api/v1/auth/register", basicAuthOf(c), map[string]any{"email": "bob@example.com", "password": password}))
	expect(t, taken, codes.PermissionDenied, "sign_up_closed")
	if status.Convert(taken).Message() != status.Convert(fresh).Message() {
		t.Fatalf("a taken address answers %v, a new one %v", taken, fresh)
	}
	if err := register(other, "bob@example.com"); err != nil { // the other tenant stays open
		t.Fatal(err)
	}

	must(set(admin, "open"))(t)
	check("open")
	if err := register(c, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestSignUpClosedOPAQUE(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	id, record := h.opaqueRegistration(c, "ada@example.com")
	h.closeSignUp(tid)
	_, err := h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{
		Email: "bob@example.com", Name: "Bob", RegistrationRequest: paketest.RegistrationRequest()})
	expect(t, err, codes.PermissionDenied, "sign_up_closed")
	_, err = h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record})
	expect(t, err, codes.PermissionDenied, "sign_up_closed")
}

func TestSignUpClosedSocial(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	signIn := func(user any) error {
		t.Helper()
		st := h.startSignIn("google")
		_, err := h.finishSignIn("google", st, h.consent(st, user))
		return err
	}
	if err := signIn(googleGrace); err != nil { // signs up, and is linked
		t.Fatal(err)
	}
	h.closeSignUp(h.tenantID)
	heidi := googleGrace
	heidi.Sub, heidi.Email = "g-heidi", "heidi@example.com"
	expect(t, signIn(googleAda), codes.PermissionDenied, "sign_up_closed") // has an account, not linked
	expect(t, signIn(heidi), codes.PermissionDenied, "sign_up_closed")
	if err := signIn(googleGrace); err != nil {
		t.Fatal(err)
	}
}
