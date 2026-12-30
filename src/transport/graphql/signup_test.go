package graphqlapi_test

import (
	"reflect"
	"testing"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
)

const registerMutation = `mutation($email: String!, $password: String!) { register(email: $email, password: $password, name: "Bob") { id } }`

// closeSignUp sets the tenant's signUp to invited.
func (h *harness) closeSignUp(tenantID string) {
	h.t.Helper()
	h.ok(h.gql(adminKey, updatePolicyMutation, M{"t": tenantID, "in": M{"signUp": "invited"}}))
}

// TestSignUpSetting: a tenant's administrator closes and opens sign-up in the
// policy and reads it back there and on the tenant. An administrator of
// another tenant cannot. Codes and details are REST's.
func TestSignUpSetting(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	tp := "/api/v1/tenants/" + tid + "/policy"
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, adminID)
	otherID, otherClient := h.tenant("beta")
	foreignID, foreign, _ := h.user(otherClient, "admin@example.com")
	h.makeAdmin(otherID, foreignID)

	check := func(want string) {
		t.Helper()
		p := h.ok(h.gql(admin, policyQuery, M{"t": tid}))
		tn := h.ok(h.gql(adminKey, `query($t: ID!) { tenant(id: $t) { signUp etag } }`, M{"t": tid}))
		if p.str("tenantPolicy.signUp") != want || p.str("tenantPolicy.effective.signUp") != want ||
			tn.str("tenant.signUp") != want || tn.str("tenant.etag") != p.str("tenantPolicy.etag") {
			t.Fatalf("policy %s, tenant %s; want signUp %q", p.Raw, tn.Raw, want)
		}
	}
	set := func(auth, v string) result {
		return h.gql(auth, updatePolicyMutation, M{"t": tid, "in": M{"signUp": v}})
	}
	register := func(client, email string) result {
		return h.gql(client, registerMutation, M{"email": email, "password": password})
	}

	check("open")
	h.sameAsREST(set(foreign, "invited"), "forbidden", h.rest("PATCH", tp, foreign, M{"sign_up": "invited"}))
	bad := h.sameAsREST(set(admin, "closed"), "validation_failed", h.rest("PATCH", tp, admin, M{"sign_up": "closed"}))
	if bad.Errors[0].Extensions.Details["sign_up"] == "" {
		t.Fatalf("refused without naming the field: %s", bad.Raw)
	}
	if r := h.ok(set(admin, "invited")); r.str("updateTenantPolicy.signUp") != "invited" {
		t.Fatalf("the update does not show its change: %s", r.Raw)
	}
	check("invited")

	fresh := h.sameAsREST(register(client, "bob@example.com"), "sign_up_closed",
		h.rest("POST", "/api/v1/auth/register", client, M{"email": "bob@example.com", "password": password}))
	taken := h.fails(register(client, "admin@example.com"), "sign_up_closed")
	if taken.Errors[0].Message != fresh.Errors[0].Message || !reflect.DeepEqual(taken.Errors[0].Extensions.Details, fresh.Errors[0].Extensions.Details) {
		t.Fatalf("a taken address answers %s, a new one %s", taken.Raw, fresh.Raw)
	}
	h.ok(register(otherClient, "bob@example.com")) // the other tenant stays open

	h.ok(set(admin, "open"))
	check("open")
	h.ok(register(client, "bob@example.com"))
}

func TestSignUpClosedOPAQUE(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	id, record := e.registration("ada@example.com")
	e.closeSignUp(e.tenant)
	e.fails(e.gql(e.client, startOpaqueRegisterMutation, M{"email": "bob@example.com", "name": "Bob",
		"registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}), "sign_up_closed")
	e.fails(e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": id, "record": record}), "sign_up_closed")
}

func TestSignUpClosedSocial(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.configure("google", true)
	signIn := func(user any) result {
		t.Helper()
		st := h.startSignIn("google")
		return h.finishSignIn("google", st, h.consent(st, user))
	}
	h.ok(signIn(googleGrace)) // signs up, and is linked
	h.closeSignUp(h.tenantID)
	heidi := googleGrace
	heidi.Sub, heidi.Email = "g-heidi", "heidi@example.com"
	h.fails(signIn(googleAda), "sign_up_closed") // has an account, not linked
	h.fails(signIn(heidi), "sign_up_closed")
	h.ok(signIn(googleGrace))
}
