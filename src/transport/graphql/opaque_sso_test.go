package graphqlapi_test

import (
	"maps"
	"testing"
)

// OPAQUE sign-in (experimental) next to prompt, max_age and single sign-on
// (not ready to use). internal/httpapi and the gRPC module have the same tests.

// prompt=none and prompt=consent are answered before the proof is looked at, so
// the sign-in is not used up. max_age=0 is met by the proof.
func TestOPAQUEGraphQLWithPromptAndMaxAge(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")
	loginID, ke3 := e.startPublic(spa, "ada@example.com")
	restID, restKE3 := e.startPublic(spa, "ada@example.com")
	pair := func(extra M) M {
		in := M{"opaqueLoginId": loginID, "ke3": ke3}
		maps.Copy(in, extra)
		return in
	}
	for prompt, code := range map[string]string{"none": "login_required", "consent": "consent_required", "none login": "invalid_request"} {
		rest := e.harness.rest("POST", "/api/v1/oauth/authorize", "", M{"client_id": spa, "redirect_uri": redirectURI, "response_type": "code",
			"state": "xyz-state", "scope": "profile", "code_challenge": challengeFor(verifier), "code_challenge_method": "S256",
			"prompt": prompt, "max_age": 3600, "opaque_login_id": restID, "ke3": restKE3})
		e.sameAsREST(e.authorize(spa, pair(M{"prompt": prompt, "maxAge": 3600})), code, rest)
	}
	e.redeem(spa, e.authorize(spa, pair(M{"prompt": "login", "maxAge": 0})), "ada@example.com")
}

// Single sign-on takes no OPAQUE field, and no mfaToken or enrollmentToken that
// follows an OPAQUE proof. A refused token still works at the sign-in app's own
// second step. After a switch to OPAQUE an older ssoToken opens nothing.
func TestSSOWithOPAQUEGraphQL(t *testing.T) {
	w := ssoSetup(t, withOPAQUE(true))
	e := &opaqueEnv{harness: w.h, tenant: w.tenantID, client: w.signIn, seen: map[string][]string{}}
	for _, field := range []string{"opaqueLoginId", "ke3"} {
		r := w.authorize(w.signIn, M{field: "x"})
		if len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" || r.at("ssoAuthorize") != nil {
			t.Errorf("%s: got %s, want an unknown field", field, r.Raw)
		}
	}

	// ada has a password and a shared sign-in, and switches to OPAQUE.
	shared := e.ok(w.authorize(w.signIn, M{"email": "ada@example.com", "password": password})).str("ssoAuthorize.ssoToken")
	e.ok(w.authorize(w.signIn, M{"ssoToken": shared, "prompt": "none"}))
	access := e.ok(e.gql(w.signIn, loginMutation, M{"email": "ada@example.com", "password": password})).str("login.tokens.accessToken")
	id, record := e.registered("startOpaqueSwitch", e.startSwitch(access))
	e.ok(e.gql(access, finishOpaqueSwitchMutation, M{"registrationId": id, "record": record}))
	r := e.fails(w.authorize(w.signIn, M{"ssoToken": shared, "prompt": "none"}), "login_required")
	wantPromptRedirect(t, "after a switch", r.Errors[0].Extensions.Details)

	refused := func(ssoField, stepVar, token, code string) {
		t.Helper()
		e.fails(w.authorize(w.signIn, M{ssoField: token, "mfaCode": code}), "invalid_request")
		e.ok(e.gql(w.signIn, secondStepMutation, M{stepVar: token, "c": code}))
	}
	secret, _ := e.enrol(access)
	loginID, ke3 := e.start(w.signIn, "ada@example.com")
	refused("mfaToken", "t", e.challenge(e.finish(w.signIn, loginID, ke3)), totp(e.harness, secret))

	e.signUp("bob@example.com")
	e.ok(e.gql(adminKey, updatePolicyMutation, M{"t": w.tenantID, "in": M{"mfaRequired": "all"}}))
	restID, restKE3 := e.start(w.signIn, "bob@example.com")
	rest := e.harness.rest("POST", "/api/v1/auth/opaque/login/finish", w.signIn, M{"login_id": restID, "ke3": restKE3})
	loginID, ke3 = e.start(w.signIn, "bob@example.com")
	token := e.enrollmentToken(e.finish(w.signIn, loginID, ke3), rest)
	secret = e.enrollmentSecret(e.ok(e.gql(w.signIn, enrollMutation, M{"e": token})))
	refused("enrollmentToken", "e", token, totp(e.harness, secret))
}
