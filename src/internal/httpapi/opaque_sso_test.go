package httpapi_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// OPAQUE sign-in (experimental) next to prompt, max_age and single sign-on
// (not ready to use). The GraphQL and gRPC modules have the same tests.

// prompt=none and prompt=consent are answered before the proof is looked at, so
// the sign-in is not used up. max_age=0 is met by the proof.
func TestOPAQUEWithPromptAndMaxAge(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	spa := h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey,
		M{"name": "spa", "type": "public", "redirect_uris": []string{redirectURI}, "allowed_origins": []string{"https://app.example.com"}}), 201, "").get(t, "client_id")
	h.signUp("ada@example.com")
	st := h.expect(h.do("POST", opaqueLoginStart, "", M{"client_id": spa, "email": "ada@example.com", "ke1": b64(testKE1)}), 200, "")
	ke2, err := base64.RawURLEncoding.DecodeString(st.get(t, "ke2"))
	if err != nil {
		t.Fatal(err)
	}
	loginID, ke3 := st.get(t, "login_id"), b64(stubProof(bytes.TrimPrefix(ke2, []byte("ke2:")), testKE1))
	send := func(extra M) response {
		b := M{"opaque_login_id": loginID, "ke3": ke3}
		for k, v := range authParams(spa) {
			b[k] = v[0]
		}
		for k, v := range extra {
			b[k] = v
		}
		return h.authorize(b)
	}
	for prompt, code := range map[string]string{"none": "login_required", "consent": "consent_required", "none login": "invalid_request"} {
		if r := h.expect(send(M{"prompt": prompt, "max_age": 3600}), 400, code); len(r.Body.Error.Details) != 0 {
			t.Errorf("prompt=%s: unexpected details: %s", prompt, r.Raw)
		}
	}
	code := h.expect(send(M{"prompt": "login", "max_age": 0}), 200, "").get(t, "code")
	if status, tok := h.token(exchange(spa, code), ""); status != 200 || tok["access_token"] == nil {
		t.Fatalf("token response: %d", status)
	}
}

// Single sign-on takes no OPAQUE field, and no mfa_token or enrollment_token
// that follows an OPAQUE proof. A refused token still works at the sign-in app's
// own second step. After a switch to OPAQUE an older sso_token opens nothing.
func TestSSOWithOPAQUEREST(t *testing.T) {
	w := ssoSetupWith(t, func(o *service.Options) {
		o.MFAKey = strings.Repeat("m", 32)
		o.OPAQUE, o.OPAQUEKey = stubPake{}, bytes.Repeat([]byte{7}, 32)
	}, nil)
	h := &opaqueHarness{harness: w.h, tenantID: w.tenantID, client: w.signIn, seen: map[string][]string{}}
	for _, field := range []string{"opaque_login_id", "ke3"} {
		h.expect(w.authorize(M{field: "x"}), 400, "invalid_json")
	}
	secretOf := func(r response) []byte {
		t.Helper()
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(r.get(t, "secret"))
		if err != nil || len(secret) == 0 {
			t.Fatal("no usable TOTP secret")
		}
		return secret
	}

	// ada has a password and a shared sign-in, and switches to OPAQUE.
	shared, _ := decodeObj(t, h.expect(w.authorize(M{"email": "ada@example.com", "password": password}), 200, ""))["sso_token"].(string)
	h.expect(w.authorize(M{"sso_token": shared, "prompt": "none"}), 200, "")
	access := h.expect(h.do("POST", "/api/v1/auth/login", w.signIn, M{"email": "ada@example.com", "password": password}), 200, "").get(t, "access_token")
	id, record := h.registration(opaqueSwitchStart, access, M{})
	h.expect(h.do("POST", opaqueSwitchEnd, access, M{"registration_id": id, "record": record}), 204, "")
	wantPromptRedirect(t, "after a switch", h.expect(w.authorize(M{"sso_token": shared, "prompt": "none"}), 400, "login_required").Body.Error.Details)

	refused := func(field, token, code string) {
		t.Helper()
		h.expect(w.authorize(M{field: token, "mfa_code": code}), 400, "invalid_request")
		h.expect(h.do("POST", "/api/v1/auth/login/mfa", w.signIn, M{field: token, "mfa_code": code}), 200, "")
	}
	setup := secretOf(h.expect(h.do("POST", mfaPath+"/totp", access, M{}), 200, ""))
	h.expect(h.do("POST", mfaPath+"/totp/confirm", access, M{"mfa_code": testutil.TOTP(h.env.Clock, setup)}), 200, "")
	h.env.Clock.Advance(time.Minute) // a code works once
	r := h.expect(h.finish(h.start("ada@example.com")), 401, "mfa_required")
	refused("mfa_token", r.Body.Error.Details["mfa_token"], testutil.TOTP(h.env.Clock, setup))

	h.signUp("bob@example.com")
	h.expect(h.do("PATCH", "/api/v1/tenants/"+w.tenantID+"/policy", adminKey, M{"mfa_required": "all"}), 200, "")
	token := h.expect(h.finish(h.start("bob@example.com")), 401, "mfa_enrollment_required").Body.Error.Details["enrollment_token"]
	secret := secretOf(h.expect(h.do("POST", "/api/v1/auth/login/mfa/enroll", w.signIn, M{"enrollment_token": token}), 200, ""))
	refused("enrollment_token", token, testutil.TOTP(h.env.Clock, secret))
}
