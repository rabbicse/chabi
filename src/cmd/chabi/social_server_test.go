package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// TestServerSocial signs up, signs in, links and unlinks through the real
// server (SQLite, migrations, the HTTP API) wired as main wires it, with the
// providers replaced by fakes through server.Extension.Social. The real
// Google and GitHub are never called.
func TestServerSocial(t *testing.T) {
	fake := socialtest.New(t)
	exts := server.Extension{Name: "fake-social", Social: fake.Client(10 * time.Second)}
	in := start(t, t.TempDir(), map[string]string{
		"CHABI_MFA_KEY":    "an-mfa-secret-of-at-least-32-characters!",
		"CHABI_SOCIAL_KEY": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))),
	}, exts)

	const callback = "https://app.example.com/social"
	var tenant, app, spa struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	in.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	apps := "/api/v1/tenants/" + tenant.ID + "/applications"
	in.want("application", 201, &app, "POST", apps, testAdminKey, map[string]any{"name": "web",
		"redirect_uris": []string{callback}})
	in.want("public application", 201, &spa, "POST", apps, testAdminKey, map[string]any{"name": "spa", "type": "public",
		"redirect_uris": []string{keyRedirect, callback}, "allowed_origins": []string{keyOrigin}})
	client := fmt.Sprint(app.ClientID, ":", app.ClientSecret)

	// The tenant's administrator configures both providers.
	idp := "/api/v1/tenants/" + tenant.ID + "/identity-providers/"
	for _, p := range []string{"google", "github"} {
		var view struct {
			ClientSecretSet bool `json:"client_secret_set"`
		}
		in.want("configure "+p, 200, &view, "PUT", idp+p, testAdminKey, map[string]any{"client_id": "cid-" + p,
			"client_secret": socialtest.DefaultClientSecret, "enabled": true, "allow_sign_up": p == "google"})
		if !view.ClientSecretSet {
			t.Fatalf("%s: the secret was not stored", p)
		}
	}

	type start struct {
		AuthorizationURL string `json:"authorization_url"`
		State            string `json:"state"`
	}
	type tokens struct {
		Access string `json:"access_token"`
		User   struct{ ID, Email string }
	}
	ada := socialtest.GoogleUser{Sub: "g-ada", Email: "ada@example.com", Name: "Ada", EmailVerified: true}
	signIn := func(step, provider string, user any, want int, out any) {
		t.Helper()
		var st start
		in.want(step+": start", 200, &st, "POST", "/api/v1/auth/external/"+provider+"/start", client, map[string]any{"redirect_uri": callback})
		var code string
		switch u := user.(type) {
		case socialtest.GoogleUser:
			code, _ = fake.ConsentGoogle(st.AuthorizationURL, u)
		case socialtest.GitHubUser:
			code, _ = fake.ConsentGitHub(st.AuthorizationURL, u)
		}
		in.want(step+": finish", want, out, "POST", "/api/v1/auth/external/"+provider+"/finish", client,
			map[string]any{"state": st.State, "code": code})
	}

	// Sign up with Google: a user without a password, who is signed in.
	var first tokens
	signIn("sign up", "google", ada, 200, &first)
	if first.Access == "" || first.User.Email != "ada@example.com" {
		t.Fatalf("sign up answered %+v", first)
	}
	in.want("the new session", 200, nil, "GET", "/api/v1/users/me", first.Access, nil)

	// Turn on MFA (a recent sign-in stands in for the password).
	var setup struct{ Secret string }
	in.want("TOTP setup", 200, &setup, "POST", "/api/v1/users/me/mfa/totp", first.Access, map[string]any{})
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	step := testutil.TOTPStepNow(t, secret) // a step whose code is not also a later one's
	var recovery struct {
		Codes []string `json:"recovery_codes"`
	}
	in.want("TOTP confirm", 200, &recovery, "POST", "/api/v1/users/me/mfa/totp/confirm", first.Access,
		map[string]any{"mfa_code": security.TOTPCode(secret, step)})
	if len(recovery.Codes) < 2 {
		t.Fatal("no recovery codes")
	}

	// Signing in with Google again needs the second step, at /auth/login/mfa.
	var token struct {
		Token string `json:"mfa_token"`
	}
	signIn("sign in", "google", ada, 401, &token)
	if token.Token == "" {
		t.Fatal("no mfa_token")
	}
	var second tokens
	in.want("second step", 200, &second, "POST", "/api/v1/auth/login/mfa", client,
		map[string]any{"mfa_token": token.Token, "mfa_code": security.TOTPCode(secret, step+1)})
	if second.User.ID != first.User.ID {
		t.Fatalf("signed in as another user: %+v", second)
	}

	// Link GitHub, as a user without a password: the recent sign-in is the proof.
	ghAda := socialtest.GitHubUser{ID: 4242, Login: "ada", Emails: []socialtest.GitHubEmail{{Email: "ada@example.com", Primary: true, Verified: true}}}
	var link start
	in.want("link start", 200, &link, "POST", "/api/v1/users/me/external-identities/github/start", second.Access,
		map[string]any{"redirect_uri": callback})
	code, _ := fake.ConsentGitHub(link.AuthorizationURL, ghAda)
	var linked struct{ ID, Provider, Email string }
	in.want("link finish", 201, &linked, "POST", "/api/v1/users/me/external-identities/github/finish", second.Access,
		map[string]any{"state": link.State, "code": code})
	if linked.ID == "" || linked.Provider != "github" || linked.Email != "ada@example.com" {
		t.Fatalf("linked %+v", linked)
	}

	// Sign in with GitHub at /oauth/authorize from the browser app, then finish MFA there.
	verifier := "a-code-verifier-of-at-least-forty-three-characters"
	sum := sha256.Sum256([]byte(verifier))
	authorize := map[string]any{"redirect_uri": keyRedirect, "response_type": "code", "state": "s",
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256"}
	var st start
	in.want("authorize: start", 200, &st, "POST", "/api/v1/auth/external/github/start", "",
		map[string]any{"client_id": spa.ClientID, "redirect_uri": callback, "authorize": authorize}, "Origin", keyOrigin)
	code, _ = fake.ConsentGitHub(st.AuthorizationURL, ghAda)
	body := map[string]any{"client_id": spa.ClientID, "external_state": st.State, "external_code": code}
	for k, v := range authorize {
		body[k] = v
	}
	in.want("authorize: finish", 401, &token, "POST", "/api/v1/oauth/authorize", "", body, "Origin", keyOrigin)
	step2 := map[string]any{"client_id": spa.ClientID, "mfa_token": token.Token, "mfa_code": recovery.Codes[0]}
	for k, v := range authorize {
		step2[k] = v
	}
	var az struct{ Code string }
	in.want("authorize: second step", 200, &az, "POST", "/api/v1/oauth/authorize", "", step2, "Origin", keyOrigin)
	if !strings.HasPrefix(az.Code, "chc_") {
		t.Fatalf("authorization code %q", az.Code)
	}

	// List, then unlink GitHub; Google, the other way in, cannot be removed.
	var list []struct {
		ID, Provider string
		LastUsedAt   *time.Time `json:"last_used_at"`
	}
	in.want("list", 200, &list, "GET", "/api/v1/users/me/external-identities", second.Access, nil)
	if len(list) != 2 {
		t.Fatalf("list: %+v", list)
	}
	var googleID string
	for _, x := range list {
		if x.Provider == "google" {
			googleID = x.ID
		}
		if x.LastUsedAt == nil {
			t.Errorf("%s was used to sign in but shows no last use", x.Provider)
		}
	}
	in.want("unlink github", 204, nil, "POST", "/api/v1/users/me/external-identities/"+linked.ID+"/remove", second.Access, map[string]any{})
	in.want("list again", 200, &list, "GET", "/api/v1/users/me/external-identities", second.Access, nil)
	if len(list) != 1 || list[0].Provider != "google" {
		t.Fatalf("list after unlinking: %+v", list)
	}
	in.want("unlink the last way in", 409, nil, "POST", "/api/v1/users/me/external-identities/"+googleID+"/remove", second.Access, map[string]any{})

	// Nothing the flows handled is in the server's log.
	for _, s := range []string{socialtest.DefaultClientSecret, st.State, link.State, code, token.Token, recovery.Codes[0]} {
		if in.logged(s) {
			t.Errorf("the log contains a secret value")
		}
	}
}
