package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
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

var resetToken = regexp.MustCompile(`chp_[A-Za-z0-9_-]+`)

// TestServerGenericOIDC signs up and in at a generic OpenID Connect provider
// through the real server (SQLite, migrations, the HTTP API) wired as main
// wires it, with a fake provider on the loopback address. The provider and the
// link survive a restart, a password reset removes the link, and a server
// without CHABI_SOCIAL_OIDC does not use the stored provider.
func TestServerGenericOIDC(t *testing.T) {
	oidc := socialtest.NewOIDC(t)
	exts := server.Extension{Name: "fake-social", Social: socialtest.New(t).ClientWith(oidc, 10*time.Second)}
	smtp := startSMTP(t, "127.0.0.1:0")
	dir, env := t.TempDir(), smtpEnv(smtp.ln.Addr().String())
	env["CHABI_SOCIAL_KEY"] = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	env["CHABI_SOCIAL_OIDC"] = "true"
	in := start(t, dir, env, exts)

	const (
		callback   = "https://app.example.com/social"
		external   = "/api/v1/auth/external/acme-sso"
		identities = "/api/v1/users/me/external-identities"
		password   = "correct horse battery"
	)
	secrets := []string{socialtest.DefaultClientSecret} // must not be in the audit trail or a log
	noSecretsLogged := func() {
		t.Helper()
		for _, s := range append(oidc.Issued(), secrets...) {
			if in.logged(s) {
				t.Error("the log contains a secret value")
			}
		}
	}
	refused := func(step string, status int, code, path, auth string, body any) {
		t.Helper()
		if got, _, gotCode := in.send("POST", path, auth, body); got != status || gotCode != code {
			t.Fatalf("%s: got %d %s, want %d %s", step, got, gotCode, status, code)
		}
	}

	var tenant, app struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	type tokens struct {
		Access string `json:"access_token"`
		User   struct{ ID, Email string }
	}
	in.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	base := "/api/v1/tenants/" + tenant.ID
	in.want("application", 201, &app, "POST", base+"/applications", testAdminKey, map[string]any{"name": "web",
		"redirect_uris": []string{callback}})
	client := fmt.Sprint(app.ClientID, ":", app.ClientSecret)

	// A user who administers this tenant, and nothing else, names the provider.
	var boss tokens
	var user struct{ ID string }
	var roles []struct{ ID, Name string }
	creds := map[string]any{"email": "boss@example.com", "password": password}
	in.want("administrator", 201, &user, "POST", "/api/v1/auth/register", client, creds)
	in.want("roles", 200, &roles, "GET", base+"/roles", testAdminKey, nil)
	if len(roles) != 1 {
		t.Fatalf("a new tenant has %d roles", len(roles))
	}
	in.want("administrator's role", 204, nil, "PUT", base+"/users/"+user.ID+"/roles/"+roles[0].ID, testAdminKey, nil)
	in.want("administrator's sign-in", 200, &boss, "POST", "/api/v1/auth/login", client, creds)
	var view struct {
		Issuer          string `json:"issuer"`
		ClientSecretSet bool   `json:"client_secret_set"`
	}
	in.want("configure acme-sso", 200, &view, "PUT", base+"/identity-providers/acme-sso", boss.Access, map[string]any{
		"issuer": oidc.Issuer, "client_id": "cid-oidc", "client_secret": socialtest.DefaultClientSecret,
		"enabled": true, "allow_sign_up": true, "trust_email_verified": true})
	if view.Issuer != oidc.Issuer || !view.ClientSecretSet {
		t.Fatalf("configured %+v", view)
	}

	// atProvider starts at Chabi, consents at the provider and returns the
	// body of the finish.
	grace := socialtest.OIDCUser{Sub: "s-grace", Email: "grace@example.com", Name: "Grace", EmailVerified: true}
	atProvider := func(step string) map[string]any {
		t.Helper()
		var st struct {
			AuthorizationURL string `json:"authorization_url"`
			State            string `json:"state"`
		}
		in.want(step+": start", 200, &st, "POST", external+"/start", client, map[string]any{"redirect_uri": callback})
		code, state := oidc.Consent(st.AuthorizationURL, grace)
		if code == "" || state != st.State {
			t.Fatalf("%s: the provider refused the authorization URL", step)
		}
		secrets = append(secrets, code, state)
		return map[string]any{"state": state, "code": code}
	}
	type link struct{ ID, Provider, Email string }

	// Sign up: the new user is signed in and has the link.
	var first tokens
	in.want("sign up", 200, &first, "POST", external+"/finish", client, atProvider("sign up"))
	if first.User.Email != grace.Email {
		t.Fatalf("signed up as %q", first.User.Email)
	}
	in.want("the new session", 200, &user, "GET", "/api/v1/users/me", first.Access, nil)
	if user.ID == "" || user.ID != first.User.ID {
		t.Fatalf("the access token is for %q, not for %q", user.ID, first.User.ID)
	}
	var links []link
	in.want("list", 200, &links, "GET", identities, first.Access, nil)
	if len(links) != 1 || links[0].Provider != "acme-sso" || links[0].Email != grace.Email {
		t.Fatalf("links after the sign-up: %+v", links)
	}

	// After a restart the sealed secret still opens and the link still counts.
	noSecretsLogged()
	in.stop()
	in = start(t, dir, env, exts)
	var second tokens
	in.want("sign in after a restart", 200, &second, "POST", external+"/finish", client, atProvider("sign in after a restart"))
	if second.User.ID != first.User.ID {
		t.Fatalf("signed in as %q, not as %q", second.User.ID, first.User.ID)
	}

	// Grace has no password, but her mailbox can set one. The reset removes the
	// link: the provider account no longer signs her in, the password does.
	in.want("forgot password", 202, nil, "POST", "/api/v1/auth/password/forgot", client, map[string]any{"email": grace.Email})
	token := ""
	for token == "" { // the sign-up has sent her an email too
		token = resetToken.FindString(smtp.waitFor(t, grace.Email, 10*time.Second).data)
	}
	secrets = append(secrets, token)
	in.want("reset", 204, nil, "POST", "/api/v1/auth/password/reset", "", map[string]any{"token": token, "new_password": password})
	refused("sign in at the provider after the reset", 403, "external_account_not_linked", external+"/finish", client,
		atProvider("sign in at the provider after the reset"))
	var third tokens
	in.want("sign in with the password", 200, &third, "POST", "/api/v1/auth/login", client,
		map[string]any{"email": grace.Email, "password": password})
	if third.User.ID != first.User.ID {
		t.Fatalf("the password signs in %q, not %q", third.User.ID, first.User.ID)
	}
	in.want("list after the reset", 200, &links, "GET", identities, third.Access, nil)
	if len(links) != 0 {
		t.Fatalf("links after the reset: %+v", links)
	}

	// The tenant's audit trail has every step and no secret.
	status, trail, _ := in.send("GET", base+"/audit-events?limit=100", boss.Access, nil)
	if status != 200 {
		t.Fatalf("audit events: %d", status)
	}
	for _, typ := range []string{"identity_provider.updated", "user.external.signed_up", "user.external.unlinked", "user.password.reset"} {
		if !strings.Contains(string(trail), `"type":"`+typ+`"`) {
			t.Errorf("no %s event", typ)
		}
	}
	for _, s := range append(oidc.Issued(), secrets...) {
		if strings.Contains(string(trail), s) {
			t.Error("the audit trail contains a secret value")
		}
	}

	// Without the switch the stored provider is as good as not there. start put
	// the variable in the environment and restores it when the test ends.
	noSecretsLogged()
	in.stop()
	delete(env, "CHABI_SOCIAL_OIDC")
	if err := os.Unsetenv("CHABI_SOCIAL_OIDC"); err != nil {
		t.Fatal(err)
	}
	in = start(t, dir, env, exts)
	defer in.stop()
	requests := oidc.Hits("discovery")
	refused("start without CHABI_SOCIAL_OIDC", 409, "provider_not_configured", external+"/start", client, map[string]any{"redirect_uri": callback})
	if oidc.Hits("discovery") != requests {
		t.Error("the provider was called although CHABI_SOCIAL_OIDC is unset")
	}
}
