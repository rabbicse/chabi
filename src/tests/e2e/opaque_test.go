package e2e

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bytemare/ksf"
	opaquelib "github.com/bytemare/opaque"
)

// These tests run OPAQUE (RFC 9807) against real server processes with the
// library's own client, configured with the suite every Chabi client must use:
// ristretto255, SHA-512, an empty context, and Argon2id with a 16-byte zero
// salt, a 64-byte output and t=3, m=65536 KiB, p=4. Argon2id runs on the
// client only, once per registration and once per sign-in, so each of those
// takes a noticeable moment; the tests keep their number small.

func opaqueConfiguration() *opaquelib.Configuration {
	return &opaquelib.Configuration{
		OPRF: opaquelib.RistrettoSha512,
		AKE:  opaquelib.RistrettoSha512,
		KSF:  ksf.Argon2id,
		KDF:  crypto.SHA512,
		MAC:  crypto.SHA512,
		Hash: crypto.SHA512,
	}
}

func opaqueKSF() *opaquelib.ClientOptions {
	return &opaquelib.ClientOptions{KSFParameters: []uint64{3, 65536, 4}, KSFSalt: make([]byte, 16), KSFLength: 64}
}

// opaqueKey returns a new CHABI_OPAQUE_KEY.
func opaqueKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("no randomness: %v", err)
	}
	return base64.StdEncoding.EncodeToString(key)
}

var b64url = base64.RawURLEncoding

// opaqueUser is a person with a password, on the client side.
type opaqueUser struct {
	t *testing.T
	c *apiClient
}

func (o *opaqueUser) client() *opaquelib.Client {
	o.t.Helper()
	cl, err := opaquelib.NewClient(opaqueConfiguration())
	if err != nil {
		o.t.Fatal("cannot make an OPAQUE client")
	}
	return cl
}

// register runs a registration: start on startOn (startBody and a
// registration_request) and finish on finishOn (finishBody, the
// registration_id and the record), and checks that the finish answers want.
// bearer authorises both requests, if set.
func (o *opaqueUser) register(ctx context.Context, step string, startOn, finishOn instance, path, bearer string,
	startBody, finishBody map[string]string, password string, want int, out any) {
	o.t.Helper()
	cl := o.client()
	req, err := cl.RegistrationInit([]byte(password))
	if err != nil {
		o.t.Fatalf("%s: the client cannot start", step)
	}
	startBody["registration_request"] = b64url.EncodeToString(req.Serialize())
	var started struct {
		ID       string `json:"registration_id"`
		Response string `json:"registration_response"`
	}
	o.c.want(ctx, step+": start on "+startOn.name, startOn, "POST", path+"/start", bearer, startBody, http.StatusOK, &started)
	raw, err := b64url.DecodeString(started.Response)
	if err != nil {
		o.t.Fatalf("%s: registration_response is not unpadded base64url", step)
	}
	resp, err := cl.Deserialize.RegistrationResponse(raw)
	if err != nil {
		o.t.Fatalf("%s: the client cannot read registration_response", step)
	}
	upload, _, err := cl.RegistrationFinalize(resp, nil, nil, opaqueKSF())
	if err != nil {
		o.t.Fatalf("%s: the client cannot finish", step)
	}
	finishBody["registration_id"] = started.ID
	finishBody["record"] = b64url.EncodeToString(upload.Serialize())
	o.c.want(ctx, step+": finish on "+finishOn.name, finishOn, "POST", path+"/finish", bearer, finishBody, want, out)
}

// login is a sign-in that has started: the login_id and the client's proof.
type login struct{ ID, KE3 string }

// start sends ke1 to start, with startBody (application credentials and the
// email), and works out ke3 from the answer with password. It fails the
// test if the client cannot: the password is wrong.
func (o *opaqueUser) start(ctx context.Context, step string, on instance, startBody map[string]string, password string) login {
	o.t.Helper()
	cl := o.client()
	ke1, err := cl.GenerateKE1([]byte(password))
	if err != nil {
		o.t.Fatalf("%s: the client cannot start", step)
	}
	startBody["ke1"] = b64url.EncodeToString(ke1.Serialize())
	var started struct {
		ID  string `json:"login_id"`
		KE2 string `json:"ke2"`
	}
	o.c.want(ctx, step+": start on "+on.name, on, "POST", "/api/v1/auth/opaque/login/start", "", startBody, http.StatusOK, &started)
	raw, err := b64url.DecodeString(started.KE2)
	if err != nil || started.ID == "" {
		o.t.Fatalf("%s: the start on %s returned no login_id or a ke2 that is not unpadded base64url", step, on.name)
	}
	ke2, err := cl.Deserialize.KE2(raw)
	if err != nil {
		o.t.Fatalf("%s: the client cannot read ke2", step)
	}
	ke3, _, _, err := cl.GenerateKE3(ke2, nil, nil, opaqueKSF())
	if err != nil {
		o.t.Fatalf("%s: the client cannot make a proof from ke2", step)
	}
	return login{ID: started.ID, KE3: b64url.EncodeToString(ke3.Serialize())}
}

// waitForToken returns the first token with prefix that the server has
// written to its log (the log mailer), waiting up to 10 seconds.
func waitForToken(ctx context.Context, t *testing.T, p *process, prefix string) string {
	t.Helper()
	re := regexp.MustCompile(prefix + `[A-Za-z0-9_-]+`)
	for range 200 {
		if tok := re.FindString(p.logs.String()); tok != "" {
			return tok
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for an email")
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("no %s token was emailed", prefix)
	return ""
}

// opaqueSetup creates a tenant with a confidential application and a public
// one that may use the authorization code flow.
func opaqueSetup(ctx context.Context, t *testing.T, c *apiClient, on instance, adminKey string) (creds func(map[string]string) map[string]string, spaID string) {
	t.Helper()
	var tn struct{ ID string }
	slug := "opaque-" + randomHex(t, 6)
	c.want(ctx, "setup: create the tenant", on, "POST", "/api/v1/tenants", adminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "setup: create the application", on, "POST", "/api/v1/tenants/"+tn.ID+"/applications", adminKey,
		map[string]string{"name": "opaque-app", "type": "confidential"}, http.StatusCreated, &app)
	var spa struct {
		ClientID string `json:"client_id"`
	}
	c.want(ctx, "setup: create the public application", on, "POST", "/api/v1/tenants/"+tn.ID+"/applications", adminKey,
		map[string]any{"name": "opaque-spa", "type": "public", "redirect_uris": []string{opaqueRedirect}}, http.StatusCreated, &spa)
	return func(extra map[string]string) map[string]string {
		m := map[string]string{"client_id": app.ClientID, "client_secret": app.ClientSecret}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}, spa.ClientID
}

const opaqueRedirect = "https://app.e2e.test/callback"

// TestOPAQUE signs up, signs in, switches, resets, signs in through the
// authorization code flow and with MFA, all with OPAQUE on one server.
func TestOPAQUE(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_OPAQUE_KEY": opaqueKey(t), "CHABI_MFA_KEY": randomHex(t, 24)})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	o := &opaqueUser{t: t, c: c}
	creds, spaID := opaqueSetup(ctx, t, c, S, p.AdminKey)
	email := "u-" + randomHex(t, 6) + "@e2e.test"
	pw := []string{randomHex(t, 16), randomHex(t, 16), randomHex(t, 16)}
	finish := func(step string, l login, want int, out any) {
		t.Helper()
		c.want(ctx, step+": finish", S, "POST", "/api/v1/auth/opaque/login/finish", "",
			creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), want, out)
	}
	me := func(step, access string, want int) {
		t.Helper()
		c.want(ctx, step, S, "GET", "/api/v1/users/me", access, nil, want, nil)
	}

	// Step 1: sign up, once, then sign in. The password route has nothing to check.
	var user struct{ ID string }
	registration := creds(nil)
	o.register(ctx, "step 1: sign up", S, S, "/api/v1/auth/opaque/register", "",
		creds(map[string]string{"email": email}), registration, pw[0], http.StatusCreated, &user)
	if user.ID == "" {
		t.Fatal("step 1: the sign-up returned no user")
	}
	c.want(ctx, "step 1: the same registration again", S, "POST", "/api/v1/auth/opaque/register/finish", "",
		registration, http.StatusBadRequest, nil)
	var first tokenPair
	l := o.start(ctx, "step 1: sign in", S, creds(map[string]string{"email": email}), pw[0])
	finish("step 1: sign in", l, http.StatusOK, &first)
	me("step 1: the new session", first.Access, http.StatusOK)
	finish("step 1: the same login again", l, http.StatusUnauthorized, nil)
	c.want(ctx, "step 1: the password route", S, "POST", "/api/v1/auth/login", "",
		creds(map[string]string{"email": email, "password": pw[0]}), http.StatusUnauthorized, nil)

	// Step 2: switch to a new password while freshly signed in. The calling
	// session stays signed in; the new password signs in.
	o.register(ctx, "step 2: switch", S, S, "/api/v1/users/me/opaque", first.Access,
		map[string]string{}, map[string]string{}, pw[1], http.StatusNoContent, nil)
	me("step 2: the session that switched", first.Access, http.StatusOK)
	var second tokenPair
	finish("step 2: sign in with the new password",
		o.start(ctx, "step 2: sign in with the new password", S, creds(map[string]string{"email": email}), pw[1]), http.StatusOK, &second)

	// Step 3: reset with an emailed reset token. Every session ends.
	c.want(ctx, "step 3: ask for a reset", S, "POST", "/api/v1/auth/password/forgot", "",
		creds(map[string]string{"email": email}), http.StatusAccepted, nil)
	token := waitForToken(ctx, t, p, "chp_")
	o.register(ctx, "step 3: reset", S, S, "/api/v1/auth/opaque/reset", "",
		creds(map[string]string{"token": token}), map[string]string{"token": token}, pw[2], http.StatusNoContent, nil)
	me("step 3: a session from before the reset", second.Access, http.StatusUnauthorized)

	// Step 4: the authorization code flow, with the reset password.
	verifier := randomHex(t, 32)
	sum := sha256.Sum256([]byte(verifier))
	l = o.start(ctx, "step 4: authorize", S, map[string]string{"client_id": spaID, "email": email}, pw[2])
	var az struct{ Code string }
	c.want(ctx, "step 4: authorize", S, "POST", "/api/v1/oauth/authorize", "", map[string]string{
		"client_id": spaID, "redirect_uri": opaqueRedirect, "response_type": "code", "state": "s",
		"code_challenge": b64url.EncodeToString(sum[:]), "code_challenge_method": "S256",
		"opaque_login_id": l.ID, "ke3": l.KE3,
	}, http.StatusOK, &az)
	access := exchangeCode(ctx, t, c, p, spaID, az.Code, verifier)
	me("step 4: the session from the code", access, http.StatusOK)

	// Step 5: MFA follows the proof. Turn it on with the session from step 4,
	// which is recent enough to stand in for the password.
	var setup struct{ Secret string }
	c.want(ctx, "step 5: start MFA setup", S, "POST", "/api/v1/users/me/mfa/totp", access,
		map[string]string{}, http.StatusOK, &setup)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil || len(secret) != 20 {
		t.Fatal("step 5: the server returned no usable secret")
	}
	step := totpStep(t, secret)
	c.want(ctx, "step 5: confirm MFA setup", S, "POST", "/api/v1/users/me/mfa/totp/confirm", access,
		map[string]string{"mfa_code": totpCode(secret, step)}, http.StatusOK, nil)
	l = o.start(ctx, "step 5: sign in", S, creds(map[string]string{"email": email}), pw[2])
	status, raw, ok := c.send(ctx, S, "POST", "/api/v1/auth/opaque/login/finish", "",
		creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}))
	var challenge struct {
		Data  json.RawMessage
		Error struct {
			Code    string
			Details struct {
				Token string `json:"mfa_token"`
			}
		}
	}
	if !ok || json.Unmarshal(raw, &challenge) != nil || status != http.StatusUnauthorized ||
		challenge.Error.Code != "mfa_required" || challenge.Error.Details.Token == "" || challenge.Data != nil {
		t.Fatalf("step 5: the finish returned %d, want 401 with only an mfa_token", status)
	}
	// The code must be for a later step than the one that confirmed the
	// setup, and for one the server accepts now (the previous, current or
	// next). Worked out from the clock just before it is sent, the step is
	// the current one, or the next while the confirming step is current.
	next := max(time.Now().Unix()/30, step+1)
	c.want(ctx, "step 5: the code", S, "POST", "/api/v1/auth/login/mfa", "",
		creds(map[string]string{"mfa_token": challenge.Error.Details.Token, "mfa_code": totpCode(secret, next)}), http.StatusOK, nil)
}

// exchangeCode redeems an authorization code at the token endpoint and
// returns the access token.
func exchangeCode(ctx context.Context, t *testing.T, c *apiClient, p *process, clientID, code, verifier string) string {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {opaqueRedirect}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, "POST", p.HTTPURL+"/api/v1/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal("cannot build the token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal("no answer from the token endpoint")
	}
	defer res.Body.Close()
	var tok struct {
		Access string `json:"access_token"`
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || res.StatusCode != http.StatusOK || json.Unmarshal(raw, &tok) != nil || tok.Access == "" {
		t.Fatalf("the token endpoint returned %d without an access token", res.StatusCode)
	}
	return tok.Access
}

// TestOPAQUEAcrossInstances runs two servers on one SQLite database, one
// signing-key directory and one CHABI_OPAQUE_KEY: what one starts, the other
// finishes.
func TestOPAQUEAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"CHABI_DB_DSN":     "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR":   filepath.Join(dir, "keys"),
		"CHABI_ISSUER":     sharedIssuer,
		"CHABI_ADMIN_KEY":  randomHex(t, 24),
		"CHABI_OPAQUE_KEY": opaqueKey(t),
	}
	a := startProcess(t, env) // A migrates the database and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareOPAQUE(t, a, b, env["CHABI_ADMIN_KEY"])
}

// checkInstancesShareOPAQUE checks that two servers act as one for OPAQUE:
// a registration and a sign-in started on A finish on B, and a sign-in works
// once across both. The servers must share a database, issuer, admin key and
// CHABI_OPAQUE_KEY. As in checkInstancesShareState, failures contain only the
// step, the server and a status code.
func checkInstancesShareOPAQUE(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{t: t, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	o := &opaqueUser{t: t, c: c}
	creds, _ := opaqueSetup(ctx, t, c, A, adminKey)
	email, password := "u-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)

	// The registration starts on A and finishes on B, once, for a new address
	// and for one that now has an account.
	for _, want := range []int{http.StatusCreated, http.StatusConflict} {
		body := creds(nil)
		o.register(ctx, "OPAQUE: sign up", A, B, "/api/v1/auth/opaque/register", "",
			creds(map[string]string{"email": email}), body, password, want, nil)
		c.want(ctx, "OPAQUE: the same registration again", A, "POST", "/api/v1/auth/opaque/register/finish", "",
			body, http.StatusBadRequest, nil)
	}

	// The sign-in starts on A and finishes on B, once.
	l := o.start(ctx, "OPAQUE: sign in", A, creds(map[string]string{"email": email}), password)
	var tokens tokenPair
	c.want(ctx, "OPAQUE: finish the sign-in", B, "POST", "/api/v1/auth/opaque/login/finish", "",
		creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), http.StatusOK, &tokens)
	c.want(ctx, "OPAQUE: the new session", A, "GET", "/api/v1/users/me", tokens.Access, nil, http.StatusOK, nil)
	c.want(ctx, "OPAQUE: the same login again", A, "POST", "/api/v1/auth/opaque/login/finish", "",
		creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), http.StatusUnauthorized, nil)
}

// TestOPAQUEOffByDefault checks that a server without CHABI_OPAQUE_KEY
// answers the OPAQUE routes as if they did not exist.
func TestOPAQUEOffByDefault(t *testing.T) {
	p := startProcess(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := &apiClient{t: t, http: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	status, raw, ok := c.send(ctx, instance{"the server", p}, "POST", "/api/v1/auth/opaque/login/start", "",
		map[string]string{"client_id": "app_x", "email": "a@e2e.test", "ke1": "AAAA"})
	var out struct{ Error struct{ Code string } }
	if !ok || json.Unmarshal(raw, &out) != nil || status != http.StatusNotFound || out.Error.Code != "not_found" {
		t.Fatalf("OPAQUE login start without a key returned %d %q, want 404 not_found", status, out.Error.Code)
	}
}

// TestOPAQUECredentialIDIsTheUsers sends the same ke1 at every stage of one
// account's life and compares the OPRF evaluation in ke2, which depends only
// on ke1 and the server's OPRF key for the credential ID. It must stay the
// same before the account has a record (the fake answer), after it switches
// to OPAQUE, after it switches again and after a reset; otherwise a prober
// with a fixed ke1 sees each of those happen. Another account's differs.
func TestOPAQUECredentialIDIsTheUsers(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_OPAQUE_KEY": opaqueKey(t)})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	o := &opaqueUser{t: t, c: c}
	creds, _ := opaqueSetup(ctx, t, c, S, p.AdminKey)
	email, other, pw := "u-"+randomHex(t, 6)+"@e2e.test", "v-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)
	for _, e := range []string{email, other} {
		c.want(ctx, "setup: register", S, "POST", "/api/v1/auth/register", "",
			creds(map[string]string{"email": e, "password": pw}), http.StatusCreated, nil)
	}

	cl := o.client()
	k1, err := cl.GenerateKE1([]byte(randomHex(t, 16)))
	if err != nil {
		t.Fatal("the client cannot start")
	}
	fixedKE1 := b64url.EncodeToString(k1.Serialize())
	evaluation := func(step, who string) string {
		t.Helper()
		var started struct {
			KE2 string `json:"ke2"`
		}
		c.want(ctx, step, S, "POST", "/api/v1/auth/opaque/login/start", "",
			creds(map[string]string{"email": who, "ke1": fixedKE1}), http.StatusOK, &started)
		raw, err := b64url.DecodeString(started.KE2)
		if err != nil {
			t.Fatalf("%s: ke2 is not unpadded base64url", step)
		}
		ke2, err := cl.Deserialize.KE2(raw)
		if err != nil {
			t.Fatalf("%s: the client cannot read ke2", step)
		}
		return string(ke2.CredentialResponse.EvaluatedMessage.Encode())
	}
	same := func(step, want string) {
		t.Helper()
		if evaluation(step, email) != want {
			t.Fatalf("%s: the OPRF evaluation changed", step)
		}
	}

	before := evaluation("with a password only", email)
	var session tokenPair
	c.want(ctx, "sign in with the password", S, "POST", "/api/v1/auth/login", "",
		creds(map[string]string{"email": email, "password": pw}), http.StatusOK, &session)
	o.register(ctx, "switch", S, S, "/api/v1/users/me/opaque", session.Access,
		map[string]string{}, map[string]string{}, pw, http.StatusNoContent, nil)
	same("after switching", before)
	o.register(ctx, "switch again", S, S, "/api/v1/users/me/opaque", session.Access,
		map[string]string{}, map[string]string{}, pw, http.StatusNoContent, nil)
	same("after switching again", before)

	c.want(ctx, "ask for a reset", S, "POST", "/api/v1/auth/password/forgot", "",
		creds(map[string]string{"email": email}), http.StatusAccepted, nil)
	token := waitForToken(ctx, t, p, "chp_")
	o.register(ctx, "reset", S, S, "/api/v1/auth/opaque/reset", "",
		creds(map[string]string{"token": token}), map[string]string{"token": token}, pw, http.StatusNoContent, nil)
	same("after a reset", before)
	// The record still signs in: the evaluation is the real one.
	l := o.start(ctx, "sign in", S, creds(map[string]string{"email": email}), pw)
	c.want(ctx, "sign in: finish", S, "POST", "/api/v1/auth/opaque/login/finish", "",
		creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), http.StatusOK, nil)

	if evaluation("another account", other) == before {
		t.Fatal("two accounts have the same OPRF evaluation")
	}
}
