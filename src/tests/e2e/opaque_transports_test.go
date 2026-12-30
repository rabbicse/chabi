package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// opaqueTransports is one user's OPAQUE client on a real server process, over
// REST (the embedded opaqueUser), GraphQL and gRPC. As in apiClient, nothing
// from a request or response reaches a failure message.
type opaqueTransports struct {
	*opaqueUser
	on           instance
	auth         chabipb.AuthServiceClient
	account      chabipb.AccountServiceClient
	clientID     string
	clientSecret string
}

// newOpaqueTransports returns the clients of p, without application
// credentials.
func newOpaqueTransports(t *testing.T, p *process) *opaqueTransports {
	t.Helper()
	conn, err := grpc.NewClient(p.GRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		t.Fatal("cannot dial the gRPC address")
	}
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(func() { hc.CloseIdleConnections(); conn.Close() })
	return &opaqueTransports{
		opaqueUser: &opaqueUser{t: t, c: &apiClient{t: t, http: hc}}, on: instance{"the server", p},
		auth: chabipb.NewAuthServiceClient(conn), account: chabipb.NewAccountServiceClient(conn),
	}
}

// in is o for the subtest t.
func (o *opaqueTransports) in(t *testing.T) *opaqueTransports {
	sub := *o
	sub.opaqueUser = &opaqueUser{t: t, c: &apiClient{t: t, http: o.c.http}}
	return &sub
}

// creds are the application's credentials and extra, for a REST body.
func (o *opaqueTransports) creds(extra map[string]string) map[string]string {
	m := map[string]string{"client_id": o.clientID, "client_secret": o.clientSecret}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// graphQL runs one operation as the application and decodes its data into out.
// It returns the error code of a field that failed, or "".
func (o *opaqueTransports) graphQL(ctx context.Context, step, query string, vars map[string]string, out any) string {
	o.t.Helper()
	vars["id"], vars["secret"] = o.clientID, o.clientSecret
	code, raw, ok := o.c.send(ctx, o.on, "POST", "/graphql", "", map[string]any{"query": query, "variables": vars})
	var env struct {
		Data   json.RawMessage
		Errors []struct{ Extensions struct{ Code string } }
	}
	if !ok || code != http.StatusOK || json.Unmarshal(raw, &env) != nil {
		o.t.Fatalf("%s: GraphQL returned %d, want 200 with a GraphQL result", step, code)
	}
	if len(env.Errors) > 0 {
		if env.Errors[0].Extensions.Code == "" {
			o.t.Fatalf("%s: GraphQL returned an error without a code", step)
		}
		return env.Errors[0].Extensions.Code
	}
	if json.Unmarshal(env.Data, out) != nil {
		o.t.Fatalf("%s: the GraphQL data has an unexpected shape", step)
	}
	return ""
}

// mustGraphQL is graphQL for an operation that must succeed.
func (o *opaqueTransports) mustGraphQL(ctx context.Context, step, query string, vars map[string]string, out any) {
	o.t.Helper()
	if code := o.graphQL(ctx, step, query, vars, out); code != "" {
		o.t.Fatalf("%s: GraphQL answered %s", step, code)
	}
}

// grpcCode is the gRPC code of err and the reason in its ErrorInfo.
func grpcCode(err error) string {
	st := status.Convert(err)
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetDomain() == "chabi" {
			return st.Code().String() + " " + info.GetReason()
		}
	}
	return st.Code().String()
}

func (o *opaqueTransports) mustGRPC(step string, err error) {
	o.t.Helper()
	if err != nil {
		o.t.Fatalf("%s: gRPC answered %s", step, grpcCode(err))
	}
}

// decoded reads a protocol message in a GraphQL answer.
func (o *opaqueTransports) decoded(step, text string) []byte {
	o.t.Helper()
	if strings.Contains(text, "=") {
		o.t.Fatalf("%s: the server's message is padded", step)
	}
	raw, err := b64url.DecodeString(text)
	if err != nil || len(raw) == 0 {
		o.t.Fatalf("%s: the server's message is not unpadded base64url", step)
	}
	return raw
}

// signUp registers a password with the client library: start sends the
// registration request, finish the record.
func (o *opaqueTransports) signUp(step, password string, start func(request []byte) (id string, response []byte), finish func(id string, record []byte)) {
	o.t.Helper()
	cl := o.client()
	req, err := cl.RegistrationInit([]byte(password))
	if err != nil {
		o.t.Fatalf("%s: the client cannot start", step)
	}
	id, raw := start(req.Serialize())
	resp, err := cl.Deserialize.RegistrationResponse(raw)
	if err != nil || id == "" {
		o.t.Fatalf("%s: no registration ID, or the client cannot read the registration response", step)
	}
	upload, _, err := cl.RegistrationFinalize(resp, nil, nil, opaqueKSF())
	if err != nil {
		o.t.Fatalf("%s: the client cannot finish", step)
	}
	finish(id, upload.Serialize())
}

// signIn sends ke1 with start and returns the login ID and the client's proof.
func (o *opaqueTransports) signIn(step, password string, start func(ke1 []byte) (id string, ke2 []byte)) (id string, ke3 []byte) {
	o.t.Helper()
	cl := o.client()
	ke1, err := cl.GenerateKE1([]byte(password))
	if err != nil {
		o.t.Fatalf("%s: the client cannot start", step)
	}
	id, raw := start(ke1.Serialize())
	ke2, err := cl.Deserialize.KE2(raw)
	if err != nil || id == "" {
		o.t.Fatalf("%s: no login ID, or the client cannot read ke2", step)
	}
	proof, _, _, err := cl.GenerateKE3(ke2, nil, nil, opaqueKSF())
	if err != nil {
		o.t.Fatalf("%s: the client cannot make a proof from ke2", step)
	}
	return id, proof.Serialize()
}

func (o *opaqueTransports) signUpGraphQL(ctx context.Context, email, password string) {
	o.t.Helper()
	const step = "sign up over GraphQL"
	o.signUp(step, password, func(request []byte) (string, []byte) {
		var out struct {
			StartOpaqueRegister struct{ RegistrationID, RegistrationResponse string }
		}
		o.mustGraphQL(ctx, step, `mutation($id: String, $secret: String, $email: String!, $request: String!) {
			startOpaqueRegister(clientId: $id, clientSecret: $secret, email: $email, registrationRequest: $request) { registrationId registrationResponse } }`,
			map[string]string{"email": email, "request": b64url.EncodeToString(request)}, &out)
		r := out.StartOpaqueRegister
		return r.RegistrationID, o.decoded(step, r.RegistrationResponse)
	}, func(id string, record []byte) {
		var out struct{ FinishOpaqueRegister struct{ Email string } }
		o.mustGraphQL(ctx, step, `mutation($id: String, $secret: String, $registration: String!, $record: String!) {
			finishOpaqueRegister(clientId: $id, clientSecret: $secret, registrationId: $registration, record: $record) { email } }`,
			map[string]string{"registration": id, "record": b64url.EncodeToString(record)}, &out)
		if out.FinishOpaqueRegister.Email != email {
			o.t.Fatalf("%s: the answer is not the new user", step)
		}
	})
}

func (o *opaqueTransports) signUpGRPC(ctx context.Context, email, password string) {
	o.t.Helper()
	const step = "sign up over gRPC"
	o.signUp(step, password, func(request []byte) (string, []byte) {
		r, err := o.auth.StartOPAQUERegister(ctx, &chabipb.StartOPAQUERegisterRequest{
			ClientId: o.clientID, ClientSecret: o.clientSecret, Email: email, RegistrationRequest: request})
		o.mustGRPC(step, err)
		return r.GetRegistrationId(), r.GetRegistrationResponse()
	}, func(id string, record []byte) {
		r, err := o.auth.FinishOPAQUERegister(ctx, &chabipb.FinishOPAQUERegisterRequest{
			ClientId: o.clientID, ClientSecret: o.clientSecret, RegistrationId: id, Record: record})
		o.mustGRPC(step, err)
		if r.GetUser().GetEmail() != email {
			o.t.Fatalf("%s: the answer is not the new user", step)
		}
	})
}

// finishGraphQL sends the proof with finishOpaqueLogin and returns the access
// token, or the error code.
func (o *opaqueTransports) finishGraphQL(ctx context.Context, step, loginID string, ke3 []byte) (access, code string) {
	o.t.Helper()
	var out struct {
		FinishOpaqueLogin struct{ Tokens struct{ AccessToken string } }
	}
	code = o.graphQL(ctx, step, `mutation($id: String, $secret: String, $login: String!, $ke3: String!) {
		finishOpaqueLogin(clientId: $id, clientSecret: $secret, loginId: $login, ke3: $ke3) { tokens { accessToken } } }`,
		map[string]string{"login": loginID, "ke3": b64url.EncodeToString(ke3)}, &out)
	return out.FinishOpaqueLogin.Tokens.AccessToken, code
}

// finishGRPC sends the proof with FinishOPAQUELogin and returns the access
// token.
func (o *opaqueTransports) finishGRPC(ctx context.Context, step, loginID string, ke3 []byte) string {
	o.t.Helper()
	r, err := o.auth.FinishOPAQUELogin(ctx, &chabipb.FinishOPAQUELoginRequest{
		ClientId: o.clientID, ClientSecret: o.clientSecret, LoginId: loginID, Ke3: ke3})
	o.mustGRPC(step, err)
	return r.GetTokens().GetAccessToken()
}

// signedIn checks that access is a session of email.
func (o *opaqueTransports) signedIn(ctx context.Context, step, access, email string) {
	o.t.Helper()
	var me struct{ Email string }
	o.c.want(ctx, step+": the new session", o.on, "GET", "/api/v1/users/me", access, nil, http.StatusOK, &me)
	if me.Email != email {
		o.t.Fatalf("%s: the session is another user's", step)
	}
}

// refusedREST checks that a POST answers 401 invalid_credentials.
func (o *opaqueTransports) refusedREST(ctx context.Context, step, path string, body map[string]string) {
	o.t.Helper()
	code, raw, ok := o.c.send(ctx, o.on, "POST", path, "", body)
	if !ok || code != http.StatusUnauthorized || errorCode(raw) != "invalid_credentials" {
		o.t.Fatalf("%s: got %d %q, want 401 invalid_credentials", step, code, errorCode(raw))
	}
}

const startOpaqueLoginOp = `mutation($id: String, $secret: String, $email: String!, $ke1: String!) {
	startOpaqueLogin(clientId: $id, clientSecret: $secret, email: $email, ke1: $ke1) { loginId ke2 } }`

// TestOPAQUEOverGraphQLAndGRPC runs the OPAQUE client library (see
// opaque_test.go; experimental, off by default, not independently reviewed)
// over GraphQL, where the protocol messages are unpadded base64url, and gRPC,
// where they are bytes. What one transport starts or stores, another finishes
// or uses. Argon2id runs once in each of the 3 registrations and 4 sign-ins.
func TestOPAQUEOverGraphQLAndGRPC(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_OPAQUE_KEY": opaqueKey(t)})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	all := newOpaqueTransports(t, p)
	appCreds, _ := opaqueSetup(ctx, t, all.c, all.on, p.AdminKey)
	app := appCreds(nil)
	all.clientID, all.clientSecret = app["client_id"], app["client_secret"]
	newUser := func() (email, password string) { return "u-" + randomHex(t, 6) + "@e2e.test", randomHex(t, 16) }
	email, password := newUser() // of the first subtest, and of the third and fourth
	signedUp := false

	t.Run("graphql_sign_up_grpc_sign_in", func(t *testing.T) {
		o := all.in(t)
		o.signUpGraphQL(ctx, email, password)
		signedUp = true
		const step = "sign in over gRPC"
		id, ke3 := o.signIn(step, password, func(ke1 []byte) (string, []byte) {
			r, err := o.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{
				ClientId: o.clientID, ClientSecret: o.clientSecret, Email: email, Ke1: ke1})
			o.mustGRPC(step, err)
			return r.GetLoginId(), r.GetKe2()
		})
		o.signedIn(ctx, step, o.finishGRPC(ctx, step, id, ke3), email)
	})

	t.Run("grpc_sign_up_graphql_sign_in", func(t *testing.T) {
		o := all.in(t)
		email, password := newUser()
		o.signUpGRPC(ctx, email, password)
		const step = "sign in over GraphQL"
		id, ke3 := o.signIn(step, password, func(ke1 []byte) (string, []byte) {
			var out struct{ StartOpaqueLogin struct{ LoginID, KE2 string } }
			o.mustGraphQL(ctx, step, startOpaqueLoginOp, map[string]string{"email": email, "ke1": b64url.EncodeToString(ke1)}, &out)
			return out.StartOpaqueLogin.LoginID, o.decoded(step, out.StartOpaqueLogin.KE2)
		})
		access, code := o.finishGraphQL(ctx, step, id, ke3)
		if code != "" {
			t.Fatalf("%s: GraphQL answered %s", step, code)
		}
		o.signedIn(ctx, step, access, email)
	})

	// One sign-in, three transports: it finishes once, wherever it started.
	t.Run("rest_start_grpc_finish_once", func(t *testing.T) {
		if !signedUp {
			t.Fatal("needs the user of graphql_sign_up_grpc_sign_in")
		}
		o := all.in(t)
		l := o.start(ctx, "start over REST", o.on, o.creds(map[string]string{"email": email}), password)
		ke3 := o.decoded("start over REST", l.KE3)
		o.signedIn(ctx, "finish over gRPC", o.finishGRPC(ctx, "finish over gRPC", l.ID, ke3), email)
		o.refusedREST(ctx, "the same proof over REST", "/api/v1/auth/opaque/login/finish",
			o.creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}))
		if _, code := o.finishGraphQL(ctx, "the same proof over GraphQL", l.ID, ke3); code != "invalid_credentials" {
			t.Fatalf("the same proof over GraphQL: got %q, want invalid_credentials", code)
		}
	})

	// ke2 does not tell an unknown email from a known one by its size. No
	// proof is made, so no Argon2id runs.
	t.Run("ke2_size_for_an_unknown_email", func(t *testing.T) {
		if !signedUp {
			t.Fatal("needs the user of graphql_sign_up_grpc_sign_in")
		}
		o := all.in(t)
		request, err := o.client().GenerateKE1([]byte(password))
		if err != nil {
			t.Fatal("the client cannot start")
		}
		ke1 := request.Serialize()
		unknown, _ := newUser() // never signs up
		overGraphQL := func(step, email string) []byte {
			var out struct{ StartOpaqueLogin struct{ LoginID, KE2 string } }
			o.mustGraphQL(ctx, step, startOpaqueLoginOp, map[string]string{"email": email, "ke1": b64url.EncodeToString(ke1)}, &out)
			return o.decoded(step, out.StartOpaqueLogin.KE2)
		}
		overGRPC := func(step, email string) []byte {
			r, err := o.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{
				ClientId: o.clientID, ClientSecret: o.clientSecret, Email: email, Ke1: ke1})
			o.mustGRPC(step, err)
			return r.GetKe2()
		}
		for name, start := range map[string]func(step, email string) []byte{"GraphQL": overGraphQL, "gRPC": overGRPC} {
			known, fake := start("a known email over "+name, email), start("an unknown email over "+name, unknown)
			if len(known) == 0 || len(known) != len(fake) {
				t.Errorf("over %s, ke2 is %d bytes for a known email and %d for an unknown one", name, len(known), len(fake))
			}
		}
	})

	t.Run("grpc_switch_then_rest_sign_in", func(t *testing.T) {
		o := all.in(t)
		email, password := newUser()
		withPassword := o.creds(map[string]string{"email": email, "password": password})
		o.c.want(ctx, "sign up with a password", o.on, "POST", "/api/v1/auth/register", "", withPassword, http.StatusCreated, nil)
		var tok tokenPair
		o.c.want(ctx, "sign in with the password", o.on, "POST", "/api/v1/auth/login", "", withPassword, http.StatusOK, &tok)

		const step = "switch over gRPC"
		me := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok.Access)
		o.signUp(step, password, func(request []byte) (string, []byte) {
			r, err := o.account.StartOPAQUESwitch(me, &chabipb.StartOPAQUESwitchRequest{RegistrationRequest: request})
			o.mustGRPC(step, err)
			return r.GetRegistrationId(), r.GetRegistrationResponse()
		}, func(id string, record []byte) {
			_, err := o.account.FinishOPAQUESwitch(me, &chabipb.FinishOPAQUESwitchRequest{RegistrationId: id, Record: record})
			o.mustGRPC(step, err)
		})

		l := o.start(ctx, "sign in over REST", o.on, o.creds(map[string]string{"email": email}), password)
		var after tokenPair
		o.c.want(ctx, "sign in over REST: finish", o.on, "POST", "/api/v1/auth/opaque/login/finish", "",
			o.creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), http.StatusOK, &after)
		o.signedIn(ctx, "sign in over REST", after.Access, email)
		// The same password no longer signs in without OPAQUE.
		o.refusedREST(ctx, "the password sign-in after the switch", "/api/v1/auth/login", withPassword)
	})

	// Without a key, not even an unknown application is told anything else.
	t.Run("off_by_default", func(t *testing.T) {
		o := newOpaqueTransports(t, startProcess(t, nil))
		o.clientID = "app_x"
		_, err := o.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{ClientId: o.clientID, Email: "a@e2e.test", Ke1: []byte{0, 0, 0}})
		if got := grpcCode(err); got != "NotFound not_found" {
			t.Errorf("StartOPAQUELogin without a key answered %q, want NotFound not_found", got)
		}
		code := o.graphQL(ctx, "startOpaqueLogin without a key", startOpaqueLoginOp, map[string]string{"email": "a@e2e.test", "ke1": "AAAA"}, &struct{}{})
		if code != "not_found" {
			t.Errorf("startOpaqueLogin without a key answered %q, want not_found", code)
		}
	})
}
