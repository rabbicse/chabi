package grpcapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

const (
	testIssuer = "https://id.test"

	loginMethod      = "/chabi.v1.AuthService/Login"
	refreshMethod    = "/chabi.v1.AuthService/Refresh"
	introspectMethod = "/chabi.v1.AuthService/Introspect"
	tokenMethod      = "/chabi.v1.OAuthService/Token"
	meMethod         = "/chabi.v1.AccountService/GetMe"
)

func dpopKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jkt(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	s, err := jwt.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// proofAt signs a new proof for an HTTP method and url, with the ath of
// accessToken unless that is "".
func (h *harness) proofAt(key *ecdsa.PrivateKey, method, url, accessToken string) string {
	h.t.Helper()
	c := jwt.DPoPClaims{ID: rand.Text(), Method: method, URL: url, IssuedAt: h.env.Clock.Now().Unix()}
	if accessToken != "" {
		c.AccessTokenHash = jwt.AccessTokenHash(accessToken)
	}
	p, err := jwt.SignDPoP(key, c)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// proof is proofAt for an RPC: POST, the issuer and the full method name.
func (h *harness) proof(key *ecdsa.PrivateKey, fullMethod, accessToken string) string {
	h.t.Helper()
	return h.proofAt(key, "POST", testIssuer+fullMethod, accessToken)
}

// with is a call context with an authorization value and a dpop entry for
// each proof.
func (h *harness) with(authorization string, proofs ...string) context.Context {
	kv := []string{"authorization", authorization}
	for _, p := range proofs {
		kv = append(kv, "dpop", p)
	}
	return h.ctx(kv...)
}

// me calls GetMe with an authorization value and proofs.
func (h *harness) me(authorization string, proofs ...string) error {
	_, err := h.account.GetMe(h.with(authorization, proofs...), &chabipb.GetMeRequest{})
	return err
}

func refused(t *testing.T, err error, reason string) {
	t.Helper()
	if got := expect(t, err, codes.Unauthenticated, "invalid_dpop_proof")["reason"]; got != reason {
		t.Fatalf("reason %q, want %q", got, reason)
	}
}

func wantBound(t *testing.T, tokens *chabipb.Tokens, key *ecdsa.PrivateKey) {
	t.Helper()
	cnf, _ := jwtClaims(t, tokens.GetAccessToken())["cnf"].(map[string]any)
	if tokens.GetTokenType() != "DPoP" || cnf["jkt"] != jkt(t, key) {
		t.Fatalf("token_type %q, cnf %v: not bound to the key", tokens.GetTokenType(), cnf)
	}
}

// boundLogin signs ada in with a proof by key.
func (h *harness) boundLogin(c client, key *ecdsa.PrivateKey) *chabipb.Tokens {
	h.t.Helper()
	res := must(h.auth.Login(h.with(basicValue(c), h.proof(key, loginMethod, "")),
		&chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(h.t)
	wantBound(h.t, res.GetTokens(), key)
	return res.GetTokens()
}

func TestDPoP(t *testing.T) {
	h, _, backend, spaID := pkceSetup(t)
	spa := client{id: spaID}
	key := dpopKey(t)
	token := h.boundLogin(backend, key).GetAccessToken()

	t.Run("access token", func(t *testing.T) {
		good := h.proof(key, meMethod, token)
		if err := h.me("DPoP "+token, good); err != nil {
			t.Fatal(err)
		}
		refused(t, h.me("DPoP "+token, good), "replayed")
		refused(t, h.me("Bearer "+token), "missing")
		refused(t, h.me("Bearer "+token, h.proof(key, meMethod, token)), "missing")
		refused(t, h.me("DPoP "+token), "missing")
		refused(t, h.me("DPoP "+token, "garbage"), "malformed")
		refused(t, h.me("DPoP "+token, h.proof(key, meMethod, token), h.proof(key, meMethod, token)), "malformed")
		refused(t, h.me("DPoP "+token, h.proof(dpopKey(t), meMethod, token)), "key_mismatch")
		refused(t, h.me("DPoP "+token, h.proof(key, meMethod, "")), "token")
		refused(t, h.me("DPoP "+token, h.proofAt(key, "GET", testIssuer+meMethod, token)), "method")
		stale := h.proof(key, meMethod, token)
		h.env.Clock.Advance(service.DPoPMaxAge + time.Second)
		refused(t, h.me("DPoP "+token, stale), "time")
		// The scheme is read without regard to case.
		if err := h.me("dpop "+token, h.proof(key, meMethod, token)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("refresh", func(t *testing.T) {
		rt := h.boundLogin(spa, key).GetRefreshToken()
		refresh := func(proofs ...string) (*chabipb.RefreshResponse, error) {
			return h.auth.Refresh(h.with(basicValue(spa), proofs...), &chabipb.RefreshRequest{RefreshToken: rt})
		}
		grant := func(proofs ...string) (*chabipb.TokenResponse, error) {
			return h.oauth.Token(h.with(basicValue(spa), proofs...), &chabipb.TokenRequest{GrantType: "refresh_token", RefreshToken: rt})
		}
		// Not invalid_grant from Token, and nothing is spent.
		_, err := refresh()
		refused(t, err, "missing")
		_, err = refresh(h.proof(dpopKey(t), refreshMethod, ""))
		refused(t, err, "key_mismatch")
		_, err = grant()
		refused(t, err, "missing")
		_, err = grant(h.proof(dpopKey(t), tokenMethod, ""))
		refused(t, err, "key_mismatch")

		next := must(refresh(h.proof(key, refreshMethod, "")))(t).GetTokens()
		wantBound(t, next, key)
		rt = next.GetRefreshToken()
		wantBound(t, must(grant(h.proof(key, tokenMethod, "")))(t).GetTokens(), key)
	})

	t.Run("other grants", func(t *testing.T) {
		wantBound(t, must(h.oauth.Token(h.ctx("dpop", h.proof(key, tokenMethod, "")), exchange(spaID, signIn(t, h, spaID))))(t).GetTokens(), key)
		wantBound(t, must(h.oauth.Token(h.with(basicValue(backend), h.proof(key, tokenMethod, "")),
			&chabipb.TokenRequest{GrantType: "client_credentials"}))(t).GetTokens(), key)
	})

	t.Run("introspection", func(t *testing.T) {
		in := must(h.auth.Introspect(h.basic(backend), &chabipb.IntrospectRequest{Token: token}))(t)
		if !in.GetActive() || in.GetTokenType() != "DPoP" || in.GetConfirmationJkt() != jkt(t, key) {
			t.Fatalf("a bound token: %v", in)
		}
		in = must(h.auth.Introspect(h.basic(backend), &chabipb.IntrospectRequest{Token: "x"}))(t)
		if in.GetActive() || in.GetTokenType() != "" || in.GetConfirmationJkt() != "" {
			t.Fatalf("an inactive token: %v", in)
		}
	})

	t.Run("bearer", func(t *testing.T) {
		tokens := must(h.auth.Login(h.basic(backend), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t).GetTokens()
		access := tokens.GetAccessToken()
		if _, bound := jwtClaims(t, access)["cnf"]; bound || tokens.GetTokenType() != "Bearer" {
			t.Fatalf("not a bearer token: token_type %q", tokens.GetTokenType())
		}
		for _, proofs := range [][]string{nil, {"garbage"}} { // a stray proof is not read
			if err := h.me("Bearer "+access, proofs...); err != nil {
				t.Fatal(err)
			}
		}
		expect(t, h.me("DPoP "+access, h.proof(key, meMethod, access)), codes.Unauthenticated, "invalid_token")
		in := must(h.auth.Introspect(h.basic(backend), &chabipb.IntrospectRequest{Token: access}))(t)
		if in.GetTokenType() != "Bearer" || in.GetConfirmationJkt() != "" {
			t.Fatalf("a bearer token: %v", in)
		}
		// The root key has no binding under either scheme.
		must(h.tenants.ListTenants(h.with("DPoP "+adminKey), &chabipb.ListTenantsRequest{}))(t)
	})
}

// A proof names the issuer and the full method of the RPC it came with, never
// the address the call went to.
func TestProofNamesTheMethod(t *testing.T) {
	h, _, _, spaID := pkceSetup(t)
	spa, key := client{id: spaID}, dpopKey(t)
	tokens := h.boundLogin(spa, key)
	refresh := func(ctx context.Context) error {
		_, err := h.auth.Refresh(ctx, &chabipb.RefreshRequest{RefreshToken: tokens.GetRefreshToken()})
		return err
	}
	basic := basicValue(spa)

	refused(t, refresh(h.with(basic, h.proof(key, loginMethod, ""))), "url")
	refused(t, h.me("DPoP "+tokens.GetAccessToken(), h.proof(key, introspectMethod, tokens.GetAccessToken())), "url")
	host := h.conn.CanonicalTarget()
	host = host[strings.LastIndex(host, "/")+1:] // the :authority of the call
	for _, base := range []string{"http://" + host, "https://" + host, "http://id.test", "https://evil.test"} {
		refused(t, refresh(h.with(basic, h.proofAt(key, "POST", base+refreshMethod, ""))), "url")
	}
	// Nor an address the caller names.
	forged := h.ctx("authorization", basic, "x-forwarded-host", "evil.test", "x-forwarded-proto", "https", "host", "evil.test",
		"dpop", h.proofAt(key, "POST", "https://evil.test"+refreshMethod, ""))
	refused(t, refresh(forged), "url")
	refused(t, refresh(h.with(basic, h.proof(key, refreshMethod, ""), h.proof(key, refreshMethod, ""))), "malformed")
	if err := refresh(h.with(basic, h.proof(key, refreshMethod, ""))); err != nil {
		t.Fatal(err)
	}
}

// A call that carries a dpop entry never gets a bearer token, although the
// application does not require a proof, and it spends nothing.
func TestGarbageProofIsNeverAnsweredWithABearerToken(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.service = func(o *service.Options) {
			o.MFAKey = strings.Repeat("m", 32)
			o.WebAuthn, o.Passkeys = fidotest.Verifier{}, true
			o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
			o.SocialKey, o.Social = bytes.Repeat([]byte{8}, 32), socialtest.New(t).Client(5*time.Second)
		}
	})
	tid, c := h.tenant("acme")
	_, tokens := h.user(c, "ada@example.com")
	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "spa", Type: "public",
		RedirectUris: []string{redirectURI}}))(t).GetApplication().GetClientId()
	code, rt := signIn(t, h, spa), tokens.GetRefreshToken()

	basic := basicValue(c)
	token := func(authorization string, req *chabipb.TokenRequest) func(...string) error {
		return func(proofs ...string) error {
			_, err := h.oauth.Token(h.with(authorization, proofs...), req)
			return err
		}
	}
	calls := map[string][]func(proofs ...string) error{
		"Login": {func(proofs ...string) error {
			_, err := h.auth.Login(h.with(basic, proofs...), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
			return err
		}},
		"LoginMFA": {func(proofs ...string) error {
			_, err := h.auth.LoginMFA(h.with(basic, proofs...), &chabipb.LoginMFARequest{MfaToken: "x", MfaCode: "123456"})
			return err
		}},
		"FinishPasskeyLogin": {func(proofs ...string) error {
			_, err := h.auth.FinishPasskeyLogin(h.with(basic, proofs...), &chabipb.FinishPasskeyLoginRequest{ChallengeId: "x", CredentialJson: "{}"})
			return err
		}},
		"FinishOPAQUELogin": {func(proofs ...string) error {
			_, err := h.auth.FinishOPAQUELogin(h.with(basic, proofs...), &chabipb.FinishOPAQUELoginRequest{LoginId: "x", Ke3: []byte("y")})
			return err
		}},
		"FinishExternalLogin": {func(proofs ...string) error {
			_, err := h.auth.FinishExternalLogin(h.with(basic, proofs...), &chabipb.FinishExternalLoginRequest{Provider: "google", State: "x", Code: "y"})
			return err
		}},
		"Refresh": {func(proofs ...string) error {
			_, err := h.auth.Refresh(h.with(basic, proofs...), &chabipb.RefreshRequest{RefreshToken: rt})
			return err
		}},
		"Token": {
			token(basic, &chabipb.TokenRequest{GrantType: "refresh_token", RefreshToken: rt}),
			token(basic, &chabipb.TokenRequest{GrantType: "client_credentials"}),
			token("", exchange(spa, code)),
		},
	}
	// Every RPC that can return tokens is in the list.
	for _, m := range methodsOf(allFiles) {
		fields := m.Output().Fields()
		for i := 0; i < fields.Len(); i++ {
			if msg := fields.Get(i).Message(); msg != nil && msg.FullName() == "chabi.v1.Tokens" && calls[string(m.Name())] == nil {
				t.Errorf("%s returns tokens and is not in the list", m.FullName())
			}
		}
	}

	key := dpopKey(t)
	for name, values := range map[string][]string{
		"garbage": {"garbage"}, "empty": {""},
		"two": {h.proof(key, loginMethod, ""), h.proof(key, loginMethod, "")},
	} {
		for rpc, list := range calls {
			t.Run(name+"/"+rpc, func(t *testing.T) {
				for _, call := range list {
					refused(t, call(values...), "malformed")
				}
			})
		}
	}
	must(h.auth.Refresh(h.basic(c), &chabipb.RefreshRequest{RefreshToken: rt}))(t)
	must(h.oauth.Token(h.ctx(), exchange(spa, code)))(t)
}

func TestApplicationRequireDPoP(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	h.user(c, "ada@example.com")
	if plain := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "plain"}))(t); plain.GetApplication().GetRequireDpop() {
		t.Fatal("on by default")
	}
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "strict", RequireDpop: true}))(t)
	id := app.GetApplication().GetId()
	setting := func() bool {
		t.Helper()
		return must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: id}))(t).GetApplication().GetRequireDpop()
	}
	if !app.GetApplication().GetRequireDpop() || !setting() {
		t.Fatal("not set at creation")
	}

	strict := client{app.GetApplication().GetClientId(), app.GetClientSecret()}
	_, err := h.auth.Login(h.basic(strict), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	refused(t, err, "missing")
	h.boundLogin(strict, dpopKey(t))

	on, off, name := true, false, "renamed"
	for i, step := range []struct {
		req  *chabipb.UpdateApplicationRequest
		want bool
	}{
		{&chabipb.UpdateApplicationRequest{Name: &name}, true}, // left out: the stored value stays
		{&chabipb.UpdateApplicationRequest{RequireDpop: &off}, false},
		{&chabipb.UpdateApplicationRequest{Name: &name}, false},
		{&chabipb.UpdateApplicationRequest{RequireDpop: &on}, true},
	} {
		step.req.TenantId, step.req.Id = tid, id
		r := must(h.apps.UpdateApplication(h.root(), step.req))(t)
		if r.GetApplication().GetRequireDpop() != step.want || setting() != step.want {
			t.Fatalf("update %d: got %v, stored %v, want %v", i, r.GetApplication().GetRequireDpop(), setting(), step.want)
		}
	}
}

// The log of a refused proof names the call, and neither a log nor an error
// holds the proof or the token.
func TestRefusedProofIsLoggedWithTheRequestID(t *testing.T) {
	logs, clock := &logBuffer{}, testutil.NewClock()
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := service.New(memory.New(), testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: testIssuer, PBKDF2Iterations: 1000, Clock: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	h := serve(t, server.Deps{Service: svc, Gate: access.New(svc, adminKey, nil), Config: &config.Config{}, Log: log},
		&testutil.Env{Svc: svc, Clock: clock}, logs)
	_, c := h.tenant("acme")
	h.user(c, "ada@example.com")
	key := dpopKey(t)
	token := h.boundLogin(c, key).GetAccessToken()
	proof := h.proof(dpopKey(t), meMethod, token)

	_, err = h.account.GetMe(h.ctx("authorization", "DPoP "+token, "dpop", proof, "x-request-id", "trace-77"), &chabipb.GetMeRequest{})
	refused(t, err, "key_mismatch")
	recs := logs.records(t, "dpop proof refused")
	if len(recs) != 1 || recs[0]["request_id"] != "trace-77" || recs[0]["reason"] != "key_mismatch" {
		t.Fatalf("refusals logged: %v", recs)
	}
	for _, secret := range append(strings.Split(proof, "."), strings.Split(token, ".")[1:]...) {
		if strings.Contains(logs.String(), secret) || strings.Contains(err.Error(), secret) || strings.Contains(errorInfo(err).String(), secret) {
			t.Fatal("a log or the error holds part of a proof or token")
		}
	}
}
