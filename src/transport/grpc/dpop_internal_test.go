package grpcapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// A handler may identify its caller, or read the call's metadata, more than
// once. No RPC does today, so the handler here stands for one that will.
func TestProofIsReadOncePerRPC(t *testing.T) {
	const adminKey, password = "test-admin-key-0123456789abcdef0123456789", "correct horse battery"
	env := testutil.NewEnv(t, memory.New(), nil)
	a := &api{svc: env.Svc, gate: access.New(env.Svc, adminKey, nil), log: testutil.Logger()}
	// call runs handler behind identifyCall, as the server does.
	call := func(method string, handler func(context.Context) error, md ...string) error {
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(md...))
		_, err := a.identifyCall(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method},
			func(ctx context.Context, _ any) (any, error) { return nil, handler(ctx) })
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(method, ath string) string {
		t.Helper()
		p, err := jwt.SignDPoP(key, jwt.DPoPClaims{ID: rand.Text(), Method: "POST", URL: "https://id.test" + method,
			IssuedAt: env.Clock.Now().Unix(), AccessTokenHash: ath})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	const login, me = "/chabi.v1.AuthService/Login", "/chabi.v1.AccountService/GetMe"
	var id, secret string
	if err := call("/setup", func(ctx context.Context) error {
		tn, err := a.CreateTenant(ctx, &chabipb.CreateTenantRequest{Slug: "acme", Name: "acme"})
		if err != nil {
			return err
		}
		app, err := a.CreateApplication(ctx, &chabipb.CreateApplicationRequest{TenantId: tn.GetTenant().GetId(), Name: "web"})
		if err != nil {
			return err
		}
		id, secret = app.GetApplication().GetClientId(), app.GetClientSecret()
		_, err = a.Register(ctx, &chabipb.RegisterRequest{ClientId: id, ClientSecret: secret, Email: "ada@example.com", Password: password, Name: "Ada"})
		return err
	}, "authorization", "Bearer "+adminKey); err != nil {
		t.Fatal(err)
	}
	var tokens *chabipb.Tokens
	if err := call(login, func(ctx context.Context) error {
		res, err := a.Login(ctx, &chabipb.LoginRequest{ClientId: id, ClientSecret: secret, Email: "ada@example.com", Password: password})
		tokens = res.GetTokens()
		return err
	}, "dpop", proof(login, "")); err != nil || tokens.GetTokenType() != "DPoP" {
		t.Fatalf("sign-in: %v, token_type %q", err, tokens.GetTokenType())
	}

	twice := func(ctx context.Context) error {
		for range 2 {
			if _, _, err := a.user(ctx); err != nil {
				return err
			}
		}
		return nil
	}
	md := []string{"authorization", "DPoP " + tokens.GetAccessToken(), "dpop", proof(me, jwt.AccessTokenHash(tokens.GetAccessToken()))}
	if err := call(me, twice, md...); err != nil {
		t.Fatalf("the second use in one call: %v", err)
	}
	if err := call(me, twice, md...); !errors.Is(err, domain.ErrInvalidDPoPProof) {
		t.Fatalf("the same proof in the next call: %v", err)
	}
}
