package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
	grpcapi "github.com/rabbicse/chabi/src/transport/grpc"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// TestAllTransports boots the server exactly as main does, with the GraphQL
// and gRPC transports linked, and checks that one user and one token work
// across REST, GraphQL and gRPC alike.
func TestAllTransports(t *testing.T) {
	grpcAddr := freeAddr(t)
	in := start(t, t.TempDir(), map[string]string{"CHABI_GRPC_ADDR": grpcAddr, "CHABI_WEBHOOK_KEY": testWebhookKey,
		"CHABI_WEBHOOK_WORKER": "false"}, // nothing is sent: the webhook below names a real host
		graphqlapi.Extension(), grpcapi.Extension())
	defer in.stop()

	// REST: tenant, application, user, sign-in.
	_, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	tenantID, _ := tenant["id"].(string)
	_, app := in.call("POST", "/api/v1/tenants/"+tenantID+"/applications", testAdminKey, map[string]any{"name": "web"})
	client := app["client_id"].(string) + ":" + app["client_secret"].(string)
	if status, _ := in.call("POST", "/api/v1/auth/register", client,
		map[string]any{"email": "ada@example.com", "password": "correct horse battery"}); status != 201 {
		t.Fatalf("register: %d", status)
	}
	_, login := in.call("POST", "/api/v1/auth/login", client, map[string]any{"email": "ada@example.com", "password": "correct horse battery"})
	access, _ := login["access_token"].(string)
	if access == "" {
		t.Fatal("REST login returned no access token")
	}

	// GraphQL: the REST token identifies the same user.
	req, _ := http.NewRequest("POST", in.base+"/graphql", strings.NewReader(`{"query":"{ me { user { email } } }"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var gql struct {
		Data struct {
			Me struct{ User struct{ Email string } }
		}
	}
	json.NewDecoder(res.Body).Decode(&gql)
	res.Body.Close()
	if res.StatusCode != 200 || gql.Data.Me.User.Email != "ada@example.com" {
		t.Fatalf("GraphQL me: %d %+v", res.StatusCode, gql)
	}

	// gRPC: health, then the same token and a sign-in through gRPC.
	conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var hres *healthpb.HealthCheckResponse
	for i := 0; i < 50; i++ { // the gRPC listener starts alongside the HTTP one
		if hres, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || hres.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("gRPC health: %v %v", hres, err)
	}
	authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+access)
	me, err := chabipb.NewAccountServiceClient(conn).GetMe(authed, &chabipb.GetMeRequest{})
	if err != nil || me.GetUser().GetEmail() != "ada@example.com" {
		t.Fatalf("gRPC GetMe with the REST token: %v %v", me, err)
	}
	id, secret, _ := strings.Cut(client, ":")
	_, err = chabipb.NewAuthServiceClient(conn).Login(ctx, &chabipb.LoginRequest{
		ClientId: id, ClientSecret: secret, Email: "ada@example.com", Password: "wrong"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("gRPC wrong password: %v", err)
	}

	// A webhook made over REST is the same one over GraphQL and gRPC, and only
	// the answer that made it has the secret.
	var made struct {
		Webhook struct{ ID string }
		Secret  string
	}
	in.want("create a webhook", 201, &made, "POST", "/api/v1/tenants/"+tenantID+"/webhooks", testAdminKey,
		map[string]any{"url": "https://siem.example.com/chabi", "event_types": []string{"user.*"}})
	if made.Webhook.ID == "" || !strings.HasPrefix(made.Secret, "whsec_") {
		t.Fatal("REST created a webhook without an ID or a secret")
	}
	req, _ = http.NewRequest("POST", in.base+"/graphql", strings.NewReader(
		`{"query":"{ webhook(tenantId: \"`+tenantID+`\", id: \"`+made.Webhook.ID+`\") { id tenantId url eventTypes etag } }"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testAdminKey)
	if res, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var viaGraphQL struct {
		Data struct {
			Webhook struct{ ID, TenantID, URL, Etag string }
		}
	}
	_ = json.Unmarshal(raw, &viaGraphQL)
	g := viaGraphQL.Data.Webhook
	if g.ID != made.Webhook.ID || g.TenantID != tenantID || g.URL != "https://siem.example.com/chabi" || strings.Contains(string(raw), made.Secret) {
		t.Fatalf("GraphQL webhook: %d %+v", res.StatusCode, g)
	}
	admin := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+testAdminKey)
	hook, err := chabipb.NewWebhookServiceClient(conn).GetWebhook(admin, &chabipb.GetWebhookRequest{TenantId: &tenantID, Id: made.Webhook.ID})
	if w := hook.GetWebhook(); err != nil || w.GetId() != g.ID || w.GetTenantId() != tenantID || w.GetUrl() != g.URL || w.GetEtag() != g.Etag ||
		strings.Contains(hook.String(), made.Secret) {
		t.Fatalf("gRPC GetWebhook: %v, tag %q; GraphQL has %q", err, hook.GetWebhook().GetEtag(), g.Etag)
	}
}

// TestTransportSwitches: GraphQL can be switched off. (gRPC staying off without
// CHABI_GRPC_ADDR is tested in the gRPC module.)
func TestTransportSwitches(t *testing.T) {
	in := start(t, t.TempDir(), map[string]string{"CHABI_GRAPHQL_ENABLED": "false"},
		graphqlapi.Extension(), grpcapi.Extension())
	defer in.stop()
	req, _ := http.NewRequest("POST", in.base+"/graphql", strings.NewReader(`{"query":"{ __typename }"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("GraphQL disabled but /graphql answered %d", res.StatusCode)
	}
}

// TestIdempotencyKeyAcrossTransports: the transports build the same service
// input for the same request, so a create retried under the same key over
// another transport replays instead of answering idempotency_key_reused.
// Fields a request leaves out (a user's name and email_verified) must be
// absent in every transport, not "" or false in one of them.
func TestIdempotencyKeyAcrossTransports(t *testing.T) {
	grpcAddr := freeAddr(t)
	in := start(t, t.TempDir(), map[string]string{"CHABI_GRPC_ADDR": grpcAddr},
		graphqlapi.Extension(), grpcapi.Extension())
	defer in.stop()
	rest := func(path, key string, body any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", in.base+path, strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+testAdminKey)
		req.Header.Set("Idempotency-Key", key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var env struct{ Data map[string]any }
		_ = json.NewDecoder(res.Body).Decode(&env)
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("REST POST %s: %d", path, res.StatusCode)
		}
		return env.Data
	}
	conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+testAdminKey)
	key := func(s string) *string { return &s }

	tenant := rest("/api/v1/tenants", "tenant-key", map[string]any{"slug": "acme", "name": "Acme"})
	var tres *chabipb.CreateTenantResponse
	for i := 0; i < 50; i++ { // the gRPC listener starts alongside the HTTP one
		if tres, err = chabipb.NewTenantServiceClient(conn).CreateTenant(admin, &chabipb.CreateTenantRequest{
			Slug: "acme", Name: "Acme", IdempotencyKey: key("tenant-key")}); status.Code(err) != codes.Unavailable {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || !tres.GetReplayed() || tres.GetTenant().GetId() != tenant["id"] {
		t.Fatalf("gRPC CreateTenant with the REST key: %v, %v", tres, err)
	}
	tenantID := tenant["id"].(string)

	user := rest("/api/v1/tenants/"+tenantID+"/users", "user-key",
		map[string]any{"email": "ada@example.com", "password": "correct horse battery"})
	ures, err := chabipb.NewUserServiceClient(conn).CreateUser(admin, &chabipb.CreateUserRequest{TenantId: tenantID,
		Email: "ada@example.com", Password: "correct horse battery", IdempotencyKey: key("user-key")})
	if err != nil || !ures.GetReplayed() || ures.GetUser().GetId() != user["id"] {
		t.Fatalf("gRPC CreateUser with the REST key: %v, %v", ures, err)
	}

	app := rest("/api/v1/tenants/"+tenantID+"/applications", "app-key", map[string]any{"name": "web"})
	ares, err := chabipb.NewApplicationServiceClient(conn).CreateApplication(admin, &chabipb.CreateApplicationRequest{
		TenantId: tenantID, Name: "web", IdempotencyKey: key("app-key")})
	if err != nil || !ares.GetReplayed() || ares.GetApplication().GetId() != app["id"] {
		t.Fatalf("gRPC CreateApplication with the REST key: %v, %v", ares, err)
	}

	// GraphQL then gRPC, with the optional fields set this time.
	q := `{"query":"mutation { createUser(tenantId: \"` + tenantID + `\", email: \"bob@example.com\", password: \"correct horse battery\", name: \"Bob\", emailVerified: true, idempotencyKey: \"bob-key\") { id } }"}`
	req, _ := http.NewRequest("POST", in.base+"/graphql", strings.NewReader(q))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testAdminKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var gql struct {
		Data struct{ CreateUser struct{ ID string } }
	}
	_ = json.NewDecoder(res.Body).Decode(&gql)
	res.Body.Close()
	if gql.Data.CreateUser.ID == "" {
		t.Fatalf("GraphQL createUser: %d", res.StatusCode)
	}
	ures, err = chabipb.NewUserServiceClient(conn).CreateUser(admin, &chabipb.CreateUserRequest{TenantId: tenantID,
		Email: "bob@example.com", Password: "correct horse battery", Name: "Bob", EmailVerified: true, IdempotencyKey: key("bob-key")})
	if err != nil || !ures.GetReplayed() || ures.GetUser().GetId() != gql.Data.CreateUser.ID {
		t.Fatalf("gRPC CreateUser with the GraphQL key: %v, %v", ures, err)
	}
}
