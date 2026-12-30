package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
	grpcapi "github.com/rabbicse/chabi/src/transport/grpc"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// TestPostgresUserAgentNotUTF8: a User-Agent is whatever bytes the caller
// sends, and PostgreSQL refuses text that is not UTF-8. Over every transport,
// a sign-in must succeed all the same and leave its audit event, also when
// cutting a long User-Agent would split a character.
func TestPostgresUserAgentNotUTF8(t *testing.T) {
	dsn := serviceDSN(t, "CHABI_TEST_POSTGRES_DSN")
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("chabi_test_ua_%d_%d", os.Getpid(), schemaSeq.Add(1))
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		admin.Close()
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	grpcAddr := freeAddr(t)
	in := start(t, t.TempDir(), map[string]string{
		"CHABI_DB_DRIVER": "postgres", "CHABI_DB_DSN": dsn + sep + "search_path=" + schema,
		"CHABI_GRPC_ADDR": grpcAddr,
	}, graphqlapi.Extension(), grpcapi.Extension())
	defer in.stop()

	_, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	tenantID, _ := tenant["id"].(string)
	_, app := in.call("POST", "/api/v1/tenants/"+tenantID+"/applications", testAdminKey, map[string]any{"name": "web"})
	id, _ := app["client_id"].(string)
	secret, _ := app["client_secret"].(string)
	const email, password = "ada@example.com", "correct horse battery"
	if status, _ := in.call("POST", "/api/v1/auth/register", id+":"+secret,
		map[string]any{"email": email, "password": password}); status != 201 {
		t.Fatalf("register: %d", status)
	}

	post := func(path, agent, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", in.base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", agent)
		req.SetBasicAuth(id, secret)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(out)
	}
	rest := func(agent string) {
		t.Helper()
		body := `{"email":"` + email + `","password":"` + password + `"}`
		if code, out := post("/api/v1/auth/login", agent, body); code != 200 {
			t.Errorf("REST login, User-Agent %q: %d %s", agent, code, out)
		}
	}
	rest("rest-\xff\xfe")
	// Valid UTF-8 whose 256th byte is the first half of the two-byte "é".
	rest("long-" + strings.Repeat("a", 250) + "é")

	q := `{"query":"mutation { login(email: \"` + email + `\", password: \"` + password + `\") { __typename } }"}`
	if code, out := post("/graphql", "graphql-\xff\xfe", q); code != 200 || strings.Contains(out, `"errors"`) {
		t.Errorf("GraphQL login: %d %s", code, out)
	}

	conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUserAgent("grpc-\xff\xfe"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < 50; i++ { // the gRPC listener starts alongside the HTTP one
		_, err = chabipb.NewAuthServiceClient(conn).Login(ctx, &chabipb.LoginRequest{
			ClientId: id, ClientSecret: secret, Email: email, Password: password})
		if status.Code(err) != codes.Unavailable {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Errorf("gRPC login: %v", err)
	}

	// A failed attempt must not go unrecorded either.
	if code, out := post("/api/v1/auth/login", "guess-\xff", `{"email":"`+email+`","password":"wrong password"}`); code != 401 {
		t.Errorf("REST wrong password: %d %s", code, out)
	}

	code, out := in.callRaw("GET", "/api/v1/tenants/"+tenantID+"/audit-events?limit=100", testAdminKey, nil)
	if code != 200 {
		t.Fatalf("audit events: %d %v", code, out)
	}
	raw, _ := json.Marshal(out)
	for prefix, event := range map[string]string{
		"rest-\uFFFD": "user.login.succeeded", "long-aaa": "user.login.succeeded",
		"graphql-\uFFFD": "user.login.succeeded", "grpc-\uFFFD": "user.login.succeeded",
		"guess-\uFFFD": "user.login.failed",
	} {
		n := 0
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case []any:
				for _, x := range v {
					walk(x)
				}
			case map[string]any:
				agent, _ := v["user_agent"].(string)
				if v["type"] == event && strings.HasPrefix(agent, prefix) {
					n++
					if len(agent) > 256 || !utf8.ValidString(agent) {
						t.Errorf("stored User-Agent is %d bytes: %q", len(agent), agent)
					}
				}
				for _, x := range v {
					walk(x)
				}
			}
		}
		walk(out)
		if n != 1 {
			t.Errorf("%d %s events with User-Agent %q..., want 1 in %s", n, event, prefix, raw)
		}
	}
}
