package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/sqlstore"
	"github.com/rabbicse/chabi/src/internal/webhook/webhooktest"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
	grpcapi "github.com/rabbicse/chabi/src/transport/grpc"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// undoUserFields puts a migrated database back to before the migration, with
// all the others still applied, those with a higher number too.
func undoUserFields(t *testing.T, db *sql.DB, version string) {
	t.Helper()
	for _, stmt := range []string{"ALTER TABLE applications DROP COLUMN token_fields", "ALTER TABLE users DROP COLUMN fields",
		"DROP TABLE user_fields", "DELETE FROM schema_migrations WHERE version = '" + version + "'"} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

// TestMySQLUserFieldsMigrationResumes stops the migration after each of its
// statements but the last, as a crash would. The next run must finish it.
func TestMySQLUserFieldsMigrationResumes(t *testing.T) {
	body, err := os.ReadFile("../../internal/store/sqlstore/migrations_mysql/0017_user_fields.sql")
	if err != nil {
		t.Fatal(err)
	}
	var stmts []string
	var code strings.Builder
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			code.WriteString(line + "\n")
		}
	}
	for _, stmt := range strings.Split(code.String(), ";") {
		if strings.TrimSpace(stmt) != "" {
			stmts = append(stmts, stmt)
		}
	}
	if len(stmts) != 3 {
		t.Fatalf("the migration has %d statements; update this test", len(stmts))
	}
	for done := range len(stmts) {
		t.Run(fmt.Sprintf("after %d statements", done), func(t *testing.T) {
			db := mysqlDB(t)
			migrated(t, db, sqlstore.DialectMySQL)
			undoUserFields(t, db, "0017_user_fields")
			for _, stmt := range stmts[:done] {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			st, err := sqlstore.New(db, sqlstore.DialectMySQL)
			if err != nil {
				t.Fatal(err)
			}
			applied, err := st.Migrate(context.Background())
			if err != nil || len(applied) != 1 || applied[0] != "0017_user_fields" {
				t.Fatalf("first run: applied %v, %v; want [0017_user_fields]", applied, err)
			}
			if applied, err := st.Migrate(context.Background()); err != nil || len(applied) != 0 {
				t.Fatalf("second run: applied %v, %v; want nothing", applied, err)
			}
			for _, query := range []string{"SELECT fields FROM users", "SELECT token_fields FROM applications",
				"SELECT id, tenant_id, name, label, type, options, max_length, edit, visible_to_user, required_at_sign_up, created_at, updated_at FROM user_fields"} {
				rows, err := db.Query(query)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				rows.Close()
			}
		})
	}
}

func TestMySQLUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, mysqlDB(t), sqlstore.DialectMySQL, "0017_user_fields")
}

func TestPostgresUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, postgresDB(t), sqlstore.DialectPostgres, "0020_user_fields")
}

func TestSQLiteUserFieldsMigrationKeepsData(t *testing.T) {
	checkUserFieldsMigration(t, sqliteDB(t), sqlstore.DialectSQLite, "0020_user_fields")
}

// TestUnreadableUserFieldsNameTheUser: users.fields that is not JSON stops every
// read of the user. The error says which row to repair and repeats no part of it.
func TestUnreadableUserFieldsNameTheUser(t *testing.T) {
	ctx, db := context.Background(), sqliteDB(t)
	st := migrated(t, db, sqlstore.DialectSQLite)
	now := time.Now().UTC().Truncate(time.Millisecond)
	tenant := &domain.Tenant{ID: security.NewID(), Name: "acme", Slug: "acme", Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	var ada, bob string
	for id, email := range map[*string]string{&ada: "ada@example.com", &bob: "bob@example.com"} {
		*id = security.NewID()
		if err := st.CreateUser(ctx, &domain.User{ID: *id, TenantID: tenant.ID, Email: email, Name: "x", PasswordHash: "x",
			Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"f":"CANARY"`, `CANARY`, `["CANARY"]`} {
		if _, err := db.Exec("UPDATE users SET fields = ? WHERE id = ?", raw, ada); err != nil {
			t.Fatal(err)
		}
		_, one := st.GetUser(ctx, tenant.ID, ada)
		_, _, all := st.ListUsers(ctx, tenant.ID, store.UserFilter{}, store.Page{})
		for what, err := range map[string]error{"GetUser": one, "ListUsers": all} {
			if err == nil {
				t.Fatalf("%s reads %s", what, raw)
			}
			if s := err.Error(); !strings.Contains(s, ada) || strings.Contains(s, bob) || strings.Contains(s, "CANARY") || strings.Contains(s, "invalid character") {
				t.Errorf("%s of %s: %q, want the ID %s and no part of the values", what, raw, s, ada)
			}
		}
	}
}

// checkUserFieldsMigration migrates a database that has a user and an
// application. They must read back as they were, without values and token
// fields, and take both in an update.
func checkUserFieldsMigration(t *testing.T, db *sql.DB, dialect, version string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st := migrated(t, db, dialect)
	undoUserFields(t, db, version)
	insertOldRecords(t, db)
	applied, err := st.(*sqlstore.Store).Migrate(ctx)
	if err != nil || len(applied) != 1 || applied[0] != version {
		t.Fatalf("applied %v, %v; want [%s]", applied, err, version)
	}

	checkOldRecords(t, st)
	u, err := st.GetUser(ctx, "t1", "u1")
	must(err)
	if len(u.Fields) != 0 {
		t.Errorf("the old user has the values %q, want none", u.Fields)
	}
	a, err := st.GetApplication(ctx, "t1", "a1")
	must(err)
	if a.TokenFields == nil || len(a.TokenFields) != 0 {
		t.Errorf("the old application has the token fields %#v, want an empty list", a.TokenFields)
	}

	f := &domain.UserField{ID: "f1", TenantID: "t1", Name: "team", Label: "Team", Type: domain.UserFieldString,
		MaxLength: 200, Edit: domain.UserFieldEditAdmin, CreatedAt: time.UnixMilli(3000), UpdatedAt: time.UnixMilli(3000)}
	must(st.CreateUserField(ctx, f))
	before := u.UpdatedAt
	u.Fields, u.UpdatedAt = map[string]json.RawMessage{"f1": json.RawMessage(`"<é>"`)}, time.UnixMilli(3000)
	must(st.UpdateUser(ctx, u, before))
	before = a.UpdatedAt
	a.TokenFields, a.UpdatedAt = []string{"f1"}, time.UnixMilli(3000)
	must(st.UpdateApplication(ctx, a, before))
	u, err = st.GetUser(ctx, "t1", "u1")
	must(err)
	a, err = st.GetApplication(ctx, "t1", "a1")
	must(err)
	if len(u.Fields) != 1 || string(u.Fields["f1"]) != `"<é>"` || !slices.Equal(a.TokenFields, []string{"f1"}) {
		t.Errorf("after an update: the values %q and the token fields %q", u.Fields, a.TokenFields)
	}
}

// TestFieldValuesNeverLeaveInEvents writes values through REST, GraphQL, gRPC and an
// OPAQUE sign-up, also for an address that is taken, and has some refused. It runs
// the real server with its log at debug level, and looks
// for them in the four places that people and programs other than an
// administrator of the users read: webhook deliveries, the audit list, the audit
// export and the log. The names of the fields must be in the first three.
func TestFieldValuesNeverLeaveInEvents(t *testing.T) {
	receiver := webhooktest.New(t)
	grpcAddr := freeAddr(t)
	in := start(t, t.TempDir(), map[string]string{"CHABI_WEBHOOK_KEY": testWebhookKey, "CHABI_OPAQUE_KEY": testWebhookKey,
		"CHABI_GRPC_ADDR": grpcAddr, "CHABI_LOG_LEVEL": "debug", "CHABI_REQUIRE_EMAIL_VERIFICATION": "true"},
		graphqlapi.Extension(), grpcapi.Extension(), server.Extension{Name: "test-webhooks", Webhooks: receiver.Sender()},
		server.Extension{Name: "test-opaque", OPAQUE: func([]byte) (pake.Server, error) { return paketest.Server{}, nil }})
	defer in.stop()

	// Every write has a value of its own, so a failure says which one got out.
	canaries := map[string]string{}
	canary := func(where string) string {
		canaries[where] = "Canary" + security.NewID()[:12]
		return canaries[where]
	}
	number := func(where, digits string) json.Number {
		canaries[where] = digits
		return json.Number(digits)
	}

	var tenant, app, user struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	in.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	path := "/api/v1/tenants/" + tenant.ID
	in.want("application", 201, &app, "POST", path+"/applications", testAdminKey, map[string]any{"name": "web"})
	in.want("endpoint", 201, nil, "POST", path+"/webhooks", testAdminKey,
		map[string]any{"url": receiver.URL(), "event_types": []string{"user.*", "user_field.*", "application.*"}})
	client := app.ClientID + ":" + app.ClientSecret

	fields := map[string]string{} // path by name
	for _, f := range []map[string]any{
		{"name": "note", "label": "Note", "type": "string", "edit": "user", "max_length": 40},
		{"name": "points", "label": "Points", "type": "integer", "edit": "user"},
		{"name": "badge", "label": "Badge", "type": "string"},
	} {
		var made struct{ ID string }
		in.want("declare", 201, &made, "POST", path+"/user-fields", testAdminKey, f)
		fields[f["name"].(string)] = path + "/user-fields/" + made.ID
	}
	in.want("token_fields", 200, nil, "PATCH", path+"/applications/"+app.ID, testAdminKey, map[string]any{"token_fields": []string{"note"}})

	// What is accepted.
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	signUp := func(values map[string]any) map[string]any {
		return map[string]any{"email": creds["email"], "password": creds["password"], "fields": values}
	}
	in.want("register", 201, &user, "POST", "/api/v1/auth/register", client,
		signUp(map[string]any{"note": canary("registration"), "points": number("registration, integer", "7350918264001")}))

	// OPAQUE, with a stand-in for the protocol, and gRPC. The address of ada is
	// taken: the answer is that of a new user, and the event another one.
	opaqueSignUp := func(email, note string) {
		t.Helper()
		var begun struct {
			RegistrationID       string `json:"registration_id"`
			RegistrationResponse string `json:"registration_response"`
		}
		in.want("OPAQUE start", 200, &begun, "POST", "/api/v1/auth/opaque/register/start", client, map[string]any{"email": email,
			"registration_request": base64.RawURLEncoding.EncodeToString(paketest.RegistrationRequest()), "fields": map[string]any{"note": note}})
		response, err := base64.RawURLEncoding.DecodeString(begun.RegistrationResponse)
		record, ok := paketest.Upload(response)
		if err != nil || !ok {
			t.Fatal("OPAQUE start: not a registration response")
		}
		in.want("OPAQUE finish", 201, nil, "POST", "/api/v1/auth/opaque/register/finish", client,
			map[string]any{"registration_id": begun.RegistrationID, "record": base64.RawURLEncoding.EncodeToString(record)})
	}
	opaqueSignUp("dave@example.com", canary("OPAQUE sign-up"))
	opaqueSignUp("ada@example.com", canary("OPAQUE sign-up, taken address"))
	in.want("register a taken address", 201, nil, "POST", "/api/v1/auth/register", client,
		signUp(map[string]any{"note": canary("registration, taken address")}))
	conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	grpcSignUp := func(email string, points *chabipb.FieldValue) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// The gRPC listener starts beside the HTTP one, so it can be a little later.
		_, err := chabipb.NewAuthServiceClient(conn).Register(ctx, &chabipb.RegisterRequest{ClientId: app.ClientID, ClientSecret: app.ClientSecret,
			Email: email, Password: creds["password"].(string), Fields: map[string]*chabipb.FieldValue{"points": points}}, grpc.WaitForReady(true))
		return err
	}
	const overGRPC = 7350918264003
	number("gRPC, integer", strconv.Itoa(overGRPC))
	if err := grpcSignUp("carol@example.com", &chabipb.FieldValue{Kind: &chabipb.FieldValue_IntegerValue{IntegerValue: overGRPC}}); err != nil {
		t.Fatalf("register over gRPC: %v", status.Code(err))
	}
	if err := grpcSignUp("eve@example.com", &chabipb.FieldValue{Kind: &chabipb.FieldValue_StringValue{StringValue: canary("gRPC, refused type")}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("refused type over gRPC: got %v, want InvalidArgument", status.Code(err))
	}
	in.want("confirm the address", 200, nil, "PATCH", path+"/users/"+user.ID, testAdminKey, map[string]any{"email_verified": true})

	var login struct {
		AccessToken string `json:"access_token"`
	}
	in.want("sign in", 200, &login, "POST", "/api/v1/auth/login", client, creds)
	in.want("own profile", 200, nil, "PATCH", "/api/v1/users/me", login.AccessToken,
		map[string]any{"fields": map[string]any{"note": canary("own profile")}})
	graphQL := func(note string) {
		t.Helper()
		var out struct {
			UpdateMe *struct{ Fields map[string]string }
		}
		in.want("own profile over GraphQL", 200, &out, "POST", "/graphql", login.AccessToken, map[string]any{
			"query":     "mutation($f: UserFields) { updateMe(fields: $f) { fields } }",
			"variables": map[string]any{"f": map[string]any{"note": note, "points": nil}}})
		if out.UpdateMe == nil || out.UpdateMe.Fields["note"] != note {
			t.Fatal("own profile over GraphQL: the value was not stored")
		}
	}
	graphQL(canary("GraphQL"))
	in.want("administrator creates", 201, nil, "POST", path+"/users", testAdminKey, map[string]any{"email": "bob@example.com", "password": creds["password"],
		"fields": map[string]any{"note": canary("creation"), "badge": canary("creation, hidden field")}})
	in.want("administrator updates", 200, nil, "PATCH", path+"/users/"+user.ID, testAdminKey,
		map[string]any{"fields": map[string]any{"badge": canary("update, hidden field"), "points": number("update, integer", "7350918264002")}})
	in.want("administrator clears", 200, nil, "PATCH", path+"/users/"+user.ID, testAdminKey,
		map[string]any{"fields": map[string]any{"points": nil}})
	in.want("sign in again", 200, nil, "POST", "/api/v1/auth/login", client, creds)
	in.want("UserInfo", 200, nil, "GET", "/api/v1/oauth/userinfo", login.AccessToken, nil)

	// What is refused, which could be logged with its reason.
	for where, values := range map[string]map[string]any{
		"refused type":   {"points": canary("refused type")},
		"refused length": {"note": strings.Repeat(canary("refused length"), 3)},
		"refused field":  {"badge": canary("refused field")},
	} {
		in.want(where+", registration", 400, nil, "POST", "/api/v1/auth/register", client, signUp(values))
		in.want(where+", own profile", 400, nil, "PATCH", "/api/v1/users/me", login.AccessToken, map[string]any{"fields": values})
	}

	// The declaration changes: an option is a value too.
	in.want("show and restrict badge", 200, nil, "PATCH", fields["badge"], testAdminKey,
		map[string]any{"visible_to_user": true, "options": []string{canary("option")}})
	in.want("delete points", 204, nil, "DELETE", fields["points"], testAdminKey, nil)

	// The three trails, complete: every event of the list has arrived and is in
	// the export, which holds back the last ten seconds.
	code, list, _ := in.send("GET", path+"/audit-events?limit=100", testAdminKey, nil)
	var events []struct {
		ID, Type string
		Metadata map[string]string
	}
	if code != 200 || json.Unmarshal(list, &events) != nil {
		t.Fatalf("the audit list: status %d", code)
	}
	named := map[string][]string{} // field names by event type, sorted: events of one millisecond have no fixed order
	expected := map[string]bool{}
	for _, e := range events {
		switch {
		case strings.HasPrefix(e.Type, "user_field."):
			named[e.Type] = append(named[e.Type], e.Metadata["name"])
		case e.Type == "user.registered" || e.Type == "user.created" || e.Type == "user.updated":
			named[e.Type] = append(named[e.Type], e.Metadata["fields"])
		case e.Type == "application.created":
			continue // before there was an endpoint
		case !strings.HasPrefix(e.Type, "user.") && !strings.HasPrefix(e.Type, "application."):
			continue // the filters of the endpoint do not match it
		}
		expected[e.ID] = true
	}
	for _, names := range named {
		slices.Sort(names)
	}
	if want := map[string][]string{
		"user_field.created": {"badge", "note", "points"},
		"user.registered":    {"note", "note points", "points"},
		"user.updated":       {"", "badge points", "note", "note points", "points"},
		"user.created":       {"badge note"},
		"user_field.updated": {"badge"},
		"user_field.deleted": {"points"},
	}; !reflect.DeepEqual(named, want) {
		t.Errorf("the audit list names %v, want %v", named, want)
	}
	var export, deliveries map[string]string // the event by its ID
	waitUntil(t, "every event in the deliveries and the export", time.Minute, func() bool {
		deliveries = map[string]string{}
		for _, r := range receiver.Requests() {
			deliveries[r.Header.Get("Chabi-Event-Id")] += fmt.Sprint(r.Header, string(r.Body))
		}
		export = in.exportAudit(tenant.ID, "")
		for id := range expected {
			if deliveries[id] == "" || export[id] == "" {
				return false
			}
		}
		return true
	})
	for _, e := range events {
		names := e.Metadata["fields"]
		if strings.HasPrefix(e.Type, "user_field.") {
			names = e.Metadata["name"]
		}
		if expected[e.ID] && names != "" && (!strings.Contains(deliveries[e.ID], `"`+names+`"`) || !strings.Contains(export[e.ID], `"`+names+`"`)) {
			t.Errorf("%s: the delivery or the export does not name %q", e.Type, names)
		}
	}
	// A server without its debug lines would hide a value in one of them.
	in.log.Debug("the log has its debug lines")
	if !in.logged("route=\"PATCH /api/v1/users/me\"") || !in.logged("the log has its debug lines") {
		t.Fatal("the log lacks the requests or the debug lines")
	}

	contains := func(texts map[string]string) func(string) bool {
		return func(s string) bool {
			for _, text := range texts {
				if strings.Contains(text, s) {
					return true
				}
			}
			return false
		}
	}
	for place, has := range map[string]func(string) bool{
		"a webhook delivery": contains(deliveries),
		"the audit list":     contains(map[string]string{"": string(list)}),
		"the audit export":   contains(export),
		"the log":            in.logged,
	} {
		for where, value := range canaries {
			// A json.RawMessage that is printed with %v shows as its bytes.
			if has(value) || has(strings.Trim(fmt.Sprint([]byte(value)), "[]")) {
				t.Errorf("%s has the value of: %s", place, where)
			}
		}
	}
}
