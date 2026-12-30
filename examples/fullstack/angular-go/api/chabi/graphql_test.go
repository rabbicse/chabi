package chabi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// gqlSeen is one GraphQL request the fake Chabi received.
type gqlSeen struct {
	Method, Path, ContentType string
	Auth, UA, XFF             string
	Cookie, Origin            string
	Query, OperationName      string
	Variables                 map[string]any
}

type gqlFake struct {
	t       *testing.T
	mu      sync.Mutex
	got     []gqlSeen
	answers map[string]func(w http.ResponseWriter) // by operationName
}

func newGQLFake(t *testing.T, answers map[string]func(http.ResponseWriter)) (*gqlFake, *GraphQL) {
	f := &gqlFake{t: t, answers: answers}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewGraphQL(srv.URL, "app-id", "app-secret")
}

func (f *gqlFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := gqlSeen{Method: r.Method, Path: r.URL.Path, ContentType: r.Header.Get("Content-Type"),
		Auth: r.Header.Get("Authorization"), UA: r.Header.Get("User-Agent"), XFF: r.Header.Get("X-Forwarded-For"),
		Cookie: r.Header.Get("Cookie"), Origin: r.Header.Get("Origin")}
	var in struct {
		Query         string         `json:"query"`
		OperationName string         `json:"operationName"`
		Variables     map[string]any `json:"variables"`
	}
	b, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(b, &in); err != nil {
		f.t.Errorf("GraphQL body is not JSON: %v", err)
	}
	s.Query, s.OperationName, s.Variables = in.Query, in.OperationName, in.Variables
	f.mu.Lock()
	f.got = append(f.got, s)
	f.mu.Unlock()
	answer, ok := f.answers[in.OperationName]
	if !ok {
		f.t.Errorf("unexpected operation %q", in.OperationName)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	answer(w)
}

func (f *gqlFake) last() gqlSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got[len(f.got)-1]
}

const gqlTokensBody = `{"accessToken":"at","tokenType":"Bearer","expiresIn":900,"refreshToken":"rt","refreshExpiresIn":2592000,"sessionId":"sid-1"}`

func TestGraphQLAppCallsUseBasicAndForwardTheBrowser(t *testing.T) {
	f, c := newGQLFake(t, map[string]func(http.ResponseWriter){
		"Login":           reply(200, `{"data":{"login":{"tokens":`+gqlTokensBody+`}}}`),
		"LoginMfa":        reply(200, `{"data":{"loginMfa":{"tokens":`+gqlTokensBody+`}}}`),
		"Refresh":         reply(200, `{"data":{"refresh":`+gqlTokensBody+`}}`),
		"Logout":          reply(200, `{"data":{"logout":true}}`),
		"Register":        reply(200, `{"data":{"register":{"id":"u1"}}}`),
		"IntrospectToken": reply(200, `{"data":{"introspectToken":{"active":true,"subject":"u1","email":"a@example.com","roles":["editor"],"permissions":["notes:read"],"sessionId":"sid-1"}}}`),
	})
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)

	check := func(op string, wantVars map[string]any) {
		t.Helper()
		s := f.last()
		if s.OperationName != op {
			t.Errorf("operationName %q, want %q", s.OperationName, op)
		}
		if s.Query != documents[op] || !strings.Contains(s.Query, " "+op) {
			t.Errorf("%s: query is not the embedded %s document: %q", op, op, s.Query)
		}
		if s.Method != "POST" || s.Path != "/graphql" || s.ContentType != "application/json" {
			t.Errorf("%s: %s %s %s, want POST /graphql application/json", op, s.Method, s.Path, s.ContentType)
		}
		if s.Auth != basic {
			t.Errorf("%s: Authorization %q, want application Basic", op, s.Auth)
		}
		if s.UA != meta.UserAgent || s.XFF != meta.ForwardedFor {
			t.Errorf("%s: User-Agent %q X-Forwarded-For %q, want the browser's", op, s.UA, s.XFF)
		}
		if s.Cookie != "" || s.Origin != "" {
			t.Errorf("%s: forwarded Cookie or Origin", op)
		}
		if len(s.Variables) != len(wantVars) {
			t.Errorf("%s: variables %v, want %v", op, s.Variables, wantVars)
		}
		for k, v := range wantVars {
			if s.Variables[k] != v {
				t.Errorf("%s: variable %s = %v, want %v", op, k, s.Variables[k], v)
			}
		}
		// The application's credentials go only in the Authorization header,
		// never as GraphQL arguments (CONTRACT.md section 4.8).
		for k, v := range s.Variables {
			if strings.Contains(strings.ToLower(k), "client") || v == "app-secret" {
				t.Errorf("%s: client credentials in the variables (%s)", op, k)
			}
		}
		if strings.Contains(s.Query, "client") {
			t.Errorf("%s: the document names a client argument", op)
		}
	}

	want := Tokens{AccessToken: "at", ExpiresIn: 900, RefreshToken: "rt", RefreshExpiresIn: 2592000, SessionID: "sid-1"}
	tok, err := c.Login(ctx, "a@example.com", "pw", meta)
	if err != nil || tok != want {
		t.Fatalf("Login = %+v, %v", tok, err)
	}
	check("Login", map[string]any{"email": "a@example.com", "password": "pw"})

	if tok, err := c.LoginMFA(ctx, "mt", "123456", meta); err != nil || tok != want {
		t.Fatalf("LoginMFA = %+v, %v", tok, err)
	}
	check("LoginMfa", map[string]any{"mfaToken": "mt", "mfaCode": "123456"})

	if tok, err := c.Refresh(ctx, "rt", meta); err != nil || tok != want {
		t.Fatalf("Refresh = %+v, %v", tok, err)
	}
	check("Refresh", map[string]any{"refreshToken": "rt"})

	if err := c.Logout(ctx, "rt", meta); err != nil {
		t.Fatal(err)
	}
	check("Logout", map[string]any{"refreshToken": "rt"})

	if u, err := c.Register(ctx, Register{Email: "a@example.com", Password: "pw"}); err != nil || u.ID != "u1" {
		t.Fatalf("Register = %+v, %v", u, err)
	}
	check("Register", map[string]any{"email": "a@example.com", "password": "pw"})
	if _, err := c.Register(ctx, Register{Email: "a@example.com", Password: "pw", Name: "Ada"}); err != nil {
		t.Fatal(err)
	}
	check("Register", map[string]any{"email": "a@example.com", "password": "pw", "name": "Ada"})

	in, err := c.Introspect(ctx, "at")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.Sub != "u1" || in.Email != "a@example.com" || in.SessionID != "sid-1" ||
		len(in.Roles) != 1 || in.Roles[0] != "editor" || len(in.Permissions) != 1 || in.Permissions[0] != "notes:read" {
		t.Errorf("Introspect = %+v", in)
	}
	check("IntrospectToken", map[string]any{"token": "at"})
}

func TestGraphQLUserCallsUseBearer(t *testing.T) {
	f, c := newGQLFake(t, map[string]func(http.ResponseWriter){
		"Me":              reply(200, `{"data":{"me":{"user":{"id":"u1","email":"a@example.com","name":"Ada"},"roles":["reader"],"permissions":["notes:read"]}}}`),
		"MySessions":      reply(200, `{"data":{"mySessions":{"items":[{"id":"s1","ip":"203.0.113.7","userAgent":"Browser/1.0","createdAt":"2026-12-09T10:11:12.345+02:00"}]}}}`),
		"RevokeMySession": reply(200, `{"data":{"revokeMySession":true}}`),
		"MyMfa":           reply(200, `{"data":{"myMfa":{"enabled":true,"recoveryCodesLeft":7}}}`),
		"BeginTotp":       reply(200, `{"data":{"beginTotp":{"secret":"SECRET","otpauthUri":"otpauth://totp/x"}}}`),
		"ConfirmTotp":     reply(200, `{"data":{"confirmTotp":["AAAA-BBBB-CCCC-DDDD"]}}`),
	})
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)
	check := func(op string, vars map[string]any) {
		t.Helper()
		s := f.last()
		if s.OperationName != op || s.Query != documents[op] {
			t.Errorf("%s: sent operation %q", op, s.OperationName)
		}
		if s.Auth != "Bearer at" {
			t.Errorf("%s: Authorization %q, want the user's bearer token", op, s.Auth)
		}
		if s.UA != meta.UserAgent || s.XFF != meta.ForwardedFor {
			t.Errorf("%s: browser not forwarded", op)
		}
		if len(s.Variables) != len(vars) {
			t.Errorf("%s: variables %v, want %v", op, s.Variables, vars)
		}
		for k, v := range vars {
			if s.Variables[k] != v {
				t.Errorf("%s: variable %s = %v, want %v", op, k, s.Variables[k], v)
			}
		}
	}

	p, err := c.Me(ctx, "at")
	if err != nil || p.Sub != "u1" || p.Email != "a@example.com" || p.Name != "Ada" || p.Roles[0] != "reader" || p.Permissions[0] != "notes:read" {
		t.Fatalf("Me = %+v, %v", p, err)
	}
	check("Me", nil)
	ss, err := c.Sessions(ctx, "at")
	if err != nil || len(ss) != 1 || ss[0].ID != "s1" || ss[0].IP != "203.0.113.7" || ss[0].UserAgent != "Browser/1.0" ||
		!ss[0].CreatedAt.Equal(time.Date(2026, 12, 9, 8, 11, 12, 345e6, time.UTC)) {
		t.Fatalf("Sessions = %+v, %v", ss, err)
	}
	check("MySessions", nil)
	if !strings.Contains(f.last().Query, "mySessions(limit: 100)") {
		t.Error("MySessions does not ask for 100")
	}
	if err := c.RevokeSession(ctx, "at", "s 1"); err != nil {
		t.Fatal(err)
	}
	check("RevokeMySession", map[string]any{"sessionId": "s 1"})
	m, err := c.MFA(ctx, "at")
	if err != nil || !m.Enabled || m.RecoveryCodesLeft != 7 {
		t.Fatalf("MFA = %+v, %v", m, err)
	}
	check("MyMfa", nil)
	ts, err := c.BeginTOTP(ctx, "at", "pw")
	if err != nil || ts.Secret != "SECRET" || ts.OTPAuthURI != "otpauth://totp/x" {
		t.Fatalf("BeginTOTP = %+v, %v", ts, err)
	}
	check("BeginTotp", map[string]any{"password": "pw"})
	codes, err := c.ConfirmTOTP(ctx, "at", "123456")
	if err != nil || len(codes) != 1 || codes[0] != "AAAA-BBBB-CCCC-DDDD" {
		t.Fatalf("ConfirmTOTP = %v, %v", codes, err)
	}
	check("ConfirmTotp", map[string]any{"mfaCode": "123456"})
}

func TestGraphQLErrors(t *testing.T) {
	cases := []struct {
		name    string
		answer  func(http.ResponseWriter)
		code    string
		status  int
		details map[string]string
	}{
		{"extensions code and details",
			reply(200, `{"errors":[{"message":"m","path":["login"],"extensions":{"code":"account_locked","request_id":"r","details":{"retry_after_seconds":"60"}}}],"data":{"login":null}}`),
			"account_locked", 423, map[string]string{"retry_after_seconds": "60"}},
		{"request_id is not a detail",
			reply(200, `{"errors":[{"message":"m","extensions":{"code":"invalid_credentials","request_id":"r"}}],"data":null}`),
			"invalid_credentials", 401, nil},
		{"the first error decides",
			reply(200, `{"errors":[{"message":"a","extensions":{"code":"validation_failed","details":{"email":"invalid"}}},{"message":"b","extensions":{"code":"rate_limited"}}],"data":null}`),
			"validation_failed", 400, map[string]string{"email": "invalid"}},
		{"refused before execution (400)",
			reply(400, `{"errors":[{"message":"bad","extensions":{"code":"invalid_json"}}]}`),
			"invalid_json", 400, nil},
		{"payload too large (413)",
			reply(413, `{"errors":[{"message":"big","extensions":{"code":"payload_too_large"}}]}`),
			"payload_too_large", 413, nil},
		{"invalid_query is upstream_error",
			reply(200, `{"errors":[{"message":"Cannot query field","extensions":{"code":"invalid_query"}}]}`),
			"upstream_error", 502, nil},
		{"internal_error is upstream_error without details",
			reply(200, `{"errors":[{"message":"x","extensions":{"code":"internal_error","details":{"secret":"s"}}}],"data":{"login":null}}`),
			"upstream_error", 502, nil},
		{"error without a code", reply(200, `{"errors":[{"message":"x"}],"data":{"login":null}}`), "upstream_error", 502, nil},
		{"null field without errors", reply(200, `{"data":{"login":null}}`), "upstream_error", 502, nil},
		{"no data", reply(200, `{}`), "upstream_error", 502, nil},
		{"tokens missing", reply(200, `{"data":{"login":{"tokens":null}}}`), "upstream_error", 502, nil},
		{"tokens incomplete", reply(200, `{"data":{"login":{"tokens":{"accessToken":"at","expiresIn":900}}}}`), "upstream_error", 502, nil},
		{"not JSON", reply(200, `nope`), "upstream_error", 502, nil},
		{"proxy 503 without Chabi's body", reply(503, `<html>down</html>`), "chabi_unavailable", 503, nil},
		{"proxy 502 empty", reply(502, ``), "chabi_unavailable", 503, nil},
		{"404", reply(404, `not here`), "upstream_error", 502, nil},
		{"redirect not followed", func(w http.ResponseWriter) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
		}, "upstream_error", 502, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := newGQLFake(t, map[string]func(http.ResponseWriter){"Login": tc.answer})
			_, err := c.Login(context.Background(), "a@example.com", "pw", ClientMeta{})
			e := asError(t, err)
			if e.Code != tc.code || e.Status != tc.status {
				t.Fatalf("got %s %d, want %s %d", e.Code, e.Status, tc.code, tc.status)
			}
			if len(e.Details) != len(tc.details) {
				t.Fatalf("details %v, want %v", e.Details, tc.details)
			}
			for k, v := range tc.details {
				if e.Details[k] != v {
					t.Errorf("details[%s] = %q, want %q", k, e.Details[k], v)
				}
			}
		})
	}
}

// A null field without errors is not an empty answer: it is one the backend
// cannot read (CONTRACT.md section 8.4).
func TestGraphQLNullOrFalseIsNotSuccess(t *testing.T) {
	_, c := newGQLFake(t, map[string]func(http.ResponseWriter){
		"Logout":          reply(200, `{"data":{"logout":false}}`),
		"RevokeMySession": reply(200, `{"data":{"revokeMySession":null}}`),
		"MyMfa":           reply(200, `{"data":{"myMfa":null}}`),
		"MySessions":      reply(200, `{"data":{}}`),
	})
	if _, err := c.MFA(context.Background(), "at"); asError(t, err).Code != "upstream_error" {
		t.Errorf("myMfa null: %v", err)
	}
	if _, err := c.Sessions(context.Background(), "at"); asError(t, err).Code != "upstream_error" {
		t.Errorf("mySessions missing: %v", err)
	}
	if e := asError(t, c.Logout(context.Background(), "rt", ClientMeta{})); e.Code != "upstream_error" {
		t.Errorf("logout false: %s", e.Code)
	}
	if e := asError(t, c.RevokeSession(context.Background(), "at", "s1")); e.Code != "upstream_error" {
		t.Errorf("revokeMySession null: %s", e.Code)
	}
}

func TestGraphQLNoAnswerIsUnavailable(t *testing.T) {
	c := NewGraphQL("http://"+closedAddr(t), "app-id", "app-secret")
	if e := asError(t, func() error { _, err := c.Me(context.Background(), "at"); return err }()); e.Code != "chabi_unavailable" || e.Status != 503 {
		t.Fatalf("got %s %d", e.Code, e.Status)
	}
}

func TestGraphQLUserAgentCut(t *testing.T) {
	f, c := newGQLFake(t, map[string]func(http.ResponseWriter){"MyMfa": reply(200, `{"data":{"myMfa":{"enabled":false,"recoveryCodesLeft":0}}}`)})
	ctx := WithMeta(context.Background(), ClientMeta{UserAgent: strings.Repeat("x", 600)})
	if _, err := c.MFA(ctx, "at"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.last().UA); n != 512 {
		t.Errorf("User-Agent is %d bytes, want 512", n)
	}
	if f.last().XFF != "" {
		t.Error("X-Forwarded-For sent without an address")
	}
}

// Every operation of CONTRACT.md section 10 has its document, and each
// document holds exactly the one operation it is named after.
func TestGraphQLDocumentsAreComplete(t *testing.T) {
	want := []string{"Register", "Login", "LoginMfa", "Refresh", "Logout", "IntrospectToken",
		"Me", "MySessions", "RevokeMySession", "MyMfa", "BeginTotp", "ConfirmTotp"}
	if len(documents) != len(want) {
		t.Errorf("%d documents, want %d", len(documents), len(want))
	}
	for _, op := range want {
		d, ok := documents[op]
		if !ok {
			t.Errorf("no document for %s", op)
			continue
		}
		if strings.Count(d, "query ")+strings.Count(d, "mutation ") != 1 {
			t.Errorf("%s: not exactly one operation", op)
		}
	}
}
