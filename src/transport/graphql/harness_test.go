package graphqlapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
)

const (
	adminKey = "test-admin-key-0123456789abcdef0123456789"
	password = "correct horse battery"
)

// setup is what a test may change before the server starts.
type setup struct {
	API     httpapi.Config
	GraphQL graphqlapi.Options
	Store   store.Store
	Service func(*service.Options)
}

// harness serves the real handler the way a Chabi binary does: mounted on
// the REST API, behind its middleware.
type harness struct {
	t        *testing.T
	env      *testutil.Env
	srv      *httptest.Server
	logs     *logBuffer
	onAnswer func(auth string, r result) // when set, called with every answer to post
}

func newHarness(t *testing.T, mod func(*setup)) *harness {
	t.Helper()
	s := setup{Store: memory.New()}
	if mod != nil {
		mod(&s)
	}
	h := &harness{t: t, logs: &logBuffer{}}
	// NewEnv drops what the service logs. This is the same service, on the same
	// store and with the same options, and its log goes to h.logs too.
	var opt service.Options
	h.env = testutil.NewEnv(t, s.Store, func(o *service.Options) {
		if s.Service != nil {
			s.Service(o)
		}
		opt = *o
	})
	svc, err := service.New(s.Store, testutil.KeyRing(t), h.env.Mail, opt, h.logger())
	if err != nil {
		t.Fatal(err)
	}
	h.env.Svc = svc
	h.srv = h.serve(mod)
	return h
}

// logger writes everything to h.logs.
func (h *harness) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// serve starts one more server on the harness's service, as a second Chabi
// instance on the same database would be.
func (h *harness) serve(mod func(*setup)) *httptest.Server {
	h.t.Helper()
	s := setup{
		API:     httpapi.Config{AdminKey: adminKey, Version: "test"},
		GraphQL: graphqlapi.Options{Introspection: true},
	}
	if mod != nil {
		mod(&s)
	}
	log := h.logger()
	api := httpapi.New(h.env.Svc, s.API, log)
	handler, err := graphqlapi.NewHandler(api.Gate(), log, s.GraphQL)
	if err != nil {
		h.t.Fatal(err)
	}
	api.Mount(graphqlapi.Route, handler)
	srv := httptest.NewServer(api)
	h.t.Cleanup(srv.Close)
	return srv
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type gqlError struct {
	Message    string `json:"message"`
	Path       []any  `json:"path"`
	Extensions struct {
		Code      string            `json:"code"`
		RequestID string            `json:"request_id"`
		Details   map[string]string `json:"details"`
	} `json:"extensions"`
}

type result struct {
	t      *testing.T
	Status int
	Header http.Header
	Raw    string
	Data   any
	Errors []gqlError
}

type M = map[string]any

// post sends a raw body to /graphql. A header named twice is sent twice.
func (h *harness) post(auth, contentType string, body io.Reader, headers ...string) result {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+"/graphql", body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if id, secret, ok := strings.Cut(auth, ":"); ok {
		req.SetBasicAuth(id, secret)
	} else if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := result{t: h.t, Status: res.StatusCode, Header: res.Header, Raw: string(raw)}
	var parsed struct {
		Data   any        `json:"data"`
		Errors []gqlError `json:"errors"`
	}
	_ = json.Unmarshal(raw, &parsed)
	out.Data, out.Errors = parsed.Data, parsed.Errors
	if h.onAnswer != nil {
		h.onAnswer(auth, out)
	}
	return out
}

// gql executes a document. auth is a bearer token, or "id:secret" for HTTP Basic.
func (h *harness) gql(auth, query string, vars M, headers ...string) result {
	h.t.Helper()
	body, _ := json.Marshal(M{"query": query, "variables": vars})
	return h.post(auth, "application/json", bytes.NewReader(body), headers...)
}

// ok requires a response without errors.
func (h *harness) ok(r result) result {
	h.t.Helper()
	if r.Status != 200 || len(r.Errors) != 0 {
		h.t.Fatalf("got %d with errors, want success\nbody: %s", r.Status, r.Raw)
	}
	return r
}

// fails requires exactly one error with the given code, on a field that
// resolved to null.
func (h *harness) fails(r result, code string) result {
	h.t.Helper()
	if r.Status != 200 || len(r.Errors) != 1 || r.Errors[0].Extensions.Code != code {
		h.t.Fatalf("got %d %v, want one %q error\nbody: %s", r.Status, r.codes(), code, r.Raw)
	}
	if len(r.Errors[0].Path) > 0 {
		if v := r.at(r.Errors[0].Path[0].(string)); v != nil {
			h.t.Fatalf("failed field carries data: %s", r.Raw)
		}
	}
	return r
}

func (r result) codes() []string {
	var out []string
	for _, e := range r.Errors {
		out = append(out, e.Extensions.Code)
	}
	return out
}

// codeAt is the error code of the root field with the given alias, or "".
func (r result) codeAt(alias string) string {
	for _, e := range r.Errors {
		if len(e.Path) > 0 && e.Path[0] == alias {
			return e.Extensions.Code
		}
	}
	return ""
}

// at walks the data by a dotted path ("users.items.0.id"); nil when absent.
func (r result) at(path string) any {
	v := r.Data
	for _, key := range strings.Split(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			v = node[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i >= len(node) {
				return nil
			}
			v = node[i]
		default:
			return nil
		}
	}
	return v
}

func (r result) str(path string) string {
	r.t.Helper()
	s, ok := r.at(path).(string)
	if !ok {
		r.t.Fatalf("no string at %q\nbody: %s", path, r.Raw)
	}
	return s
}

func (r result) num(path string) int {
	r.t.Helper()
	n, ok := r.at(path).(float64)
	if !ok {
		r.t.Fatalf("no number at %q\nbody: %s", path, r.Raw)
	}
	return int(n)
}

// tenant creates a tenant with one confidential application and returns
// (tenantID, "client_id:client_secret").
func (h *harness) tenant(slug string) (string, string) {
	h.t.Helper()
	r := h.ok(h.gql(adminKey, `mutation($slug: String!) { createTenant(slug: $slug, name: $slug) { id } }`, M{"slug": slug}))
	id := r.str("createTenant.id")
	app := h.ok(h.gql(adminKey, `mutation($t: ID!) {
		createApplication(tenantId: $t, input: {name: "web", trackDevices: true}) { application { clientId } clientSecret }
	}`, M{"t": id}))
	return id, app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret")
}

const loginMutation = `mutation($email: String!, $password: String!) {
	login(email: $email, password: $password) { tokens { accessToken refreshToken sessionId tokenType expiresIn } user { id email } }
}`

// user registers and signs in, returning (userID, accessToken, refreshToken).
func (h *harness) user(client, email string) (string, string, string) {
	h.t.Helper()
	vars := M{"email": email, "password": password}
	u := h.ok(h.gql(client, `mutation($email: String!, $password: String!) {
		register(email: $email, password: $password, name: "Ada") { id }
	}`, vars))
	l := h.ok(h.gql(client, loginMutation, vars))
	return u.str("register.id"), l.str("login.tokens.accessToken"), l.str("login.tokens.refreshToken")
}

// adminRole returns the ID of the tenant's seeded administrator role.
func (h *harness) adminRole(tenantID string) string {
	h.t.Helper()
	r := h.ok(h.gql(adminKey, `query($t: ID!) { roles(tenantId: $t) { items { id name } } }`, M{"t": tenantID}))
	for i := range r.at("roles.items").([]any) {
		if r.str("roles.items."+strconv.Itoa(i)+".name") == "chabi-admin" {
			return r.str("roles.items." + strconv.Itoa(i) + ".id")
		}
	}
	h.t.Fatalf("tenant has no chabi-admin role: %s", r.Raw)
	return ""
}

func (h *harness) makeAdmin(tenantID, userID string) {
	h.t.Helper()
	h.ok(h.gql(adminKey, `mutation($t: ID!, $u: ID!, $r: ID!) { assignRole(tenantId: $t, userId: $u, roleId: $r) }`,
		M{"t": tenantID, "u": userID, "r": h.adminRole(tenantID)}))
}

// restLogin signs in through the REST API of the same server and returns the
// HTTP status.
func (h *harness) restLogin(client, email, pw string) int {
	h.t.Helper()
	body, _ := json.Marshal(M{"email": email, "password": pw})
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	id, secret, _ := strings.Cut(client, ":")
	req.SetBasicAuth(id, secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// hookSender stands in for the network of the webhooks. It applies the real
// URL rules and answers result (200 when zero) to every request.
type hookSender struct {
	mu     sync.Mutex
	result webhook.Result
}

func (s *hookSender) CheckURL(raw string) error {
	return webhook.CheckURL(raw, false, webhook.Public)
}

func (s *hookSender) Send(context.Context, webhook.Request) webhook.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.result == (webhook.Result{}) {
		return webhook.Result{Status: 200}
	}
	return s.result
}

func (s *hookSender) answer(r webhook.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.result = r
}

// withWebhooks turns webhooks on. Deliveries are made only by work.
func withWebhooks(sender *hookSender) func(*setup) {
	return func(s *setup) {
		s.Service = func(o *service.Options) {
			o.WebhookKey, o.Webhooks = []byte("0123456789abcdef0123456789abcdef"), sender
		}
	}
}

// work makes one dispatch pass, and delivery passes until nothing is due: one
// pass sends at most five deliveries of a tenant.
func (h *harness) work() {
	h.t.Helper()
	if _, err := h.env.Svc.DispatchWebhooks(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	for {
		n, err := h.env.Svc.DeliverWebhooks(context.Background())
		if err != nil {
			h.t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}
