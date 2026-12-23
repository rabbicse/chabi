package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

// manageRoute is one entry of the allow-list: one browser method and path,
// and the one Chabi management method and path it is sent to, under
// /api/v1/tenants/{the session's tenant}. Nothing else under /bff reaches
// Chabi's management API; there is no generic proxy.
type manageRoute struct {
	method, pattern string // the browser's: GET /bff/users/{id}
	chabi           string // Chabi's path after the tenant, same method: /users/{id}
	query           []string
	// pathQuery sends a path value as a query parameter: user_id <- id.
	pathQuery map[string]string
	// body forwards the request's JSON object (minus any tenant_id); routes
	// without it send Chabi no body whatever the browser sent.
	body bool
	// check refuses a body before anything is sent, with validation details.
	check func(body map[string]json.RawMessage) map[string]string
	// guard runs before the call and answers itself when it returns false.
	guard func(a *app, w http.ResponseWriter, r *http.Request, s sessionData, path string) bool
	// after runs after a successful call, before the answer is written.
	after func(a *app, w http.ResponseWriter, s sessionData, ids map[string]string)
}

var listQuery = []string{"cursor", "limit"}

// manageAllowList is every management call the console makes. Methods and
// paths are those of src/api/openapi.yaml. Left out on purpose: tenants
// (root key only), deleting users and applications, rotate-secret and
// confidential creates (a secret would reach the browser), SSO, identity
// providers, devices and passkeys.
var manageAllowList = []manageRoute{
	{method: "GET", pattern: "/bff/users", chabi: "/users", query: []string{"email", "status", "cursor", "limit"}},
	{method: "POST", pattern: "/bff/users", chabi: "/users", body: true},
	{method: "GET", pattern: "/bff/users/{id}", chabi: "/users/{id}"},
	{method: "PATCH", pattern: "/bff/users/{id}", chabi: "/users/{id}", body: true},
	{method: "POST", pattern: "/bff/users/{id}/unlock", chabi: "/users/{id}/unlock"},
	{method: "DELETE", pattern: "/bff/users/{id}/mfa", chabi: "/users/{id}/mfa"},
	{method: "GET", pattern: "/bff/users/{id}/roles", chabi: "/users/{id}/roles"},
	{method: "PUT", pattern: "/bff/users/{id}/roles/{role_id}", chabi: "/users/{id}/roles/{role_id}"},
	{method: "DELETE", pattern: "/bff/users/{id}/roles/{role_id}", chabi: "/users/{id}/roles/{role_id}"},
	{method: "GET", pattern: "/bff/users/{id}/effective-permissions", chabi: "/users/{id}/effective-permissions"},
	{method: "GET", pattern: "/bff/users/{id}/sessions", chabi: "/sessions", query: []string{"active", "cursor", "limit"},
		pathQuery: map[string]string{"user_id": "id"}},
	{method: "DELETE", pattern: "/bff/sessions/{id}", chabi: "/sessions/{id}", after: endedOwnSession},

	{method: "GET", pattern: "/bff/roles", chabi: "/roles", query: listQuery},
	{method: "POST", pattern: "/bff/roles", chabi: "/roles", body: true},
	{method: "GET", pattern: "/bff/roles/{id}", chabi: "/roles/{id}"},
	{method: "PATCH", pattern: "/bff/roles/{id}", chabi: "/roles/{id}", body: true},
	{method: "DELETE", pattern: "/bff/roles/{id}", chabi: "/roles/{id}"},
	{method: "PUT", pattern: "/bff/roles/{id}/permissions", chabi: "/roles/{id}/permissions", body: true},
	{method: "GET", pattern: "/bff/permissions", chabi: "/permissions", query: listQuery},
	{method: "POST", pattern: "/bff/permissions", chabi: "/permissions", body: true},
	{method: "DELETE", pattern: "/bff/permissions/{id}", chabi: "/permissions/{id}"},

	{method: "GET", pattern: "/bff/applications", chabi: "/applications", query: listQuery},
	{method: "POST", pattern: "/bff/applications", chabi: "/applications", body: true, check: publicOnly},
	{method: "GET", pattern: "/bff/applications/{id}", chabi: "/applications/{id}"},
	{method: "PATCH", pattern: "/bff/applications/{id}", chabi: "/applications/{id}", body: true, guard: notConsoleApp},

	{method: "GET", pattern: "/bff/audit-events", chabi: "/audit-events", query: []string{"type", "actor_id", "cursor", "limit"}},
}

// manageRoutes registers the allow-list: each path answers its listed
// methods and 405 with Allow for any other.
func (a *app) manageRoutes(mux *http.ServeMux) {
	byPattern := map[string]methods{}
	var order []string
	for _, rt := range manageAllowList {
		if byPattern[rt.pattern] == nil {
			byPattern[rt.pattern] = methods{}
			order = append(order, rt.pattern)
		}
		byPattern[rt.pattern][rt.method] = a.forward(rt)
	}
	for _, p := range order {
		mux.Handle(p, byPattern[p])
	}
}

// idRE is what a path value may be: Chabi's IDs are UUIDs. No dot, slash,
// percent or space, so a value cannot change the path it is put into.
var idRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// pathNames returns the {names} of a pattern, in order.
func pathNames(pattern string) []string {
	var names []string
	for _, seg := range strings.Split(pattern, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			names = append(names, seg[1:len(seg)-1])
		}
	}
	return names
}

// forward is the handler of one allow-list entry. Path values, the body and
// the forwarded headers are checked before the session is opened, so nothing
// malformed reaches Chabi.
func (a *app) forward(rt manageRoute) http.HandlerFunc {
	names := pathNames(rt.pattern)
	return func(w http.ResponseWriter, r *http.Request) {
		ids := make(map[string]string, len(names))
		for _, n := range names {
			v := r.PathValue(n)
			if !idRE.MatchString(v) {
				writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
				return
			}
			ids[n] = v
		}
		var body []byte
		if rt.body {
			obj, ok := readObject(w, r)
			if !ok {
				return
			}
			// The tenant is the session's; a tenant_id sent by the browser
			// goes no further.
			delete(obj, "tenant_id")
			if rt.check != nil {
				if details := rt.check(obj); details != nil {
					writeValidation(w, details)
					return
				}
			}
			b, err := json.Marshal(obj)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_json", "the body could not be read")
				return
			}
			body = b
		}
		var ifMatch, idempotencyKey string
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			var ok bool
			if ifMatch, ok = headerValue(w, r, "If-Match"); !ok {
				return
			}
			if idempotencyKey, ok = headerValue(w, r, "Idempotency-Key"); !ok {
				return
			}
		}

		a.session(func(w http.ResponseWriter, r *http.Request, _ claims) {
			s := sessionFrom(r.Context())
			path := managePath(s.TenantID, rt.chabi, ids)
			q := url.Values{}
			in := r.URL.Query()
			for _, n := range rt.query {
				if v := in.Get(n); v != "" {
					q.Set(n, v)
				}
			}
			for param, name := range rt.pathQuery {
				q.Set(param, ids[name])
			}
			if rt.guard != nil && !rt.guard(a, w, r, s, path) {
				return
			}
			res, err := a.chabi.Manage(a.withMeta(r), s.AccessToken, chabi.ManageRequest{Method: rt.method, Path: path,
				Query: q, Body: body, IfMatch: ifMatch, IdempotencyKey: idempotencyKey})
			if err != nil {
				a.manageFail(w, r, err)
				return
			}
			if rt.after != nil {
				rt.after(a, w, s, ids)
			}
			a.relay(w, res)
		})(w, r)
	}
}

// managePath puts the tenant and the checked IDs into a Chabi path.
func managePath(tenantID, template string, ids map[string]string) string {
	segs := strings.Split(template, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			segs[i] = url.PathEscape(ids[seg[1:len(seg)-1]])
		}
	}
	return "/api/v1/tenants/" + url.PathEscape(tenantID) + strings.Join(segs, "/")
}

// headerValue reads a header to forward: at most 256 visible ASCII
// characters. On false it has answered 400.
func headerValue(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	v := r.Header.Get(name)
	if len(v) > 256 {
		writeError(w, http.StatusBadRequest, "invalid_request", name+" is too long")
		return "", false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			writeError(w, http.StatusBadRequest, "invalid_request", name+" holds characters that cannot be sent")
			return "", false
		}
	}
	return v, true
}

// readObject reads a JSON object of at most 16 KiB. On failure it has
// answered (413 or 400 invalid_json).
func readObject(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "the body could not be read")
		return nil, false
	}
	if len(raw) > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the body is over 16 KiB")
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil { // obj is nil for "null"
		writeError(w, http.StatusBadRequest, "invalid_json", "the body must be a JSON object")
		return nil, false
	}
	return obj, true
}

// relay writes Chabi's answer: its status, its body with every secret member
// dropped, and its ETag.
func (a *app) relay(w http.ResponseWriter, res chabi.ManageResponse) {
	if res.ETag != "" {
		w.Header().Set("ETag", res.ETag)
	}
	if len(res.Body) == 0 {
		w.WriteHeader(res.Status)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(res.Body))
	dec.UseNumber() // numbers pass through as Chabi wrote them
	var v any
	if err := dec.Decode(&v); err != nil {
		a.writeChabiError(w, chabi.Upstream("Chabi's answer is not JSON"))
		return
	}
	writeJSON(w, res.Status, withoutSecrets(v))
}

// isSecret reports whether a member name holds a secret: client_secret,
// secret, or any name ending in _secret. Chabi's management answers have one
// only when an application is created or its secret rotated; the console
// never asks for either, and drops them anyway.
func isSecret(name string) bool {
	n := strings.ToLower(name)
	return n == "secret" || n == "client_secret" || strings.HasSuffix(n, "_secret")
}

// withoutSecrets drops secret members at any depth.
func withoutSecrets(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if isSecret(k) {
				delete(x, k)
				continue
			}
			x[k] = withoutSecrets(e)
		}
	case []any:
		for i, e := range x {
			x[i] = withoutSecrets(e)
		}
	}
	return v
}

// publicOnly lets the console create public applications only: a
// confidential one comes with a client secret, which never reaches the
// browser. Chabi's default type is confidential, so type must be sent.
func publicOnly(body map[string]json.RawMessage) map[string]string {
	var t string
	if raw, ok := body["type"]; !ok || json.Unmarshal(raw, &t) != nil || t != "public" {
		return map[string]string{"type": "must be public: create confidential applications with the CLI"}
	}
	return nil
}

// notConsoleApp refuses changes to the console's own application, so an
// administrator cannot break their own sign-in from the console. The
// application's client_id is looked up first: its path holds its ID, which
// is not the client ID.
func notConsoleApp(a *app, w http.ResponseWriter, r *http.Request, s sessionData, path string) bool {
	res, err := a.chabi.Manage(a.withMeta(r), s.AccessToken, chabi.ManageRequest{Method: http.MethodGet, Path: path})
	if err != nil {
		a.manageFail(w, r, err)
		return false
	}
	var app struct {
		Data struct {
			ClientID string `json:"client_id"`
		} `json:"data"`
	}
	if json.Unmarshal(res.Body, &app) != nil || app.Data.ClientID == "" {
		a.writeChabiError(w, chabi.Upstream("Chabi's application has no client_id"))
		return false
	}
	if app.Data.ClientID == a.cfg.ClientID {
		writeError(w, http.StatusForbidden, "read_only", "the console's own application cannot be changed here")
		return false
	}
	return true
}

// endedOwnSession signs the browser out when the session it ended is its own.
func endedOwnSession(a *app, w http.ResponseWriter, s sessionData, ids map[string]string) {
	if ids["id"] == s.SessionID {
		a.refresh.forget(s.SessionID)
		a.cookies.clear(w, a.cookies.name)
	}
}
