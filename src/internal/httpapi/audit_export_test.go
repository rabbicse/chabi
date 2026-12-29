package httpapi_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type auditLine struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	TenantID  string    `json:"tenant_id"`
	CreatedAt time.Time `json:"created_at"`
}

// exportLines checks that r is JSON Lines and returns its lines.
func exportLines(t *testing.T, r response) []auditLine {
	t.Helper()
	if r.Status != 200 || r.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("got %d %q: %s", r.Status, r.Header.Get("Content-Type"), r.Raw)
	}
	if r.Raw == "" {
		return nil
	}
	if !strings.HasSuffix(r.Raw, "\n") {
		t.Fatalf("the last line does not end: %q", r.Raw)
	}
	keys := []string{"actor_id", "actor_type", "created_at", "id", "ip", "metadata", "request_id", "target_id", "tenant_id", "type", "user_agent"}
	var lines []auditLine
	for _, raw := range strings.Split(strings.TrimSuffix(r.Raw, "\n"), "\n") {
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &object); err != nil {
			t.Fatalf("line %q: %v", raw, err)
		}
		var got []string
		for k := range object {
			got = append(got, k)
		}
		if slices.Sort(got); !slices.Equal(got, keys) {
			t.Fatalf("line has keys %v, want %v", got, keys)
		}
		var l auditLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	if n := strings.Count(r.Raw, "\n"); n != len(lines) {
		t.Fatalf("%d line breaks for %d lines", n, len(lines))
	}
	return lines
}

func TestAuditExportOverREST(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	path := "/api/v1/tenants/" + tid + "/audit-events/export"
	h.env.Clock.Advance(time.Second)
	h.user(client, "ada@example.com")
	h.env.Clock.Advance(time.Minute)

	r := h.do("GET", path, adminKey, nil, "Origin", "https://console.test")
	lines := exportLines(t, r)
	if len(lines) < 3 {
		t.Fatalf("only %d lines", len(lines))
	}
	seen := map[string]bool{}
	for i, l := range lines {
		if i > 0 && l.CreatedAt.Before(lines[i-1].CreatedAt) {
			t.Fatalf("line %d is older than the one before it", i)
		}
		if l.TenantID != tid || seen[l.ID] {
			t.Fatalf("unexpected line %+v", l)
		}
		seen[l.ID] = true
	}
	cursor := r.Header.Get("Next-Cursor")
	if cursor == "" {
		t.Fatal("no Next-Cursor")
	}
	if expose := strings.Split(r.Header.Get("Access-Control-Expose-Headers"), ", "); !contains(expose, "Next-Cursor") {
		t.Fatalf("Access-Control-Expose-Headers %v lacks Next-Cursor", expose)
	}

	// Nothing new: an empty body, and the cursor stays.
	next := path + "?cursor=" + url.QueryEscape(cursor)
	if r := h.do("GET", next, adminKey, nil); len(exportLines(t, r)) != 0 || r.Header.Get("Next-Cursor") != cursor {
		t.Fatalf("at the end: %q, cursor %q", r.Raw, r.Header.Get("Next-Cursor"))
	}

	since := h.env.Clock.Now()
	h.user(client, "bob@example.com")
	h.env.Clock.Advance(time.Minute)
	newer := exportLines(t, h.do("GET", next, adminKey, nil))
	if len(newer) == 0 {
		t.Fatal("the cursor did not return the new events")
	}
	for _, l := range newer {
		if seen[l.ID] || l.CreatedAt.Before(since) {
			t.Fatalf("an old event came again: %+v", l)
		}
	}

	// The query parameters reach the export.
	at := url.QueryEscape(since.Format(time.RFC3339Nano))
	if got := exportLines(t, h.do("GET", path+"?from="+at, adminKey, nil)); !slices.Equal(got, newer) {
		t.Fatalf("from: %+v, want %+v", got, newer)
	}
	if got := exportLines(t, h.do("GET", path+"?to="+at, adminKey, nil)); !slices.Equal(got, lines) {
		t.Fatalf("to: %+v, want %+v", got, lines)
	}
	if got := exportLines(t, h.do("GET", path+"?limit=2", adminKey, nil)); !slices.Equal(got, lines[:2]) {
		t.Fatalf("limit: %+v, want %+v", got, lines[:2])
	}
	typed := exportLines(t, h.do("GET", path+"?type=user.registered", adminKey, nil))
	if len(typed) != 2 || typed[0].Type != "user.registered" || typed[1].Type != "user.registered" {
		t.Fatalf("type: %+v", typed)
	}
	r = h.do("GET", path+"?actor_id=nobody", adminKey, nil)
	if len(exportLines(t, r)) != 0 || len(r.Header.Values("Next-Cursor")) != 0 {
		t.Fatalf("actor_id: %q, cursor %q", r.Raw, r.Header.Values("Next-Cursor"))
	}
}

func TestAuditExportIsTenantScoped(t *testing.T) {
	h := newHarness(t, nil)
	tidA, clientA := h.tenant("acme")
	tidB, clientB := h.tenant("beta")
	adminID, adminToken, _ := h.user(clientA, "admin@example.com")
	h.makeAdmin(tidA, adminID)
	_, userToken, _ := h.user(clientA, "ada@example.com")
	h.user(clientB, "bob@example.com")
	h.env.Clock.Advance(time.Minute)

	pathA, pathB := "/api/v1/tenants/"+tidA+"/audit-events/export", "/api/v1/tenants/"+tidB+"/audit-events/export"
	for name, c := range map[string]struct {
		path, auth string
		status     int
		code       string
	}{
		"administrator of another tenant": {pathB, adminToken, 403, "forbidden"},
		"plain user":                      {pathA, userToken, 403, "forbidden"},
		"no token":                        {pathA, "", 401, "unauthenticated"},
	} {
		r := h.do("GET", c.path, c.auth, nil)
		if r.Status != c.status || r.code() != c.code || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") ||
			r.Header.Get("Next-Cursor") != "" || r.Body.Meta.RequestID == "" {
			t.Fatalf("%s: got %d %q, want %d %q in the envelope\nbody: %s", name, r.Status, r.code(), c.status, c.code, r.Raw)
		}
	}

	own := exportLines(t, h.do("GET", pathA, adminToken, nil))
	foreign := map[string]bool{}
	for _, l := range exportLines(t, h.do("GET", pathB, adminKey, nil)) {
		foreign[l.ID] = true
	}
	var listed []struct{ ID string }
	list := h.expect(h.do("GET", "/api/v1/tenants/"+tidB+"/audit-events?limit=100", adminKey, nil), 200, "")
	if err := json.Unmarshal(list.Body.Data, &listed); err != nil || len(listed) == 0 {
		t.Fatalf("list of the other tenant: %v %s", err, list.Raw)
	}
	for _, e := range listed {
		if !foreign[e.ID] {
			t.Fatalf("root's export of the other tenant lacks %s", e.ID)
		}
	}
	if len(own) == 0 {
		t.Fatal("the administrator's export is empty")
	}
	for _, l := range own {
		if foreign[l.ID] || l.TenantID != tidA {
			t.Fatalf("the export holds an event of another tenant: %+v", l)
		}
	}
}

func TestAuditExportErrorsUseTheEnvelope(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	for query, field := range map[string]string{
		"limit=5000":     "limit",
		"limit=0":        "limit",
		"limit=ten":      "limit",
		"from=yesterday": "from",
		"to=tomorrow":    "to",
		"from=":          "from",
		"to=":            "to",
		"cursor=garbage": "cursor",
		"cursor=":        "cursor",
		"from=2030-01-02T00:00:00Z&to=2030-01-01T00:00:00Z": "to",
	} {
		r := h.expect(h.do("GET", "/api/v1/tenants/"+tid+"/audit-events/export?"+query, adminKey, nil), 400, "validation_failed")
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || r.Body.Error.Details[field] == "" {
			t.Fatalf("%s: %q %s", query, r.Header.Get("Content-Type"), r.Raw)
		}
	}
}

// The page is complete before it is written, so its length is declared: a body
// cut on the way is then an error to every client, not a shorter page.
func TestAuditExportDeclaresItsLength(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	for _, email := range []string{"ada@example.com", "bob@example.com", "cy@example.com", "dee@example.com"} {
		h.user(client, email)
	}
	h.env.Clock.Advance(time.Minute)

	r := h.do("GET", "/api/v1/tenants/"+tid+"/audit-events/export", adminKey, nil)
	exportLines(t, r)
	if len(r.Raw) <= 2048 {
		t.Fatalf("a page of %d bytes is too small to show this", len(r.Raw))
	}
	if got := r.Header.Get("Content-Length"); got != strconv.Itoa(len(r.Raw)) {
		t.Fatalf("Content-Length %q, the body has %d bytes", got, len(r.Raw))
	}
}
