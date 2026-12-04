package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// TestConditionalAndIdempotentRequests runs conditional updates and
// idempotent creates over REST against a real server on SQLite: the tags a
// create, a read and an update give agree, a stale If-Match is refused and
// changes nothing, If-None-Match gives 304, and a repeated create with the
// same Idempotency-Key returns the first resource.
func TestConditionalAndIdempotentRequests(t *testing.T) {
	p := startProcess(t, nil)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()

	type reply struct {
		status int
		header http.Header
		raw    []byte
		data   map[string]any
		code   string
	}
	call := func(step, method, path string, body any, hdr ...string) reply {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, p.HTTPURL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+p.AdminKey)
		if rd != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var env struct {
			Data  map[string]any
			Error struct{ Code string }
		}
		_ = json.Unmarshal(raw, &env)
		return reply{res.StatusCode, res.Header, raw, env.Data, env.Error.Code}
	}
	want := func(step string, r reply, status int, code string) reply {
		t.Helper()
		if r.status != status || r.code != code {
			t.Fatalf("%s: got %d %q, want %d %q", step, r.status, r.code, status, code)
		}
		return r
	}

	// Idempotent create: the replay is the same tenant, marked as replayed.
	body := map[string]any{"slug": "e2e-etag", "name": "E2E"}
	first := want("create tenant", call("create tenant", "POST", "/api/v1/tenants", body, "Idempotency-Key", "tenant-1"), 201, "")
	again := want("replay", call("replay", "POST", "/api/v1/tenants", body, "Idempotency-Key", "tenant-1"), 201, "")
	if again.data["id"] != first.data["id"] || again.header.Get("Idempotent-Replayed") != "true" || first.header.Get("Idempotent-Replayed") != "" {
		t.Fatalf("replay: id %v (first %v), Idempotent-Replayed %q", again.data["id"], first.data["id"], again.header.Get("Idempotent-Replayed"))
	}
	want("same key, other body", call("reuse", "POST", "/api/v1/tenants", map[string]any{"slug": "e2e-other", "name": "E2E"},
		"Idempotency-Key", "tenant-1"), 422, "idempotency_key_reused")
	tenant := "/api/v1/tenants/" + first.data["id"].(string)

	// The tags of the create, a read and the replay agree.
	tag := first.header.Get("ETag")
	read := want("read", call("read", "GET", tenant, nil), 200, "")
	if tag == "" || read.header.Get("ETag") != tag || again.header.Get("ETag") != tag {
		t.Fatalf("tags: create %q, read %q, replay %q", tag, read.header.Get("ETag"), again.header.Get("ETag"))
	}
	nm := want("not modified", call("not modified", "GET", tenant, nil, "If-None-Match", tag), 304, "")
	if len(nm.raw) != 0 || nm.header.Get("ETag") != tag {
		t.Fatalf("304: ETag %q, body %q", nm.header.Get("ETag"), nm.raw)
	}

	// A conditional update with the current tag wins; the old tag is stale.
	upd := want("update", call("update", "PATCH", tenant, map[string]any{"name": "E2E one"}, "If-Match", tag), 200, "")
	newTag := upd.header.Get("ETag")
	if newTag == "" || newTag == tag {
		t.Fatalf("update gave ETag %q (was %q)", newTag, tag)
	}
	want("stale update", call("stale", "PATCH", tenant, map[string]any{"name": "E2E two"}, "If-Match", tag), 412, "precondition_failed")
	want("weak tag", call("weak", "PATCH", tenant, map[string]any{"name": "E2E two"}, "If-Match", "W/"+newTag), 412, "precondition_failed")
	if r := want("read after", call("read after", "GET", tenant, nil), 200, ""); r.data["name"] != "E2E one" || r.header.Get("ETag") != newTag {
		t.Fatalf("a refused update changed the tenant: %s", r.raw)
	}
	want("read with old tag", call("old tag", "GET", tenant, nil, "If-None-Match", tag), 200, "")

	// Routes without preconditions refuse them instead of ignoring them.
	want("unsupported", call("unsupported", "GET", "/api/v1/tenants", nil, "If-None-Match", "*"), 400, "precondition_not_supported")
	want("unsupported key", call("unsupported key", "PATCH", tenant, map[string]any{"name": "x"}, "Idempotency-Key", "k"), 400, "validation_failed")
}
