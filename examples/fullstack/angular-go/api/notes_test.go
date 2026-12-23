package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type person struct {
	name, sub, email string
	roles, perms     []string
}

var (
	reader = person{"reader", "user-rita", "rita@example.com", []string{"reader"}, []string{"notes:read"}}
	writer = person{"writer", "user-ada", "ada@example.com", []string{"writer"}, []string{"notes:read", "notes:write"}}
	writ2  = person{"writer2", "user-bob", "bob@example.com", []string{"writer"}, []string{"notes:read", "notes:write"}}
	editor = person{"editor", "user-eve", "eve@example.com", []string{"editor"}, []string{"notes:read", "notes:write"}}
	nobody = person{"no role", "user-nia", "nia@example.com", nil, nil}
)

func (h *harness) as(p person) string {
	return bearer(tokenFor(h.t, h.clock.Now(), func(c *TestClaims) {
		c.Subject, c.Email, c.Roles, c.Permissions = p.sub, p.email, p.roles, p.perms
	}))
}

type noteOut struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	Author    string `json:"author"`
	CreatedAt string `json:"created_at"`
	CanDelete bool   `json:"can_delete"`
}

func (h *harness) addNote(p person, text string) noteOut {
	h.t.Helper()
	w := h.do("POST", "/api/notes", `{"text":`+quote(text)+`}`, h.as(p))
	if w.Code != 201 {
		h.t.Fatalf("add note as %s: %d %s", p.name, w.Code, w.Body)
	}
	var n noteOut
	json.Unmarshal(w.Body.Bytes(), &n)
	return n
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestNoteRules(t *testing.T) {
	h := newHarness(t, nil)
	n := h.addNote(writer, "Hello")
	if len(n.ID) != 16 || strings.Trim(n.ID, "0123456789abcdef") != "" || n.Author != "ada@example.com" ||
		n.CreatedAt != h.clock.Now().UTC().Format(time.RFC3339) || !n.CanDelete {
		t.Errorf("note %+v", n)
	}
	h.clock.Add(time.Second)
	n2 := h.addNote(writ2, "Second")

	// Reading needs notes:read.
	if w := h.do("GET", "/api/notes", "", h.as(nobody)); w.Code != 403 || errorCode(t, w) != "forbidden" {
		t.Errorf("no role reads: %d", w.Code)
	}
	w := h.do("GET", "/api/notes", "", h.as(reader))
	var list struct{ Items []noteOut }
	json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list.Items) != 2 || list.Items[0].ID != n2.ID || list.Items[0].CanDelete || list.Items[1].CanDelete {
		t.Errorf("reader lists: %d %s", w.Code, w.Body)
	}
	// can_delete: the author, or an editor.
	w = h.do("GET", "/api/notes", "", h.as(writer))
	json.Unmarshal(w.Body.Bytes(), &list)
	if list.Items[0].CanDelete || !list.Items[1].CanDelete {
		t.Errorf("writer's can_delete: %s", w.Body)
	}
	w = h.do("GET", "/api/notes", "", h.as(editor))
	json.Unmarshal(w.Body.Bytes(), &list)
	if !list.Items[0].CanDelete || !list.Items[1].CanDelete {
		t.Errorf("editor's can_delete: %s", w.Body)
	}

	// Writing needs notes:write.
	if w := h.do("POST", "/api/notes", `{"text":"x"}`, h.as(reader)); w.Code != 403 || errorCode(t, w) != "forbidden" {
		t.Errorf("reader writes: %d", w.Code)
	}
	// Deleting: notes:write, then author or editor.
	if w := h.do("DELETE", "/api/notes/"+n.ID, "", h.as(reader)); w.Code != 403 {
		t.Errorf("reader deletes: %d", w.Code)
	}
	if w := h.do("DELETE", "/api/notes/"+n.ID, "", h.as(writ2)); w.Code != 403 || errorCode(t, w) != "forbidden" {
		t.Errorf("another writer deletes: %d", w.Code)
	}
	// The permission comes first: a reader learns nothing about which IDs exist.
	if w := h.do("DELETE", "/api/notes/0000000000000000", "", h.as(reader)); w.Code != 403 {
		t.Errorf("reader deletes an unknown note: %d, want 403", w.Code)
	}
	if w := h.do("DELETE", "/api/notes/0000000000000000", "", h.as(writer)); w.Code != 404 || errorCode(t, w) != "not_found" {
		t.Errorf("unknown note: %d", w.Code)
	}
	if w := h.do("DELETE", "/api/notes/"+n.ID, "", h.as(writer)); w.Code != 204 {
		t.Errorf("author deletes own: %d %s", w.Code, w.Body)
	}
	if w := h.do("DELETE", "/api/notes/"+n2.ID, "", h.as(editor)); w.Code != 204 {
		t.Errorf("editor deletes any: %d", w.Code)
	}
}

func TestNoteAuthorIsTheSubNotTheEmail(t *testing.T) {
	h := newHarness(t, nil)
	n := h.addNote(writer, "mine")
	impostor := writ2
	impostor.email = writer.email // same email, another account
	if w := h.do("DELETE", "/api/notes/"+n.ID, "", h.as(impostor)); w.Code != 403 {
		t.Errorf("same email, other sub deletes: %d", w.Code)
	}
}

// An author or editor who no longer has notes:write cannot delete.
func TestCanDeleteNeedsNotesWrite(t *testing.T) {
	h := newHarness(t, nil)
	n := h.addNote(writer, "mine")
	for _, p := range []person{
		{"former writer", writer.sub, writer.email, []string{"reader"}, []string{"notes:read"}},
		{"editor without write", "user-ed", "ed@example.com", []string{"editor"}, []string{"notes:read"}},
	} {
		w := h.do("GET", "/api/notes", "", h.as(p))
		var list struct{ Items []noteOut }
		json.Unmarshal(w.Body.Bytes(), &list)
		if len(list.Items) != 1 || list.Items[0].CanDelete {
			t.Errorf("%s: can_delete in %s", p.name, w.Body)
		}
		if w := h.do("DELETE", "/api/notes/"+n.ID, "", h.as(p)); w.Code != 403 {
			t.Errorf("%s deletes: %d", p.name, w.Code)
		}
	}
}

func TestReports(t *testing.T) {
	h := newHarness(t, nil)
	h.addNote(writer, "a")
	h.addNote(writ2, "b")
	h.addNote(writer, "c")
	h.addNote(editor, "d")
	if w := h.do("GET", "/api/reports", "", h.as(writer)); w.Code != 403 || errorCode(t, w) != "forbidden" {
		t.Errorf("writer reads reports: %d", w.Code)
	}
	w := h.do("GET", "/api/reports", "", h.as(editor))
	want := `{"notes":4,"authors":[{"email":"ada@example.com","count":2},{"email":"bob@example.com","count":1},{"email":"eve@example.com","count":1}]}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestNotesThroughTheBFFShareTheStore(t *testing.T) {
	h := newHarness(t, nil)
	n := h.addNote(writer, "via api")
	cookie := h.sessionCookie(h.freshSession()) // Ada, a writer
	w := h.do("GET", "/bff/notes", "", cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), n.ID) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = h.post("POST", "/bff/notes", `{"text":"via bff"}`, cookie)
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := h.post("DELETE", "/bff/notes/"+n.ID, "", cookie); w.Code != 204 {
		t.Errorf("delete via bff: %d", w.Code)
	}
	if w := h.do("GET", "/bff/reports", "", cookie); w.Code != 403 {
		t.Errorf("reports via bff as a writer: %d", w.Code)
	}
}

func TestNoteText(t *testing.T) {
	h := newHarness(t, nil)
	valid := []string{"a", " a ", "line\nline", strings.Repeat("é", 500), strings.Repeat("😀", 500), "<script>", "tab-free"}
	invalid := []string{"", " ", "\n \n", strings.Repeat("a", 501), strings.Repeat("😀", 501), "a\tb", "a\rb",
		"a\x00b", "a\x7fb", "a�b", `\ud800`}
	for _, s := range valid {
		w := h.do("POST", "/api/notes", `{"text":`+quote(s)+`}`, h.as(writer))
		var n noteOut
		json.Unmarshal(w.Body.Bytes(), &n)
		if w.Code != 201 || n.Text != s {
			t.Errorf("%.20q: %d, stored %.20q", s, w.Code, n.Text)
		}
	}
	for _, s := range invalid {
		body := `{"text":` + quote(s) + `}`
		if s == `\ud800` {
			body = `{"text":"a\ud800b"}` // an unpaired surrogate escape
		}
		w := h.do("POST", "/api/notes", body, h.as(writer))
		if w.Code != 400 || !strings.Contains(w.Body.String(),
			`"details":{"text":"must be 1 to 500 characters without control characters"}`) {
			t.Errorf("%.20q: %d %s", s, w.Code, w.Body)
		}
	}
	// Invalid UTF-8 bytes on the wire.
	if w := h.do("POST", "/api/notes", "{\"text\":\"a\xffb\"}", h.as(writer)); w.Code != 400 {
		t.Errorf("invalid UTF-8: %d", w.Code)
	}
	if w := h.do("POST", "/api/notes", `{"text":5}`, h.as(writer)); w.Code != 400 || errorCode(t, w) != "validation_failed" {
		t.Errorf("text not a string: %d", w.Code)
	}
}
