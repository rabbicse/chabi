package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// The notes exist to show authorization, not storage (CONTRACT.md section 7):
// they live in memory, per process, and start empty. /bff and /api share them.

type note struct {
	ID        string
	Text      string
	AuthorSub string // who may delete it; never shown
	Author    string // the author's email, shown
	CreatedAt time.Time
}

type noteStore struct {
	now   func() time.Time
	mu    sync.Mutex
	notes []note // oldest first
}

func newNoteStore(now func() time.Time) *noteStore { return &noteStore{now: now} }

func newNoteID() string {
	b := make([]byte, 8)
	rand.Read(b) // never fails (crypto/rand panics instead)
	return hex.EncodeToString(b)
}

func (s *noteStore) add(text string, author claims) note {
	n := note{ID: newNoteID(), Text: text, AuthorSub: author.Sub, Author: author.Email, CreatedAt: s.now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notes = append(s.notes, n)
	return n
}

func (s *noteStore) list() []note {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.notes)
	slices.Reverse(out) // newest first
	return out
}

func (s *noteStore) get(id string) (note, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.notes, func(n note) bool { return n.ID == id })
	if i < 0 {
		return note{}, false
	}
	return s.notes[i], true
}

func (s *noteStore) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notes = slices.DeleteFunc(s.notes, func(n note) bool { return n.ID == id })
}

// canDelete is the one ownership rule: notes:write, and the author (by sub,
// not by email) or an editor.
func canDelete(viewer claims, n note) bool {
	return viewer.hasPermission("notes:write") && (n.AuthorSub == viewer.Sub || viewer.hasRole("editor"))
}

// noteView is a note as a viewer sees it. (Structs, not maps, keep the
// members in the contract's order.)
type noteView struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	Author    string `json:"author"`
	CreatedAt string `json:"created_at"`
	CanDelete bool   `json:"can_delete"`
}

func noteJSON(viewer claims, n note) noteView {
	return noteView{ID: n.ID, Text: n.Text, Author: n.Author, CreatedAt: rfc3339(n.CreatedAt), CanDelete: canDelete(viewer, n)}
}

// rfc3339 is every time the backend returns: UTC, whole seconds, Z.
func rfc3339(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

const textRule = "must be 1 to 500 characters without control characters"

// validText is CONTRACT.md section 7.2. The text is stored exactly as sent:
// escaping is the frontend's job.
func validText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, visible := 0, false
	for _, r := range s {
		n++
		switch {
		case r == '\n':
		case r < 0x20, r == 0x7f:
			return false
		case r == utf8.RuneError: // U+FFFD, which some decoders make of an unpaired surrogate
			return false
		case r != ' ':
			visible = true
		}
	}
	return n >= 1 && n <= 500 && visible
}

// The four note operations, used by /bff (claims from the session) and /api
// (claims from the bearer token).

func (a *app) listNotes(w http.ResponseWriter, _ *http.Request, c claims) {
	if !c.hasPermission("notes:read") {
		writeError(w, http.StatusForbidden, "forbidden", "you need the notes:read permission")
		return
	}
	items := []noteView{}
	for _, n := range a.notes.list() {
		items = append(items, noteJSON(c, n))
	}
	writeJSON(w, http.StatusOK, struct {
		Items []noteView `json:"items"`
	}{items})
}

func (a *app) addNote(w http.ResponseWriter, r *http.Request, c claims) {
	if !c.hasPermission("notes:write") {
		writeError(w, http.StatusForbidden, "forbidden", "you need the notes:write permission")
		return
	}
	in, ok := readBody(w, r, "text")
	if !ok {
		return
	}
	if !validText(in["text"]) {
		writeValidation(w, map[string]string{"text": textRule})
		return
	}
	writeJSON(w, http.StatusCreated, noteJSON(c, a.notes.add(in["text"], c)))
}

func (a *app) deleteNote(w http.ResponseWriter, r *http.Request, c claims) {
	if !c.hasPermission("notes:write") {
		writeError(w, http.StatusForbidden, "forbidden", "you need the notes:write permission")
		return
	}
	n, ok := a.notes.get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no such note")
		return
	}
	if !canDelete(c, n) {
		writeError(w, http.StatusForbidden, "forbidden", "only the author or an editor can delete this note")
		return
	}
	a.notes.remove(n.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) reports(w http.ResponseWriter, _ *http.Request, c claims) {
	if !c.hasRole("editor") {
		writeError(w, http.StatusForbidden, "forbidden", "reports are for editors")
		return
	}
	notes := a.notes.list()
	counts := map[string]int{}
	for _, n := range notes {
		counts[n.Author]++
	}
	type author struct {
		Email string `json:"email"`
		Count int    `json:"count"`
	}
	authors := []author{}
	for email, count := range counts {
		authors = append(authors, author{email, count})
	}
	slices.SortFunc(authors, func(x, y author) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(x.Email, y.Email))
	})
	writeJSON(w, http.StatusOK, struct {
		Notes   int      `json:"notes"`
		Authors []author `json:"authors"`
	}{len(notes), authors})
}
