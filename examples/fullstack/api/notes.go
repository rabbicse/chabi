package main

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sync"
	"time"
)

// note is stored in memory: the example is about authorization, not storage.
type note struct {
	ID        string    `json:"id"`
	Text      string    `json:"text"`
	AuthorID  string    `json:"author_id"`
	Author    string    `json:"author"`
	CreatedAt time.Time `json:"created_at"`
}

type noteStore struct {
	mu    sync.Mutex
	notes []note
}

func newNoteStore() *noteStore {
	return &noteStore{notes: []note{{ID: newID(), Text: "Welcome! Editors can delete any note; writers only their own.",
		AuthorID: "system", Author: "system", CreatedAt: time.Now().UTC()}}}
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *noteStore) list() []note {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.notes)
	slices.Reverse(out) // newest first
	return out
}

func (s *noteStore) add(text, authorID, author string) note {
	n := note{ID: newID(), Text: text, AuthorID: authorID, Author: author, CreatedAt: time.Now().UTC()}
	s.mu.Lock()
	s.notes = append(s.notes, n)
	s.mu.Unlock()
	return n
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
	s.notes = slices.DeleteFunc(s.notes, func(n note) bool { return n.ID == id })
	s.mu.Unlock()
}

func (s *noteStore) report() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	authors := map[string]int{}
	for _, n := range s.notes {
		authors[n.Author]++
	}
	return map[string]any{"total_notes": len(s.notes), "notes_by_author": authors}
}
