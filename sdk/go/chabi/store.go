package chabi

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
)

// TokenStore is where a session keeps its refresh token. The access token is held in memory
// only and never goes to a store.
//
// One that writes the token to a disk or a database must protect it: whoever has it is
// signed in as the user. An error must not quote the token. A store is used by several
// goroutines.
//
// The contexts have the values of the caller's but no end, because a token that is not saved
// is lost. Every call of the session waits for a store that hangs, SignOut too, so one that
// can hang (a database, a network) needs a time limit of its own.
type TokenStore interface {
	// Load gives the kept token, and an empty Secret when there is none.
	Load(ctx context.Context) (Secret, error)
	// Save keeps this token in place of the one before.
	Save(ctx context.Context, refreshToken Secret) error
	// Clear forgets the token. It is no error when there is none.
	Clear(ctx context.Context) error
}

// NewMemoryStore makes a store that keeps the token in memory: it is gone when the program
// ends. It can be used by several goroutines at once and does not look at the contexts.
func NewMemoryStore() TokenStore { return &memoryStore{} }

type memoryStore struct {
	mu   sync.Mutex
	kept Secret
}

func (m *memoryStore) Load(context.Context) (Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kept, nil
}

func (m *memoryStore) Save(_ context.Context, refreshToken Secret) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kept = refreshToken
	return nil
}

func (m *memoryStore) Clear(ctx context.Context) error { return m.Save(ctx, Secret{}) }

// Format implements fmt.Formatter. Without it, fmt would read the fields without the lock.
func (m *memoryStore) Format(s fmt.State, verb rune) { formatShown(s, verb, "MemoryStore", nil) }

// LogValue implements slog.LogValuer.
func (m *memoryStore) LogValue() slog.Value { return slog.StringValue("chabi.MemoryStore") }
