package cachetest

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"time"
)

type entry struct {
	data    []byte
	expires time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Memory is a cache.Backend in this process, for tests only: instances of
// Chabi cannot share it, and it never removes unused keys.
type Memory struct {
	mu      sync.Mutex
	values  map[string]entry
	fences  map[string]entry
	buckets map[string]*bucket
}

func NewMemory() *Memory {
	return &Memory{values: map[string]entry{}, fences: map[string]entry{}, buckets: map[string]*bucket{}}
}

func get(m map[string]entry, key string) []byte {
	if e, ok := m[key]; ok && time.Now().Before(e.expires) {
		return e.data
	}
	return nil
}

func set(m map[string]entry, key string, data []byte, ttl time.Duration) {
	m[key] = entry{bytes.Clone(data), time.Now().Add(ttl)}
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close() error               { return nil }

func (m *Memory) Read(_ context.Context, key string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(get(m.values, key)), string(get(m.fences, key)), nil
}

func (m *Memory) Fill(_ context.Context, key, fence string, value []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if string(get(m.fences, key)) == fence && !strings.HasPrefix(fence, "w:") {
		set(m.values, key, value, ttl)
	}
	return nil
}

func (m *Memory) BeginWrite(_ context.Context, key, token string, hold time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, key)
	set(m.fences, key, []byte("w:"+token), hold)
	return nil
}

func (m *Memory) EndWrite(_ context.Context, key, token string, value []byte, ttl, hold time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, key)
	if string(get(m.fences, key)) != "w:"+token {
		set(m.fences, key, []byte("w:overlap:"+token), hold)
		return nil
	}
	set(m.fences, key, []byte("d:"+token), hold)
	if value != nil {
		set(m.values, key, value, ttl)
	}
	return nil
}

func (m *Memory) Take(_ context.Context, key string, perSecond float64, burst int) (bool, time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	b, ok := m.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(burst), last: now}
		m.buckets[key] = b
	}
	b.tokens = min(float64(burst), b.tokens+now.Sub(b.last).Seconds()*perSecond)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0, nil
	}
	return false, time.Duration((1 - b.tokens) / perSecond * float64(time.Second)), nil
}
