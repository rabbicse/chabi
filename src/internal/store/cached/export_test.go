package cached

// MaxBytes is the memory cache's byte budget.
func (m *Memory) MaxBytes() int { return m.maxBytes }

// SetMaxBytes replaces the byte budget, which has no option of its own.
func (m *Memory) SetMaxBytes(n int) { m.maxBytes = n }

// Bytes returns the size of the records the memory cache holds.
func (m *Memory) Bytes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bytes
}

// Len returns how many entries the memory cache holds.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
