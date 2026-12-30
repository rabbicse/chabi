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

// StoredIDs returns every ID the memory cache keeps, in its map and in its
// list, as the same strings.
func (m *Memory) StoredIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for key := range m.entries {
		ids = append(ids, key.id)
	}
	for el := m.byExpiry.Front(); el != nil; el = el.Next() {
		ids = append(ids, el.Value.(*memoryEntry).key.id)
	}
	return ids
}

// RecordBytes is the size of the encoded records alone.
func (m *Memory) RecordBytes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for el := m.byExpiry.Front(); el != nil; el = el.Next() {
		n += len(el.Value.(*memoryEntry).raw)
	}
	return n
}

// Len returns how many entries the memory cache holds.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
