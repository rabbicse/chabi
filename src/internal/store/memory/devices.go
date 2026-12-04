package memory

import (
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func cloneDevice(d *domain.Device) *domain.Device {
	c := *d
	c.TrustedUntil = timePtr(d.TrustedUntil)
	return &c
}

func (s *Store) deviceLocked(tenantID, userID, id string) (*domain.Device, error) {
	d, ok := s.devices[id]
	if !ok || d.TenantID != tenantID || d.UserID != userID {
		return nil, domain.ErrNotFound
	}
	return d, nil
}

func (s *Store) CreateDevice(_ context.Context, d *domain.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(d.TenantID, d.UserID); err != nil {
		return err
	}
	if _, ok := s.devices[d.ID]; ok {
		return domain.ErrConflict
	}
	for _, x := range s.devices {
		if x.TokenHash == d.TokenHash {
			return domain.ErrConflict
		}
	}
	s.devices[d.ID] = cloneDevice(d)
	return nil
}

func (s *Store) GetDevice(_ context.Context, tenantID, userID, id string) (*domain.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deviceLocked(tenantID, userID, id)
	if err != nil {
		return nil, err
	}
	return cloneDevice(d), nil
}

func (s *Store) GetDeviceByHash(_ context.Context, tokenHash string) (*domain.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.TokenHash == tokenHash {
			return cloneDevice(d), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) ListDevices(_ context.Context, tenantID, userID string, p store.Page) ([]*domain.Device, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Device
	for _, d := range s.devices {
		if d.TenantID == tenantID && d.UserID == userID {
			all = append(all, cloneDevice(d))
		}
	}
	out, total := page(all, p, func(d *domain.Device) time.Time { return d.CreatedAt }, func(d *domain.Device) string { return d.ID })
	return out, total, nil
}

func (s *Store) RenameDevice(_ context.Context, tenantID, userID, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deviceLocked(tenantID, userID, id)
	if err != nil {
		return err
	}
	d.Name = name
	return nil
}

func (s *Store) TouchDevice(_ context.Context, tenantID, userID, id string, seen time.Time, ip, userAgent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deviceLocked(tenantID, userID, id)
	if err != nil {
		return err
	}
	if seen.After(d.LastSeenAt) {
		d.LastSeenAt, d.LastIP, d.UserAgent = seen, ip, userAgent
	}
	return nil
}

func (s *Store) SetDeviceTrust(_ context.Context, tenantID, userID, id string, until time.Time, stamp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deviceLocked(tenantID, userID, id)
	if err != nil {
		return err
	}
	d.TrustedUntil, d.TrustStamp = &until, stamp
	return nil
}

func (s *Store) ClearDeviceTrust(_ context.Context, tenantID, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, d := range s.devices {
		if d.TenantID == tenantID && d.UserID == userID && d.TrustedUntil != nil {
			d.TrustedUntil, d.TrustStamp = nil, ""
			n++
		}
	}
	return n, nil
}

func (s *Store) DeleteDevice(_ context.Context, tenantID, userID, id string, at time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.deviceLocked(tenantID, userID, id)
	if err != nil {
		return 0, err
	}
	delete(s.devices, id)
	n := 0
	for _, x := range s.sessions {
		if x.DeviceID == id && x.TenantID == tenantID && x.UserID == userID && x.RevokedAt == nil {
			t := at
			x.RevokedAt = &t
			n++
		}
	}
	return n, nil
}
