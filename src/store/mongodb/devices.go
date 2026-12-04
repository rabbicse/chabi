package mongostore

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// A device is a child of its user, and the parent of the sessions opened on
// it (see parent). Deleting a device closes it, revokes its sessions and then
// removes it. Its sessions are revoked rather than deleted, as at any other
// sign-out.

func toDevice(d *deviceDoc) *domain.Device { return (*domain.Device)(d) }

// ownedDevice matches a device of one user that is not being deleted.
func ownedDevice(tenantID, userID, id string) bson.D {
	return bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID), eq("closed", nil)}
}

func (s *Store) deviceParent(tenantID, userID, id string) parent {
	return parent{s.devices, bson.D{eq("_id", id), eq("tenant_id", tenantID), eq("user_id", userID)}}
}

func (s *Store) CreateDevice(ctx context.Context, d *domain.Device) error {
	return insertChild(ctx, s.devices, d.ID, (*deviceDoc)(d), parent{s.users, owned(d.TenantID, d.UserID)})
}

func (s *Store) GetDevice(ctx context.Context, tenantID, userID, id string) (*domain.Device, error) {
	d, err := findOne[deviceDoc](ctx, s.devices, ownedDevice(tenantID, userID, id))
	return toDevice(d), err
}

func (s *Store) GetDeviceByHash(ctx context.Context, tokenHash string) (*domain.Device, error) {
	d, err := findOne[deviceDoc](ctx, s.devices, bson.D{eq("token_hash", tokenHash), eq("closed", nil)})
	return toDevice(d), err
}

func (s *Store) ListDevices(ctx context.Context, tenantID, userID string, p store.Page) ([]*domain.Device, int, error) {
	return list(ctx, s.devices, bson.D{eq("tenant_id", tenantID), eq("user_id", userID), eq("closed", nil)}, p, toDevice)
}

func (s *Store) RenameDevice(ctx context.Context, tenantID, userID, id, name string) error {
	return update(ctx, s.devices, ownedDevice(tenantID, userID, id), set(eq("name", name)))
}

func (s *Store) TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, userAgent string) error {
	err := update(ctx, s.devices, append(ownedDevice(tenantID, userID, id), eq("last_seen_at", bson.D{eq("$lt", seen)})),
		set(eq("last_seen_at", seen), eq("last_ip", ip), eq("user_agent", userAgent)))
	if errors.Is(err, domain.ErrNotFound) {
		return exists(ctx, s.devices, ownedDevice(tenantID, userID, id)) // nil if it was seen later already
	}
	return err
}

func (s *Store) SetDeviceTrust(ctx context.Context, tenantID, userID, id string, until time.Time, stamp string) error {
	return update(ctx, s.devices, ownedDevice(tenantID, userID, id), set(eq("trusted_until", until), eq("trust_stamp", stamp)))
}

func (s *Store) ClearDeviceTrust(ctx context.Context, tenantID, userID string) (int, error) {
	_, n, err := updateEach(ctx, s.devices, bson.D{eq("tenant_id", tenantID), eq("user_id", userID),
		eq("trusted_until", bson.D{eq("$ne", nil)})}, set(eq("trusted_until", nil), eq("trust_stamp", "")))
	return n, err
}

// DeleteDevice also revokes the sessions when the device is already gone, so
// that calling it again finishes a delete that stopped partway.
func (s *Store) DeleteDevice(ctx context.Context, tenantID, userID, id string, at time.Time) (int, error) {
	p := s.deviceParent(tenantID, userID, id)
	found, err := closeRecords(ctx, p.c, p.filter)
	if err != nil {
		return 0, err
	}
	// Now that the device is closed, no session can be added to it.
	_, n, err := updateEach(ctx, s.sessions, bson.D{eq("tenant_id", tenantID), eq("user_id", userID), eq("device_id", id),
		eq("revoked_at", nil)}, set(eq("revoked_at", at)))
	if err != nil {
		return n, err
	}
	if len(found) == 0 {
		if n == 0 {
			return 0, domain.ErrNotFound
		}
		return n, nil
	}
	if _, err := s.devices.DeleteOne(ctx, p.filter); err != nil {
		return n, mapErr(err)
	}
	return n, nil
}
