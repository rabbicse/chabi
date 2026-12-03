package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// A session's device_id is not a foreign key (see migration 0009). Instead,
// the order of the steps keeps a session from outliving its device, as for
// MongoDB:
//
//   - Creating a session on a device: insert it, then check that the device
//     exists. If it does not, delete the session and fail.
//   - Deleting a device: delete it, then revoke its sessions.
//
// Each step is its own statement, committed before the next starts. If the
// check runs before the device is deleted, the session was committed before
// that too, so the revoke that follows finds it. Otherwise the check fails.

const deviceCols = "id, tenant_id, user_id, name, token_hash, created_at, last_seen_at, last_ip, user_agent, trusted_until, trust_stamp"

func scanDevice(r scanner) (*domain.Device, error) {
	var d domain.Device
	var c, l int64
	var trusted sql.NullInt64
	if err := r.Scan(&d.ID, &d.TenantID, &d.UserID, &d.Name, &d.TokenHash, &c, &l, &d.LastIP, &d.UserAgent,
		&trusted, &d.TrustStamp); err != nil {
		return nil, mapErr(err)
	}
	d.CreatedAt, d.LastSeenAt, d.TrustedUntil = fromMs(c), fromMs(l), fromNullMs(trusted)
	return &d, nil
}

func (s *Store) deviceExists(ctx context.Context, tenantID, userID, id string) error {
	var one int
	err := s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM devices WHERE id = ? AND tenant_id = ? AND user_id = ?"),
		id, tenantID, userID).Scan(&one)
	return mapErr(err)
}

// checkSessionDevice is the check after a session was inserted on a device.
func (s *Store) checkSessionDevice(ctx context.Context, x *domain.Session) error {
	err := s.deviceExists(ctx, x.TenantID, x.UserID, x.DeviceID)
	if err == nil {
		return nil
	}
	// Undo it even if the request was cancelled.
	undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, derr := s.exec(undo, "DELETE FROM sessions WHERE id = ?", x.ID); derr != nil {
		return derr // not err, which could hide that the session is still there
	}
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrNotFound
	}
	return err
}

func (s *Store) CreateDevice(ctx context.Context, d *domain.Device) error {
	// The foreign keys refer to the user and the tenant separately, so check
	// that the user is in the tenant.
	var one int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM users WHERE id = ? AND tenant_id = ?"), d.UserID, d.TenantID).Scan(&one); err != nil {
		return mapErr(err)
	}
	_, err := s.exec(ctx, "INSERT INTO devices ("+deviceCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		d.ID, d.TenantID, d.UserID, d.Name, d.TokenHash, ms(d.CreatedAt), ms(d.LastSeenAt), d.LastIP, d.UserAgent,
		nullMs(d.TrustedUntil), d.TrustStamp)
	return err
}

func (s *Store) GetDevice(ctx context.Context, tenantID, userID, id string) (*domain.Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx, s.q("SELECT "+deviceCols+" FROM devices WHERE id = ? AND tenant_id = ? AND user_id = ?"),
		id, tenantID, userID))
}

func (s *Store) GetDeviceByHash(ctx context.Context, tokenHash string) (*domain.Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx, s.q("SELECT "+deviceCols+" FROM devices WHERE token_hash = ?"), tokenHash))
}

func (s *Store) ListDevices(ctx context.Context, tenantID, userID string, p store.Page) ([]*domain.Device, int, error) {
	return list(ctx, s, deviceCols, "devices", "tenant_id = ? AND user_id = ?", []any{tenantID, userID}, p, scanDevice)
}

func (s *Store) RenameDevice(ctx context.Context, tenantID, userID, id, name string) error {
	return s.execOne(ctx, "UPDATE devices SET name = ? WHERE id = ? AND tenant_id = ? AND user_id = ?", name, id, tenantID, userID)
}

func (s *Store) TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, userAgent string) error {
	n, err := s.exec(ctx, `UPDATE devices SET last_seen_at = ?, last_ip = ?, user_agent = ?
		WHERE id = ? AND tenant_id = ? AND user_id = ? AND last_seen_at < ?`, ms(seen), ip, userAgent, id, tenantID, userID, ms(seen))
	if err != nil || n > 0 {
		return err
	}
	return s.deviceExists(ctx, tenantID, userID, id) // nil if it was seen later already
}

func (s *Store) SetDeviceTrust(ctx context.Context, tenantID, userID, id string, until time.Time, stamp string) error {
	return s.execOne(ctx, "UPDATE devices SET trusted_until = ?, trust_stamp = ? WHERE id = ? AND tenant_id = ? AND user_id = ?",
		ms(until), stamp, id, tenantID, userID)
}

func (s *Store) ClearDeviceTrust(ctx context.Context, tenantID, userID string) (int, error) {
	n, err := s.exec(ctx, `UPDATE devices SET trusted_until = NULL, trust_stamp = ''
		WHERE tenant_id = ? AND user_id = ? AND trusted_until IS NOT NULL`, tenantID, userID)
	return int(n), err
}

// DeleteDevice also revokes the sessions when the device is already gone, so
// that calling it again finishes a delete that failed between its steps.
func (s *Store) DeleteDevice(ctx context.Context, tenantID, userID, id string, at time.Time) (int, error) {
	deleted, err := s.exec(ctx, "DELETE FROM devices WHERE id = ? AND tenant_id = ? AND user_id = ?", id, tenantID, userID)
	if err != nil {
		return 0, err
	}
	n, err := s.exec(ctx, `UPDATE sessions SET revoked_at = ?
		WHERE device_id = ? AND tenant_id = ? AND user_id = ? AND revoked_at IS NULL`, ms(at), id, tenantID, userID)
	if err == nil && deleted == 0 && n == 0 {
		err = domain.ErrNotFound
	}
	return int(n), err
}
