package service

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Known devices. They are off unless the application turns on TrackDevices,
// so that apps written before them sign in as they did. That is a setting of
// the application, not of the request: the person signing in cannot turn it
// off to avoid the new-device email.
//
// Chabi sets no cookies, so an app recognises its device by a
// device token: the sign-in that first sees the device returns it once, and
// the app sends it back as device_token with later sign-ins. Only its hash is
// stored. A token that is unknown, removed, or another user's counts as no
// token, and the sign-in makes a new device, so a token's answer never says
// whether it exists.
//
// The token does not change: an app that loses a response, or two tabs that
// sign in at once, would otherwise lose their device. On its own it opens
// nothing. It only lets the MFA step be skipped, with the password, while the
// device is remembered.
//
// A device is remembered when the user finishes the MFA step with
// remember_device and the tenant's mfa_remember_days is above 0. Its trust
// carries a stamp bound to the user's password hash and MFA record, so it ends
// when either changes, whichever way, as well as on the explicit clears.
//
// Device tokens must never be logged or audited.

const (
	// MaxDevicesPerUser is how many devices a user keeps. A new device past it
	// replaces the least recently seen one, preferring one with no active session.
	MaxDevicesPerUser = 50
	// MaxMFARememberDays is the highest mfa_remember_days a tenant can set.
	MaxMFARememberDays = 30
	// NewDeviceSubject is the subject of the email about a new device.
	NewDeviceSubject = "New sign-in to your account"

	// maxDeviceTokenBytes bounds the device_token a request may send: a longer
	// one is no token.
	maxDeviceTokenBytes = 512
	macDeviceTrust      = "device trust"
)

// DeviceGrant is the device a sign-in was opened on. Token is set only when
// the sign-in made the device: the app must keep it and send it as
// device_token from then on. It is never shown again.
type DeviceGrant struct {
	ID    string `json:"id"`
	Token string `json:"token,omitempty"`
}

// knownDevice returns the device that token names if it belongs to u, and nil
// for no token, an unknown one or another user's.
func (s *Service) knownDevice(ctx context.Context, u *domain.User, token string) (*domain.Device, error) {
	if token == "" || len(token) > maxDeviceTokenBytes {
		return nil, nil
	}
	d, err := s.store.GetDeviceByHash(ctx, security.HashToken(token))
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if d.TenantID != u.TenantID || d.UserID != u.ID {
		return nil, nil
	}
	return d, nil
}

// useDevice ties a sign-in that has passed every step to a device: the one
// m.DeviceToken names, or a new one. It returns m with the device for
// openSession. If the MFA step was just completed with remember_device, it
// remembers the device. For an application that does not track devices it
// does nothing: no device, no email, and a session on no device.
func (s *Service) useDevice(ctx context.Context, app *domain.Application, u *domain.User, m Meta) (Meta, *DeviceGrant, error) {
	if !app.TrackDevices {
		m.deviceID = ""
		return m, nil, nil
	}
	now := s.now()
	d, err := s.knownDevice(ctx, u, m.DeviceToken)
	if err != nil {
		return m, nil, err
	}
	grant := &DeviceGrant{}
	if d != nil {
		err := s.store.TouchDevice(ctx, u.TenantID, u.ID, d.ID, now, m.IP, truncate(m.UserAgent, 256))
		if errors.Is(err, domain.ErrNotFound) {
			d = nil // removed just now
		} else if err != nil {
			return m, nil, err
		}
	}
	if m.skippedOn != "" && (d == nil || d.ID != m.skippedOn) {
		// The device that let the sign-in skip MFA has gone since the trust
		// check, perhaps removed by the user as lost. A new device must not
		// inherit the skip.
		if err := s.mfaAfterAll(ctx, app, u, m.pendingFactor); err != nil {
			return m, nil, err
		}
		// MFA was turned off meanwhile, and no rule asks for it: nothing is
		// skipped, and the session must not record a skip.
		m.skippedOn = ""
		m.authMethods = []string{m.pendingFactor.authMethod()}
	}
	if d == nil {
		if d, grant.Token, err = s.newDevice(ctx, app, u, m); err != nil {
			return m, nil, err
		}
	}
	grant.ID = d.ID
	if m.mfaID != "" && m.RememberDevice {
		s.rememberDevice(ctx, u, d.ID, m)
	}
	m.deviceID = d.ID
	return m, grant, nil
}

// openOnDevice opens the session of a sign-in that has passed every step, on
// the device that useDevice picks. If that device is removed or evicted before
// the session is stored, the store refuses the session with ErrNotFound; if
// the device is indeed gone, the session is opened once more, on a new device.
// Nothing else is retried.
//
// A sign-in that skipped the MFA step on a remembered device is only ever
// opened on that device: if it has gone, useDevice asks for the MFA step
// instead. Only once the session is open is the skip audited and the sign-in
// recorded as the user's last.
func (s *Service) openOnDevice(ctx context.Context, app *domain.Application, u *domain.User, m Meta) (Meta, *domain.Session, *DeviceGrant, error) {
	m, device, err := s.useDevice(ctx, app, u, m)
	if err != nil {
		return m, nil, nil, err
	}
	sess, err := s.openSession(ctx, app, u, m)
	if errors.Is(err, domain.ErrNotFound) && m.deviceID != "" && s.deviceGone(ctx, u, m.deviceID) {
		m.DeviceToken, m.deviceID = "", ""
		if m, device, err = s.useDevice(ctx, app, u, m); err != nil {
			return m, nil, nil, err
		}
		sess, err = s.openSession(ctx, app, u, m)
	}
	if err != nil {
		return m, nil, nil, err
	}
	if m.loginPending {
		// Only after the password does this clear the count of wrong
		// passwords; after a social first step it records the time alone.
		if err := s.recordSignIn(ctx, u, m.pendingFactor, s.now()); err != nil {
			s.log.Warn("last sign-in not recorded", "user_id", u.ID, "error", err)
		}
	}
	if m.skippedOn != "" {
		s.audit(ctx, u.TenantID, "user.mfa.skipped", m, u.ID, map[string]string{"device_id": m.skippedOn, "client_id": app.ClientID})
	}
	return m, sess, device, nil
}

// deviceGone reports whether the user's device id no longer exists.
func (s *Service) deviceGone(ctx context.Context, u *domain.User, id string) bool {
	_, err := s.store.GetDevice(ctx, u.TenantID, u.ID, id)
	return errors.Is(err, domain.ErrNotFound)
}

// mfaAfterAll is the answer to a sign-in that may no longer skip the MFA
// step: the MFA challenge, as if the device had never been remembered. If
// the user's MFA was turned off meanwhile, it is the request to enrol when
// the tenant's MFA rule covers the user, and nil otherwise.
func (s *Service) mfaAfterAll(ctx context.Context, app *domain.Application, u *domain.User, f firstFactor) error {
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if rec == nil {
		covered, err := s.mfaRuleCovers(ctx, u)
		if err != nil {
			return err
		}
		if covered {
			return s.requireEnrollment(app, u, f)
		}
		return nil
	}
	return s.requireMFA(ctx, app, u, rec, f)
}

// newDevice stores a new device for u and returns it with its token. The
// user is told by email unless it is their only device.
func (s *Service) newDevice(ctx context.Context, app *domain.Application, u *domain.User, m Meta) (*domain.Device, string, error) {
	existing, total, err := s.store.ListDevices(ctx, u.TenantID, u.ID, store.Page{})
	if err != nil {
		return nil, "", err
	}
	if total >= MaxDevicesPerUser {
		if err := s.evictDevices(ctx, u, existing, total-MaxDevicesPerUser+1, m); err != nil {
			return nil, "", err
		}
	}
	now := s.now()
	token := security.NewToken("chd_")
	d := &domain.Device{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Name: DeviceName(m.UserAgent),
		CreatedAt: now, LastSeenAt: now, LastIP: m.IP, UserAgent: truncate(m.UserAgent, 256), TokenHash: security.HashToken(token)}
	if err := s.store.CreateDevice(ctx, d); err != nil {
		return nil, "", err
	}
	notify := total > 0
	if notify {
		s.notifyNewDevice(ctx, app, u, d)
	}
	s.audit(ctx, u.TenantID, "user.device.new", m, u.ID, map[string]string{"device_id": d.ID, "client_id": app.ClientID,
		"notified": strconv.FormatBool(notify)})
	return d, token, nil
}

// evictDevices removes n of the user's devices to make room: the least
// recently seen ones with no active session first, then the least recently
// seen ones. Removing a device revokes its sessions.
func (s *Service) evictDevices(ctx context.Context, u *domain.User, devices []*domain.Device, n int, m Meta) error {
	sessions, _, err := s.store.ListSessions(ctx, u.TenantID, store.SessionFilter{UserID: u.ID, ActiveOnly: true, Now: s.now()}, store.Page{})
	if err != nil {
		return err
	}
	busy := map[string]bool{}
	for _, x := range sessions {
		busy[x.DeviceID] = true
	}
	order := append([]*domain.Device{}, devices...)
	sort.SliceStable(order, func(i, j int) bool {
		if busy[order[i].ID] != busy[order[j].ID] {
			return !busy[order[i].ID]
		}
		if !order[i].LastSeenAt.Equal(order[j].LastSeenAt) {
			return order[i].LastSeenAt.Before(order[j].LastSeenAt)
		}
		return order[i].ID < order[j].ID
	})
	for _, d := range order[:min(n, len(order))] {
		revoked, err := s.store.DeleteDevice(ctx, u.TenantID, u.ID, d.ID, s.now())
		if errors.Is(err, domain.ErrNotFound) {
			continue // removed meanwhile
		}
		if err != nil {
			return err
		}
		s.audit(ctx, u.TenantID, "user.device.evicted", m, u.ID, map[string]string{"device_id": d.ID, "sessions_revoked": itoa(revoked)})
	}
	return nil
}

// notifyNewDevice tells the user about a sign-in from a new device. The email
// names the device only by its name, which comes from a fixed list, so it
// carries no text that the person signing in chose, other than their IP
// address.
func (s *Service) notifyNewDevice(ctx context.Context, app *domain.Application, u *domain.User, d *domain.Device) {
	body := "Your account was just signed in to from a device it had not used before.\n\n" +
		"Device: " + d.Name + "\n" +
		"IP address: " + d.LastIP + "\n" +
		"Time: " + d.CreatedAt.Format(time.RFC1123) + "\n" +
		"Application: " + app.Name + "\n\n" +
		"If this was you, you can ignore this email.\n" +
		"If it was not, remove the device from your account, change your password and contact support.\n"
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: NewDeviceSubject, Body: body})
}

// trustStamp binds a device's trust to the user's password hash and MFA
// record at the time it was granted.
func (s *Service) trustStamp(deviceID string, u *domain.User, mfaID string) string {
	return s.vault.MAC(macDeviceTrust, u.TenantID, u.ID, deviceID, u.PasswordHash, mfaID)
}

// rememberDevice lets the user skip the MFA step on the device for the
// tenant's mfa_remember_days. The caller has just completed the MFA step with
// the record m.mfaID. Failing to remember is logged: it only means the code is
// asked for next time.
func (s *Service) rememberDevice(ctx context.Context, u *domain.User, deviceID string, m Meta) {
	if s.vault == nil {
		return
	}
	t, err := s.store.GetTenant(ctx, u.TenantID)
	if err != nil {
		s.log.Warn("device not remembered", "user_id", u.ID, "error", err)
		return
	}
	if t.MFARememberDays <= 0 {
		return
	}
	until := s.now().Add(time.Duration(min(t.MFARememberDays, MaxMFARememberDays)) * 24 * time.Hour)
	if err := s.store.SetDeviceTrust(ctx, u.TenantID, u.ID, deviceID, until, s.trustStamp(deviceID, u, m.mfaID)); err != nil {
		s.log.Warn("device not remembered", "user_id", u.ID, "error", err)
		return
	}
	s.audit(ctx, u.TenantID, "user.device.remembered", m, u.ID, map[string]string{"device_id": deviceID,
		"trusted_until": until.Format(time.RFC3339)})
}

// trustedDevice returns the ID of the device m.DeviceToken names if the user,
// who has just proved their password, may skip the MFA step on it, and ""
// otherwise. Any doubt, an error included, means no.
func (s *Service) trustedDevice(ctx context.Context, app *domain.Application, u *domain.User, rec *domain.MFA, m Meta) string {
	if s.vault == nil || rec == nil || m.DeviceToken == "" || !app.TrackDevices {
		return ""
	}
	// A locked MFA clears trust, but in case that failed or raced a grant,
	// the lock itself also stops the skip.
	if rec.LockedUntil != nil && s.now().Before(*rec.LockedUntil) {
		return ""
	}
	d, err := s.knownDevice(ctx, u, m.DeviceToken)
	if err != nil {
		s.log.Warn("remembered device not checked", "user_id", u.ID, "error", err)
		return ""
	}
	if d == nil || d.TrustedUntil == nil || !s.now().Before(*d.TrustedUntil) || d.TrustStamp == "" {
		return ""
	}
	// Read from the database, not a cache: turning the option off must apply at once.
	t, err := s.store.GetTenant(ctx, u.TenantID)
	if err != nil || t.MFARememberDays <= 0 {
		return ""
	}
	if !security.ConstantTimeEqual(d.TrustStamp, s.trustStamp(d.ID, u, rec.ID)) {
		return ""
	}
	return d.ID
}

// forgetDevices ends the trust of every device of the user. It runs after the
// change that calls for it has happened, so a failure is logged rather than
// undoing that change; the trust stamp ends trust on password and MFA changes
// anyway.
func (s *Service) forgetDevices(ctx context.Context, tenantID, userID, reason string, m Meta) {
	n, err := s.store.ClearDeviceTrust(context.WithoutCancel(ctx), tenantID, userID)
	if err != nil {
		s.log.Error("remembered devices not forgotten", "user_id", userID, "reason", reason, "error", err)
		return
	}
	if n > 0 {
		s.audit(ctx, tenantID, "user.devices.forgotten", m, userID, map[string]string{"reason": reason, "devices": itoa(n)})
	}
}

// touchSessionDevice records a refresh as a use of the session's device, unless
// the application no longer tracks devices.
func (s *Service) touchSessionDevice(ctx context.Context, app *domain.Application, sess *domain.Session, m Meta) {
	if sess.DeviceID == "" || !app.TrackDevices {
		return
	}
	err := s.store.TouchDevice(ctx, sess.TenantID, sess.UserID, sess.DeviceID, s.now(), m.IP, truncate(m.UserAgent, 256))
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		s.log.Warn("device use not recorded", "session_id", sess.ID, "error", err)
	}
}

// DeviceName names a device from its user agent, using only words from a
// fixed list, such as "Firefox on Windows". It does not try to be exact.
func DeviceName(userAgent string) string {
	pick := func(list [][2]string) string {
		for _, x := range list {
			if strings.Contains(userAgent, x[0]) {
				return x[1]
			}
		}
		return ""
	}
	// Order matters: Edge and Opera say Chrome, Chrome says Safari, Android
	// says Linux, and iPhones say Mac OS X.
	browser := pick([][2]string{{"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"},
		{"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}})
	system := pick([][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"},
		{"CrOS", "ChromeOS"}, {"Mac OS X", "macOS"}, {"Macintosh", "macOS"}, {"Linux", "Linux"}})
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "":
		return browser
	case system != "":
		return system
	}
	return "Unknown device"
}

func validateDeviceName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	switch {
	case name == "":
		return "", domain.Invalid("name", "is required")
	case !utf8.ValidString(name):
		return "", domain.Invalid("name", "must be valid UTF-8")
	case utf8.RuneCountInString(name) > domain.MaxDeviceNameLength:
		return "", domain.Invalid("name", "must be at most "+itoa(domain.MaxDeviceNameLength)+" characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", domain.Invalid("name", "must not contain control characters")
		}
	}
	return name, nil
}

// ---- managing devices ----

// ListDevices lists a user's devices. Check who is asking first.
func (s *Service) ListDevices(ctx context.Context, tenantID, userID string, req PageRequest) ([]*domain.Device, PageInfo, error) {
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return nil, PageInfo{}, err
	}
	return listPage(req, listScope("devices", tenantID, userID), func(d *domain.Device) store.Cursor { return store.Cursor{CreatedAt: d.CreatedAt, ID: d.ID} },
		func(p store.Page) ([]*domain.Device, int, error) {
			return s.store.ListDevices(ctx, tenantID, userID, p)
		})
}

// RenameDevice renames one of the caller's devices.
func (s *Service) RenameDevice(ctx context.Context, p *Principal, id, name string, m Meta) (*domain.Device, error) {
	name, err := validateDeviceName(name)
	if err != nil {
		return nil, err
	}
	if err := s.store.RenameDevice(ctx, p.TenantID, p.UserID, id, name); err != nil {
		return nil, err
	}
	s.audit(ctx, p.TenantID, "user.device.renamed", m, p.UserID, map[string]string{"device_id": id})
	return s.store.GetDevice(ctx, p.TenantID, p.UserID, id)
}

// RemoveDevice removes a device of the user and revokes all of its sessions.
// It is how users remove their own devices and administrators anyone's in
// their tenant: check who is asking first.
func (s *Service) RemoveDevice(ctx context.Context, tenantID, userID, id string, m Meta) error {
	n, err := s.store.DeleteDevice(ctx, tenantID, userID, id, s.now())
	if err != nil {
		return err
	}
	s.audit(ctx, tenantID, "user.device.removed", m, userID, map[string]string{"device_id": id, "sessions_revoked": itoa(n)})
	return nil
}

// ForgetRememberedDevices ends the trust of every device of the caller, so
// that each of them asks for the MFA step again.
func (s *Service) ForgetRememberedDevices(ctx context.Context, p *Principal, m Meta) error {
	n, err := s.store.ClearDeviceTrust(ctx, p.TenantID, p.UserID)
	if err != nil {
		return err
	}
	s.audit(ctx, p.TenantID, "user.devices.forgotten", m, p.UserID, map[string]string{"reason": "user_request", "devices": itoa(n)})
	return nil
}
