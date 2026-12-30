// Package memory is an in-process Store used for tests and throwaway
// development servers. Data is lost when the process exits.
package memory

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

type Store struct {
	mu                 sync.Mutex
	tenants            map[string]*domain.Tenant
	apps               map[string]*domain.Application
	users              map[string]*domain.User
	permissions        map[string]*domain.Permission
	roles              map[string]*domain.Role
	userRoles          map[string]map[string]bool // userID -> roleID
	appRoles           map[string]map[string]bool // applicationID -> roleID
	groups             map[string]*domain.Group
	userFields         map[string]*domain.UserField
	invitations        map[string]*domain.Invitation
	groupRoles         map[string]map[string]bool // groupID -> roleID
	userGroups         map[string]map[string]bool // userID -> groupID
	sessions           map[string]*domain.Session
	refresh            map[string]*domain.RefreshToken       // by hash
	verify             map[string]*domain.VerificationToken  // by hash
	codes              map[string]*domain.AuthorizationCode  // by hash
	legacy             map[string]*domain.LegacyCredential   // by user ID
	mfa                map[string]*domain.MFA                // by user ID
	sso                map[string]*domain.SSOSession         // by ID
	ssoByHash          map[string]*domain.SSOSession         // by token hash
	opaque             map[string]*domain.OPAQUERecord       // by tenant ID and user ID
	opaqueLogins       map[string]*domain.OPAQUELogin        // by ID
	devices            map[string]*domain.Device             // by ID
	webauthn           map[string]*domain.WebAuthnCredential // by ID
	webauthnChallenges map[string]*domain.WebAuthnChallenge  // by ID
	passkeys           map[string]*domain.Passkey            // by ID
	idps               map[string]*domain.IdentityProvider   // by tenant ID, 0x00 and provider
	extIdentities      map[string]*domain.ExternalIdentity   // by ID
	extLogins          map[string]*domain.ExternalLogin      // by ID
	idempotency        map[string]*domain.IdempotencyRecord  // by ID
	webhookEndpoints   map[string]*domain.WebhookEndpoint    // by ID
	webhookOutbox      map[string]*domain.WebhookEvent       // by ID
	webhookDeliveries  map[string]*domain.WebhookDelivery    // by ID
	webhookQueues      map[string][]*domain.WebhookDelivery  // the pending ones by endpoint ID, in the order of byDueTime
	webhookClaimReads  int                                   // deliveries that the last claim looked at, for a test
	dpopProofs         map[string]time.Time                  // expiry by ID
	audit              []*domain.AuditEvent
	auditIDs           map[string]bool // the IDs in audit
}

var _ store.Store = (*Store)(nil)

func New() *Store {
	return &Store{
		tenants:            map[string]*domain.Tenant{},
		apps:               map[string]*domain.Application{},
		users:              map[string]*domain.User{},
		permissions:        map[string]*domain.Permission{},
		roles:              map[string]*domain.Role{},
		userRoles:          map[string]map[string]bool{},
		appRoles:           map[string]map[string]bool{},
		groups:             map[string]*domain.Group{},
		userFields:         map[string]*domain.UserField{},
		invitations:        map[string]*domain.Invitation{},
		groupRoles:         map[string]map[string]bool{},
		userGroups:         map[string]map[string]bool{},
		sessions:           map[string]*domain.Session{},
		refresh:            map[string]*domain.RefreshToken{},
		verify:             map[string]*domain.VerificationToken{},
		codes:              map[string]*domain.AuthorizationCode{},
		legacy:             map[string]*domain.LegacyCredential{},
		mfa:                map[string]*domain.MFA{},
		sso:                map[string]*domain.SSOSession{},
		ssoByHash:          map[string]*domain.SSOSession{},
		opaque:             map[string]*domain.OPAQUERecord{},
		opaqueLogins:       map[string]*domain.OPAQUELogin{},
		devices:            map[string]*domain.Device{},
		webauthn:           map[string]*domain.WebAuthnCredential{},
		webauthnChallenges: map[string]*domain.WebAuthnChallenge{},
		passkeys:           map[string]*domain.Passkey{},
		idps:               map[string]*domain.IdentityProvider{},
		extIdentities:      map[string]*domain.ExternalIdentity{},
		extLogins:          map[string]*domain.ExternalLogin{},
		idempotency:        map[string]*domain.IdempotencyRecord{},
		webhookEndpoints:   map[string]*domain.WebhookEndpoint{},
		webhookOutbox:      map[string]*domain.WebhookEvent{},
		webhookDeliveries:  map[string]*domain.WebhookDelivery{},
		webhookQueues:      map[string][]*domain.WebhookDelivery{},
		auditIDs:           map[string]bool{},
		dpopProofs:         map[string]time.Time{},
	}
}

func (s *Store) Ping(context.Context) error { return nil }
func (s *Store) Close() error               { return nil }

// ---- helpers ----

func timePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneApp(a *domain.Application) *domain.Application {
	c := *a
	c.RedirectURIs = append([]string{}, a.RedirectURIs...)
	c.AllowedOrigins = append([]string{}, a.AllowedOrigins...)
	c.WebAuthnOrigins = append([]string{}, a.WebAuthnOrigins...)
	c.TokenFields = append([]string{}, a.TokenFields...)
	return &c
}

func cloneUser(u *domain.User) *domain.User {
	c := *u
	c.LockedUntil, c.LastLoginAt = timePtr(u.LockedUntil), timePtr(u.LastLoginAt)
	c.Fields = cloneFieldValues(u.Fields)
	return &c
}

func cloneMFA(m *domain.MFA) *domain.MFA {
	c := *m
	c.RecoveryHashes = append([]string{}, m.RecoveryHashes...)
	c.LockedUntil, c.ConfirmedAt = timePtr(m.LockedUntil), timePtr(m.ConfirmedAt)
	return &c
}

func cloneRole(r *domain.Role) *domain.Role {
	c := *r
	c.Permissions = append([]string{}, r.Permissions...)
	return &c
}

func cloneSession(x *domain.Session) *domain.Session {
	c := *x
	c.RevokedAt = timePtr(x.RevokedAt)
	c.AuthMethods = slices.Clone(x.AuthMethods)
	return &c
}

// storedTenant is the copy of t that the store keeps: an empty sign_up is
// written as open and an empty mfa_required as off.
func storedTenant(t *domain.Tenant) *domain.Tenant {
	c := *t
	if c.SignUp == "" {
		c.SignUp = domain.SignUpOpen
	}
	if c.MFARequired == "" {
		c.MFARequired = domain.MFARequiredOff
	}
	return &c
}

// page sorts items newest-first (ties broken by ID) and slices out one page.
func page[T any](items []T, p store.Page, created func(T) time.Time, id func(T) string) ([]T, int) {
	sort.Slice(items, func(i, j int) bool {
		ci, cj := created(items[i]), created(items[j])
		if !ci.Equal(cj) {
			return ci.After(cj)
		}
		return id(items[i]) < id(items[j])
	})
	total := len(items)
	if p.After != nil {
		// Skip everything at or before the cursor position.
		at := p.After
		i := sort.Search(total, func(i int) bool {
			c := created(items[i])
			return c.Before(at.CreatedAt) || c.Equal(at.CreatedAt) && id(items[i]) > at.ID
		})
		items = items[i:]
	}
	if p.Offset >= len(items) {
		return []T{}, total
	}
	end := len(items)
	if p.Limit > 0 && p.Offset+p.Limit < end {
		end = p.Offset + p.Limit
	}
	return items[p.Offset:end], total
}

// ---- tenants ----

func (s *Store) CreateTenant(_ context.Context, t *domain.Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.tenants {
		if x.Slug == t.Slug {
			return domain.ErrConflict
		}
	}
	s.tenants[t.ID] = storedTenant(t)
	return nil
}

func (s *Store) GetTenant(_ context.Context, id string) (*domain.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	c := *t
	return &c, nil
}

func (s *Store) ListTenants(_ context.Context, p store.Page) ([]*domain.Tenant, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Tenant
	for _, t := range s.tenants {
		c := *t
		all = append(all, &c)
	}
	out, total := page(all, p, func(t *domain.Tenant) time.Time { return t.CreatedAt }, func(t *domain.Tenant) string { return t.ID })
	return out, total, nil
}

func (s *Store) UpdateTenant(_ context.Context, t *domain.Tenant, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.tenants[t.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	for _, x := range s.tenants {
		if x.Slug == t.Slug && x.ID != t.ID {
			return domain.ErrConflict
		}
	}
	c := storedTenant(t)
	c.SSOApplicationID = cur.SSOApplicationID
	s.tenants[t.ID] = c
	return nil
}

func (s *Store) SetTenantSSOApplication(_ context.Context, tenantID, applicationID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[tenantID]
	if !ok {
		return domain.ErrNotFound
	}
	t.SSOApplicationID, t.UpdatedAt = applicationID, at
	return nil
}

// ---- applications ----

func (s *Store) CreateApplication(_ context.Context, a *domain.Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[a.TenantID]; !ok {
		return domain.ErrNotFound
	}
	for _, x := range s.apps {
		if x.ClientID == a.ClientID || (x.TenantID == a.TenantID && x.Name == a.Name) {
			return domain.ErrConflict
		}
	}
	s.apps[a.ID] = cloneApp(a)
	return nil
}

func (s *Store) GetApplication(_ context.Context, tenantID, id string) (*domain.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok || a.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return cloneApp(a), nil
}

func (s *Store) GetApplicationByClientID(_ context.Context, clientID string) (*domain.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.apps {
		if a.ClientID == clientID {
			return cloneApp(a), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) ListApplications(_ context.Context, tenantID string, p store.Page) ([]*domain.Application, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Application
	for _, a := range s.apps {
		if a.TenantID == tenantID {
			all = append(all, cloneApp(a))
		}
	}
	out, total := page(all, p, func(a *domain.Application) time.Time { return a.CreatedAt }, func(a *domain.Application) string { return a.ID })
	return out, total, nil
}

func (s *Store) UpdateApplication(_ context.Context, a *domain.Application, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.apps[a.ID]
	if !ok || cur.TenantID != a.TenantID {
		return domain.ErrNotFound
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	for _, x := range s.apps {
		if x.ID != a.ID && x.TenantID == a.TenantID && x.Name == a.Name {
			return domain.ErrConflict
		}
	}
	c := cloneApp(a)
	c.SSOEnabled = cur.SSOEnabled
	s.apps[a.ID] = c
	return nil
}

func (s *Store) SetApplicationSSO(_ context.Context, tenantID, id string, enabled bool, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok || a.TenantID != tenantID {
		return domain.ErrNotFound
	}
	a.SSOEnabled, a.UpdatedAt = enabled, at
	return nil
}

func (s *Store) DeleteApplication(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok || a.TenantID != tenantID {
		return domain.ErrNotFound
	}
	delete(s.apps, id)
	delete(s.appRoles, id)
	for sid, sess := range s.sessions {
		if sess.ApplicationID == id {
			s.deleteSessionLocked(sid)
		}
	}
	s.deleteSSOLocked(func(x *domain.SSOSession) bool { return x.ApplicationID == id })
	return nil
}

func (s *Store) ListAllowedOrigins(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, a := range s.apps {
		if a.Status != domain.StatusActive {
			continue
		}
		for _, o := range a.AllowedOrigins {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// ---- users ----

func (s *Store) CreateUser(_ context.Context, u *domain.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createUserLocked(u)
}

func (s *Store) createUserLocked(u *domain.User) error {
	if _, ok := s.tenants[u.TenantID]; !ok {
		return domain.ErrNotFound
	}
	// A user ID is unique across tenants, as a primary key is.
	if _, ok := s.users[u.ID]; ok {
		return domain.ErrConflict
	}
	for _, x := range s.users {
		if x.TenantID == u.TenantID && x.Email == u.Email {
			return domain.ErrConflict
		}
	}
	s.users[u.ID] = cloneUser(u)
	return nil
}

// stale reports whether a conditional write that expects updated_at to be
// expect must be refused. A zero expect never is. Times are compared in
// milliseconds, as the other stores keep them.
func stale(updatedAt, expect time.Time) bool {
	return !expect.IsZero() && updatedAt.UnixMilli() != expect.UnixMilli()
}

func (s *Store) userLocked(tenantID, id string) (*domain.User, error) {
	u, ok := s.users[id]
	if !ok || u.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return u, nil
}

func (s *Store) GetUser(_ context.Context, tenantID, id string) (*domain.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(tenantID, id)
	if err != nil {
		return nil, err
	}
	return cloneUser(u), nil
}

func (s *Store) GetUserByEmail(_ context.Context, tenantID, email string) (*domain.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.TenantID == tenantID && u.Email == email {
			return cloneUser(u), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) ListUsers(_ context.Context, tenantID string, f store.UserFilter, p store.Page) ([]*domain.User, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.User
	for _, u := range s.users {
		if u.TenantID != tenantID ||
			(f.Email != "" && !strings.Contains(u.Email, strings.ToLower(f.Email))) ||
			(f.Status != "" && u.Status != f.Status) {
			continue
		}
		all = append(all, cloneUser(u))
	}
	out, total := page(all, p, func(u *domain.User) time.Time { return u.CreatedAt }, func(u *domain.User) string { return u.ID })
	return out, total, nil
}

func (s *Store) UpdateUser(_ context.Context, u *domain.User, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.userLocked(u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	for _, x := range s.users {
		if x.ID != u.ID && x.TenantID == u.TenantID && x.Email == u.Email {
			return domain.ErrConflict
		}
	}
	cur.Email, cur.Name, cur.PasswordHash = u.Email, u.Name, u.PasswordHash
	cur.Status, cur.EmailVerified, cur.UpdatedAt = u.Status, u.EmailVerified, u.UpdatedAt
	cur.Fields = cloneFieldValues(u.Fields)
	return nil
}

func (s *Store) DeleteUser(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(tenantID, id); err != nil {
		return err
	}
	delete(s.users, id)
	delete(s.userRoles, id)
	delete(s.userGroups, id)
	delete(s.legacy, id)
	delete(s.mfa, id)
	s.deleteWebAuthnLocked(func(c *domain.WebAuthnCredential) bool { return c.UserID == id })
	s.deletePasskeysLocked(tenantID, id)
	delete(s.opaque, opaqueKey(tenantID, id))
	for xid, x := range s.extIdentities {
		if x.UserID == id {
			delete(s.extIdentities, xid)
		}
	}
	for did, d := range s.devices {
		if d.UserID == id {
			delete(s.devices, did)
		}
	}
	for sid, sess := range s.sessions {
		if sess.UserID == id {
			s.deleteSessionLocked(sid)
		}
	}
	s.deleteSSOLocked(func(x *domain.SSOSession) bool { return x.UserID == id })
	for h, v := range s.verify {
		if v.UserID == id {
			delete(s.verify, h)
		}
	}
	return nil
}

func (s *Store) IncrementFailedLogins(_ context.Context, tenantID, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(tenantID, userID)
	if err != nil {
		return 0, err
	}
	u.FailedLogins++
	return u.FailedLogins, nil
}

func (s *Store) LockUser(_ context.Context, tenantID, userID string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(tenantID, userID)
	if err != nil {
		return err
	}
	u.LockedUntil = &until
	return nil
}

func (s *Store) ClearLoginFailures(_ context.Context, tenantID, userID string, lastLogin *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(tenantID, userID)
	if err != nil {
		return err
	}
	u.FailedLogins, u.LockedUntil = 0, nil
	if lastLogin != nil {
		u.LastLoginAt = timePtr(lastLogin)
	}
	return nil
}

func (s *Store) RecordLogin(_ context.Context, tenantID, userID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(tenantID, userID)
	if err != nil {
		return err
	}
	u.LastLoginAt = timePtr(&at)
	return nil
}

// ---- permissions & roles ----

func (s *Store) CreatePermission(_ context.Context, p *domain.Permission) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[p.TenantID]; !ok {
		return domain.ErrNotFound
	}
	for _, x := range s.permissions {
		if x.TenantID == p.TenantID && x.Name == p.Name {
			return domain.ErrConflict
		}
	}
	c := *p
	s.permissions[p.ID] = &c
	return nil
}

func (s *Store) ListPermissions(_ context.Context, tenantID string, p store.Page) ([]*domain.Permission, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Permission
	for _, x := range s.permissions {
		if x.TenantID == tenantID {
			c := *x
			all = append(all, &c)
		}
	}
	out, total := page(all, p, func(x *domain.Permission) time.Time { return x.CreatedAt }, func(x *domain.Permission) string { return x.ID })
	return out, total, nil
}

func (s *Store) DeletePermission(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.permissions[id]
	if !ok || p.TenantID != tenantID {
		return domain.ErrNotFound
	}
	delete(s.permissions, id)
	for _, r := range s.roles {
		if r.TenantID != tenantID {
			continue
		}
		kept := r.Permissions[:0]
		for _, n := range r.Permissions {
			if n != p.Name {
				kept = append(kept, n)
			}
		}
		r.Permissions = kept
	}
	return nil
}

func (s *Store) CreateRole(_ context.Context, r *domain.Role) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[r.TenantID]; !ok {
		return domain.ErrNotFound
	}
	for _, x := range s.roles {
		if x.TenantID == r.TenantID && x.Name == r.Name {
			return domain.ErrConflict
		}
	}
	c := cloneRole(r)
	c.Permissions = []string{}
	s.roles[r.ID] = c
	return nil
}

func (s *Store) roleLocked(tenantID, id string) (*domain.Role, error) {
	r, ok := s.roles[id]
	if !ok || r.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return r, nil
}

func (s *Store) GetRole(_ context.Context, tenantID, id string) (*domain.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.roleLocked(tenantID, id)
	if err != nil {
		return nil, err
	}
	return cloneRole(r), nil
}

func (s *Store) ListRoles(_ context.Context, tenantID string, p store.Page) ([]*domain.Role, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Role
	for _, r := range s.roles {
		if r.TenantID == tenantID {
			all = append(all, cloneRole(r))
		}
	}
	out, total := page(all, p, func(r *domain.Role) time.Time { return r.CreatedAt }, func(r *domain.Role) string { return r.ID })
	return out, total, nil
}

func (s *Store) UpdateRole(_ context.Context, r *domain.Role, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.roleLocked(r.TenantID, r.ID)
	if err != nil {
		return err
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	for _, x := range s.roles {
		if x.ID != r.ID && x.TenantID == r.TenantID && x.Name == r.Name {
			return domain.ErrConflict
		}
	}
	cur.Name, cur.Description, cur.UpdatedAt = r.Name, r.Description, r.UpdatedAt
	return nil
}

func (s *Store) DeleteRole(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.roleLocked(tenantID, id); err != nil {
		return err
	}
	delete(s.roles, id)
	for _, set := range s.userRoles {
		delete(set, id)
	}
	for _, set := range s.appRoles {
		delete(set, id)
	}
	for _, set := range s.groupRoles {
		delete(set, id)
	}
	return nil
}

func (s *Store) SetRolePermissions(_ context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.roleLocked(tenantID, roleID)
	if err != nil {
		return err
	}
	if stale(r.UpdatedAt, expect) {
		return store.ErrStale
	}
	known := map[string]bool{}
	for _, p := range s.permissions {
		if p.TenantID == tenantID {
			known[p.Name] = true
		}
	}
	set := map[string]bool{}
	for _, n := range names {
		if !known[n] {
			return domain.ErrNotFound
		}
		set[n] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	r.Permissions, r.UpdatedAt = out, at
	return nil
}

func (s *Store) AssignRole(_ context.Context, tenantID, userID, roleID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(tenantID, userID); err != nil {
		return err
	}
	if _, err := s.roleLocked(tenantID, roleID); err != nil {
		return err
	}
	if s.userRoles[userID] == nil {
		s.userRoles[userID] = map[string]bool{}
	}
	s.userRoles[userID][roleID] = true
	return nil
}

func (s *Store) UnassignRole(_ context.Context, tenantID, userID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(tenantID, userID); err != nil {
		return err
	}
	if !s.userRoles[userID][roleID] {
		return domain.ErrNotFound
	}
	delete(s.userRoles[userID], roleID)
	return nil
}

func (s *Store) ListUserRoles(_ context.Context, tenantID, userID string) ([]*domain.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.Role{}
	for id := range s.userRoles[userID] {
		if r, ok := s.roles[id]; ok && r.TenantID == tenantID {
			out = append(out, cloneRole(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) appLocked(tenantID, id string) (*domain.Application, error) {
	a, ok := s.apps[id]
	if !ok || a.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return a, nil
}

func (s *Store) AssignApplicationRole(_ context.Context, tenantID, applicationID, roleID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.appLocked(tenantID, applicationID); err != nil {
		return err
	}
	if _, err := s.roleLocked(tenantID, roleID); err != nil {
		return err
	}
	if s.appRoles[applicationID] == nil {
		s.appRoles[applicationID] = map[string]bool{}
	}
	s.appRoles[applicationID][roleID] = true
	return nil
}

func (s *Store) UnassignApplicationRole(_ context.Context, tenantID, applicationID, roleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.appLocked(tenantID, applicationID); err != nil {
		return err
	}
	if !s.appRoles[applicationID][roleID] {
		return domain.ErrNotFound
	}
	delete(s.appRoles[applicationID], roleID)
	return nil
}

func (s *Store) ListApplicationRoles(_ context.Context, tenantID, applicationID string) ([]*domain.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.Role{}
	for id := range s.appRoles[applicationID] {
		if r, ok := s.roles[id]; ok && r.TenantID == tenantID {
			out = append(out, cloneRole(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ---- sessions ----

func (s *Store) deleteSessionLocked(id string) {
	delete(s.sessions, id)
	for h, c := range s.codes {
		if c.SessionID == id {
			delete(s.codes, h)
		}
	}
	for h, t := range s.refresh {
		if t.SessionID == id {
			delete(s.refresh, h)
		}
	}
}

func (s *Store) CreateSession(_ context.Context, x *domain.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x.DeviceID != "" {
		if _, err := s.deviceLocked(x.TenantID, x.UserID, x.DeviceID); err != nil {
			return err
		}
	}
	c := cloneSession(x)
	if c.AuthTime.IsZero() {
		c.AuthTime = c.CreatedAt
	}
	s.sessions[x.ID] = c
	return nil
}

func (s *Store) GetSession(_ context.Context, id string) (*domain.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.sessions[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneSession(x), nil
}

func (s *Store) ListSessions(_ context.Context, tenantID string, f store.SessionFilter, p store.Page) ([]*domain.Session, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Session
	for _, x := range s.sessions {
		if x.TenantID != tenantID ||
			(f.UserID != "" && x.UserID != f.UserID) ||
			(f.ActiveOnly && !x.Active(f.Now)) {
			continue
		}
		all = append(all, cloneSession(x))
	}
	out, total := page(all, p, func(x *domain.Session) time.Time { return x.CreatedAt }, func(x *domain.Session) string { return x.ID })
	return out, total, nil
}

func (s *Store) TouchSession(_ context.Context, id string, lastUsed, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.sessions[id]
	if !ok {
		return domain.ErrNotFound
	}
	x.LastUsedAt, x.ExpiresAt = lastUsed, expires
	return nil
}

func (s *Store) RevokeSession(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.sessions[id]
	if !ok {
		return domain.ErrNotFound
	}
	if x.RevokedAt == nil {
		x.RevokedAt = &at
	}
	return nil
}

func (s *Store) RevokeUserSessions(_ context.Context, tenantID, userID, except string, at time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, x := range s.sessions {
		if x.TenantID == tenantID && x.UserID == userID && x.ID != except && x.RevokedAt == nil {
			t := at
			x.RevokedAt = &t
			n++
		}
	}
	return n, nil
}

func (s *Store) DetachSession(_ context.Context, tenantID, userID, id, ssoSessionID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.sessions[id]
	if !ok || x.TenantID != tenantID || x.UserID != userID || ssoSessionID == "" || x.SSOSessionID != ssoSessionID || !x.Active(now) {
		return domain.ErrConflict
	}
	x.SSOSessionID = ""
	return nil
}

// ---- tokens ----

func (s *Store) CreateRefreshToken(_ context.Context, t *domain.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.refresh[t.TokenHash]; ok {
		return domain.ErrConflict
	}
	c := *t
	s.refresh[t.TokenHash] = &c
	return nil
}

func (s *Store) GetRefreshTokenByHash(_ context.Context, hash string) (*domain.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.refresh[hash]
	if !ok {
		return nil, domain.ErrNotFound
	}
	c := *t
	c.UsedAt = timePtr(t.UsedAt)
	return &c, nil
}

func (s *Store) ConsumeRefreshToken(_ context.Context, hash string, at time.Time) (*domain.RefreshToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.refresh[hash]
	if !ok {
		return nil, false, domain.ErrNotFound
	}
	reused := t.UsedAt != nil
	if !reused {
		t.UsedAt = &at
	}
	c := *t
	c.UsedAt = timePtr(t.UsedAt)
	return &c, reused, nil
}

func (s *Store) CreateVerificationToken(_ context.Context, t *domain.VerificationToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *t
	s.verify[t.TokenHash] = &c
	return nil
}

func (s *Store) ConsumeVerificationToken(_ context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.verify[hash]
	if !ok || t.Purpose != purpose || t.UsedAt != nil || !at.Before(t.ExpiresAt) {
		return nil, domain.ErrNotFound
	}
	t.UsedAt = &at
	c := *t
	return &c, nil
}

func (s *Store) GetVerificationToken(_ context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.verify[hash]
	if !ok || t.Purpose != purpose || t.UsedAt != nil || !at.Before(t.ExpiresAt) {
		return nil, domain.ErrNotFound
	}
	c := *t
	return &c, nil
}

func (s *Store) CreateAuthorizationCode(_ context.Context, c *domain.AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.codes[c.CodeHash]; ok {
		return domain.ErrConflict
	}
	cp := *c
	s.codes[c.CodeHash] = &cp
	return nil
}

func (s *Store) GetAuthorizationCode(_ context.Context, hash string) (*domain.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.codes[hash]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *c
	cp.UsedAt = timePtr(c.UsedAt)
	return &cp, nil
}

func (s *Store) ConsumeAuthorizationCode(_ context.Context, hash string, at time.Time) (*domain.AuthorizationCode, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.codes[hash]
	if !ok {
		return nil, false, domain.ErrNotFound
	}
	reused := c.UsedAt != nil
	if !reused {
		c.UsedAt = &at
	}
	cp := *c
	cp.UsedAt = timePtr(c.UsedAt)
	return &cp, reused, nil
}

func cloneLegacy(c *domain.LegacyCredential) *domain.LegacyCredential {
	cp := *c
	cp.Salt, cp.Verifier = append([]byte{}, c.Salt...), append([]byte{}, c.Verifier...)
	return &cp
}

func (s *Store) CreateMFA(_ context.Context, m *domain.MFA) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(m.TenantID, m.UserID); err != nil {
		return err
	}
	if s.mfa[m.UserID] != nil {
		return domain.ErrConflict
	}
	c := cloneMFA(m)
	c.Version, c.TokensSpentThrough = 1, 0
	s.mfa[m.UserID] = c
	return nil
}

func (s *Store) GetMFA(_ context.Context, tenantID, userID string) (*domain.MFA, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mfa[userID]
	if m == nil || m.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return cloneMFA(m), nil
}

// sameMFALocked returns the stored record if m is an up-to-date copy of it.
func (s *Store) sameMFALocked(m *domain.MFA) (*domain.MFA, error) {
	cur := s.mfa[m.UserID]
	if cur == nil || cur.TenantID != m.TenantID || cur.ID != m.ID || cur.Version != m.Version {
		return nil, domain.ErrConflict
	}
	return cur, nil
}

func (s *Store) UpdateMFA(_ context.Context, m *domain.MFA) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.sameMFALocked(m)
	if err != nil {
		return err
	}
	c := cloneMFA(m)
	cur.LastStep, cur.RecoveryHashes, cur.ConfirmedAt = c.LastStep, c.RecoveryHashes, c.ConfirmedAt
	cur.Failures, cur.LockedUntil, cur.TokensSpentThrough = c.Failures, c.LockedUntil, c.TokensSpentThrough
	cur.Version++
	return nil
}

func (s *Store) DeleteMFA(_ context.Context, m *domain.MFA) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.sameMFALocked(m); err != nil {
		return err
	}
	delete(s.mfa, m.UserID)
	s.deleteWebAuthnLocked(func(c *domain.WebAuthnCredential) bool { return c.MFAID == m.ID })
	return nil
}

func (s *Store) CreateLegacyCredential(_ context.Context, c *domain.LegacyCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(c.TenantID, c.UserID); err != nil {
		return err
	}
	for _, x := range s.legacy {
		if x.UserID == c.UserID || (x.TenantID == c.TenantID && x.Username == c.Username) {
			return domain.ErrConflict
		}
	}
	s.legacy[c.UserID] = cloneLegacy(c)
	return nil
}

func (s *Store) GetLegacyCredential(_ context.Context, tenantID, username string) (*domain.LegacyCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.legacy {
		if x.TenantID == tenantID && x.Username == username {
			return cloneLegacy(x), nil
		}
	}
	return nil, domain.ErrNotFound
}

// ---- audit & maintenance ----

func (s *Store) AppendAuditEvent(_ context.Context, e *domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auditIDs[e.ID] {
		return domain.ErrConflict
	}
	s.appendAuditLocked(e)
	return nil
}

func (s *Store) appendAuditLocked(e *domain.AuditEvent) {
	c := *e
	s.audit = append(s.audit, &c)
	s.auditIDs[c.ID] = true
}

func (s *Store) ListAuditEvents(_ context.Context, tenantID string, f store.AuditFilter, p store.Page) ([]*domain.AuditEvent, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.AuditEvent
	for _, e := range s.audit {
		if !auditMatches(e, tenantID, f) {
			continue
		}
		c := *e
		all = append(all, &c)
	}
	out, total := page(all, p, func(e *domain.AuditEvent) time.Time { return e.CreatedAt }, func(e *domain.AuditEvent) string { return e.ID })
	return out, total, nil
}

func (s *Store) ExportAuditEvents(_ context.Context, tenantID string, f store.AuditFilter, after *store.Cursor, limit int) ([]*domain.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.AuditEvent{}
	for _, e := range s.audit {
		if !auditMatches(e, tenantID, f) || (after != nil && !exportsAfter(e, after.CreatedAt, after.ID)) {
			continue
		}
		c := *e
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return exportsAfter(out[j], out[i].CreatedAt, out[i].ID) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func auditMatches(e *domain.AuditEvent, tenantID string, f store.AuditFilter) bool {
	return e.TenantID == tenantID && (f.Type == "" || e.Type == f.Type) && (f.ActorID == "" || e.ActorID == f.ActorID) &&
		(f.From.IsZero() || !e.CreatedAt.Before(f.From)) && (f.Until.IsZero() || e.CreatedAt.Before(f.Until))
}

// exportsAfter reports whether e comes after the position (at, id) in export
// order: created_at ascending, ties by ID descending. It compares wall-clock
// times only, as a cursor holds no more than that.
func exportsAfter(e *domain.AuditEvent, at time.Time, id string) bool {
	c := e.CreatedAt.Round(0).Compare(at.Round(0))
	return c > 0 || c == 0 && e.ID < id
}

func (s *Store) DeleteExpired(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for h, t := range s.refresh {
		if t.ExpiresAt.Before(before) {
			delete(s.refresh, h)
			n++
		}
	}
	for h, t := range s.verify {
		if t.ExpiresAt.Before(before) {
			delete(s.verify, h)
			n++
		}
	}
	for h, c := range s.codes {
		if c.ExpiresAt.Before(before) {
			delete(s.codes, h)
			n++
		}
	}
	for id, x := range s.sessions {
		if x.ExpiresAt.Before(before) {
			s.deleteSessionLocked(id)
			n++
		}
	}
	n += s.deleteExpiredSSOLocked(before)
	n += s.deleteExpiredOPAQUELoginsLocked(before)
	n += s.deleteExpiredWebAuthnChallengesLocked(before)
	n += s.deleteExpiredExternalLoginsLocked(before)
	n += s.deleteExpiredIdempotencyLocked(before)
	n += s.deleteExpiredWebhooksLocked(before)
	n += s.deleteExpiredDPoPProofsLocked(before)
	return n, nil
}
