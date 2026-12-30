package service

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// ---- tenants ----

type TenantInput struct {
	Slug   *string
	Name   *string
	Status *string
	// MFARememberDays is set by UpdateTenant; CreateTenant refuses it.
	MFARememberDays *int
}

// CreateTenant creates a tenant and seeds its admin permission and role.
// m.IdempotencyKey makes it idempotent.
func (s *Service) CreateTenant(ctx context.Context, in TenantInput, m Meta) (*domain.Tenant, error) {
	var t *domain.Tenant
	err := s.idempotent(ctx, m, opTenantCreate, "", in,
		func() (id string, err error) {
			if t, err = s.createTenant(ctx, in, m); err != nil {
				return "", err
			}
			return t.ID, nil
		},
		func(id string) (err error) {
			t, err = s.store.GetTenant(ctx, id)
			return err
		})
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Service) createTenant(ctx context.Context, in TenantInput, m Meta) (*domain.Tenant, error) {
	if in.Slug == nil || !slugRe.MatchString(*in.Slug) {
		return nil, domain.Invalid("slug", "must be 2-63 lowercase letters, digits or hyphens")
	}
	if in.MFARememberDays != nil {
		return nil, domain.Invalid("mfa_remember_days", "is set by updating the tenant after creation")
	}
	name, err := validateDisplayName("name", deref(in.Name), true)
	if err != nil {
		return nil, err
	}
	now := s.now()
	// MFARequired and SignUp are written as stores read them back, so that the
	// answer's ETag matches the next read's.
	t := &domain.Tenant{ID: security.NewID(), Slug: *in.Slug, Name: name, Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now,
		MFARequired: domain.MFARequiredOff, SignUp: domain.SignUpOpen}
	if err := s.store.CreateTenant(ctx, t); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, domain.E(domain.KindConflict, "slug_taken", "a tenant with this slug already exists")
		}
		return nil, err
	}
	perm := &domain.Permission{ID: security.NewID(), TenantID: t.ID, Name: domain.PermissionAdmin,
		Description: "Manage this tenant's applications, users, roles and sessions", CreatedAt: now}
	role := &domain.Role{ID: security.NewID(), TenantID: t.ID, Name: domain.RoleAdmin,
		Description: "Tenant administrators", CreatedAt: now, UpdatedAt: now}
	if err := s.store.CreatePermission(ctx, perm); err != nil {
		return nil, err
	}
	if err := s.store.CreateRole(ctx, role); err != nil {
		return nil, err
	}
	if err := s.store.SetRolePermissions(ctx, t.ID, role.ID, []string{perm.Name}, s.touch(role.UpdatedAt), role.UpdatedAt); err != nil {
		return nil, err
	}
	s.audit(ctx, t.ID, "tenant.created", m, t.ID, nil)
	return t, nil
}

func (s *Service) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	return s.store.GetTenant(ctx, id)
}

func (s *Service) ListTenants(ctx context.Context, req PageRequest) ([]*domain.Tenant, PageInfo, error) {
	return listPage(req, listScope("tenants"), func(t *domain.Tenant) store.Cursor { return store.Cursor{CreatedAt: t.CreatedAt, ID: t.ID} },
		func(p store.Page) ([]*domain.Tenant, int, error) { return s.store.ListTenants(ctx, p) })
}

func (s *Service) UpdateTenant(ctx context.Context, id string, in TenantInput, m Meta) (*domain.Tenant, error) {
	var t *domain.Tenant
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if t, err = s.store.GetTenant(ctx, id); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, t); err != nil {
			return err
		}
		read := t.UpdatedAt
		if in.Name != nil {
			if t.Name, err = validateDisplayName("name", *in.Name, true); err != nil {
				return err
			}
		}
		if in.Status != nil {
			if *in.Status != domain.StatusActive && *in.Status != domain.StatusSuspended {
				return domain.Invalid("status", "must be active or suspended")
			}
			t.Status = *in.Status
		}
		if in.MFARememberDays != nil {
			if *in.MFARememberDays < 0 || *in.MFARememberDays > MaxMFARememberDays {
				return domain.Invalid("mfa_remember_days", "must be between 0 and "+itoa(MaxMFARememberDays))
			}
			t.MFARememberDays = *in.MFARememberDays
		}
		t.UpdatedAt = s.touch(read)
		return s.store.UpdateTenant(ctx, t, read)
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, t.ID, "tenant.updated", m, t.ID, map[string]string{"status": t.Status, "mfa_remember_days": itoa(t.MFARememberDays)})
	if t.Status != domain.StatusActive {
		// A suspended tenant's shared sign-ins end, with every session opened
		// from them. Its other sessions stop working while it is suspended.
		if err := s.endTenantSSOFor(ctx, t.ID, "tenant_suspended", m); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// ---- applications ----

type ApplicationInput struct {
	Name            *string
	Type            *string
	RedirectURIs    *[]string
	AllowedOrigins  *[]string
	AccessTokenTTL  *int64
	RefreshTokenTTL *int64
	Status          *string
	// WebAuthnRPID and WebAuthnOrigins set the relying party; both must end
	// up set, or both empty.
	WebAuthnRPID    *string
	WebAuthnOrigins *[]string
	// TrackDevices turns known devices on or off for the application.
	TrackDevices *bool
	// RequireDPoP makes every access token of the application need a DPoP
	// proof. It is left out of a create's fingerprint when not sent, so that
	// one made before the field existed still matches.
	RequireDPoP *bool `json:",omitempty"`
	// TokenFields are the names of the user fields that the access tokens and
	// UserInfo of the application carry: nil keeps them, an empty list clears
	// them. Left out of a create's fingerprint when not sent, as RequireDPoP.
	TokenFields *[]string `json:"token_fields,omitempty"`
}

func (s *Service) applyAppInput(a *domain.Application, in ApplicationInput) (err error) {
	if in.Name != nil {
		if a.Name, err = validateDisplayName("name", *in.Name, true); err != nil {
			return err
		}
	}
	if in.RedirectURIs != nil {
		if a.RedirectURIs, err = validateRedirectURIs(*in.RedirectURIs); err != nil {
			return err
		}
	}
	if in.AllowedOrigins != nil {
		if a.AllowedOrigins, err = validateOrigins(*in.AllowedOrigins); err != nil {
			return err
		}
	}
	if in.AccessTokenTTL != nil {
		a.AccessTokenTTL = *in.AccessTokenTTL
	}
	if in.RefreshTokenTTL != nil {
		a.RefreshTokenTTL = *in.RefreshTokenTTL
	}
	if in.WebAuthnRPID != nil {
		a.WebAuthnRPID = *in.WebAuthnRPID
	}
	if in.WebAuthnOrigins != nil {
		a.WebAuthnOrigins = *in.WebAuthnOrigins
	}
	if a.WebAuthnOrigins == nil {
		a.WebAuthnOrigins = []string{}
	}
	if a.WebAuthnOrigins, err = canonicalWebAuthnOrigins(a.WebAuthnRPID, a.WebAuthnOrigins); err != nil {
		return err
	}
	if a.AccessTokenTTL < 60 || a.AccessTokenTTL > 86400 {
		return domain.Invalid("access_token_ttl_seconds", "must be between 60 and 86400")
	}
	if a.RefreshTokenTTL <= a.AccessTokenTTL || a.RefreshTokenTTL > 365*86400 {
		return domain.Invalid("refresh_token_ttl_seconds", "must be longer than the access token TTL and at most one year")
	}
	if in.TrackDevices != nil {
		a.TrackDevices = *in.TrackDevices
	}
	if in.RequireDPoP != nil {
		a.RequireDPoP = *in.RequireDPoP
	}
	if in.Status != nil {
		if *in.Status != domain.StatusActive && *in.Status != domain.StatusDisabled {
			return domain.Invalid("status", "must be active or disabled")
		}
		a.Status = *in.Status
	}
	return nil
}

// CreateApplication registers an application. For confidential applications
// the returned secret is shown exactly once; only its hash is stored, so a
// public application, and a replay under m.IdempotencyKey (which makes the
// create idempotent), return "".
func (s *Service) CreateApplication(ctx context.Context, tenantID string, in ApplicationInput, m Meta) (*ApplicationView, string, error) {
	if in.TokenFields != nil && len(*in.TokenFields) == 0 {
		in.TokenFields = nil // none and an empty list are the same request
	}
	var (
		a      *ApplicationView
		secret string
	)
	err := s.idempotent(ctx, m, opApplicationCreate, tenantID, in,
		func() (id string, err error) {
			if a, secret, err = s.createApplication(ctx, tenantID, in, m); err != nil {
				return "", err
			}
			return a.ID, nil
		},
		func(id string) (err error) {
			a, err = s.GetApplication(ctx, tenantID, id)
			return err
		})
	if err != nil {
		return nil, "", err
	}
	return a, secret, nil
}

func (s *Service) createApplication(ctx context.Context, tenantID string, in ApplicationInput, m Meta) (*ApplicationView, string, error) {
	typ := deref(in.Type)
	if typ == "" {
		typ = domain.AppConfidential
	}
	if typ != domain.AppConfidential && typ != domain.AppPublic {
		return nil, "", domain.Invalid("type", "must be confidential or public")
	}
	if in.Name == nil {
		return nil, "", domain.Invalid("name", "is required")
	}
	now := s.now()
	a := &domain.Application{ID: security.NewID(), TenantID: tenantID, Type: typ,
		ClientID:     "app_" + strings.ReplaceAll(security.NewID(), "-", ""),
		RedirectURIs: []string{}, AllowedOrigins: []string{},
		AccessTokenTTL: int64(s.opt.AccessTokenTTL.Seconds()), RefreshTokenTTL: int64(s.opt.RefreshTokenTTL.Seconds()),
		Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	in.Status = nil
	if err := s.applyAppInput(a, in); err != nil {
		return nil, "", err
	}
	// Before the write: the secret is shown once, so a failed read must not
	// follow it.
	declared, err := s.tokenFieldDeclarations(ctx, a, in.TokenFields)
	if err != nil {
		return nil, "", err
	}
	if err := setTokenFields(a, in.TokenFields, declared); err != nil {
		return nil, "", err
	}
	view := applicationViewOf(a, declared)
	secret := ""
	if typ == domain.AppConfidential {
		secret = security.NewToken("chs_")
		a.ClientSecretHash = security.HashToken(secret)
	}
	if err := s.store.CreateApplication(ctx, a); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, "", domain.E(domain.KindConflict, "name_taken", "an application with this name already exists in the tenant")
		}
		return nil, "", err
	}
	s.originsVersion.Add(1)
	md := map[string]string{"client_id": a.ClientID, "type": a.Type}
	if len(view.TokenFields) > 0 {
		md["token_fields"], _ = auditNames(view.TokenFields)
	}
	s.audit(ctx, tenantID, "application.created", m, a.ID, md)
	return view, secret, nil
}

func (s *Service) GetApplication(ctx context.Context, tenantID, id string) (*ApplicationView, error) {
	a, err := s.store.GetApplication(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return s.applicationView(ctx, a)
}

func (s *Service) ListApplications(ctx context.Context, tenantID string, req PageRequest) ([]*ApplicationView, PageInfo, error) {
	as, info, err := listPage(req, listScope("applications", tenantID), func(a *domain.Application) store.Cursor { return store.Cursor{CreatedAt: a.CreatedAt, ID: a.ID} },
		func(p store.Page) ([]*domain.Application, int, error) {
			return s.store.ListApplications(ctx, tenantID, p)
		})
	if err != nil {
		return nil, PageInfo{}, err
	}
	views, err := s.applicationViews(ctx, tenantID, as)
	if err != nil {
		return nil, PageInfo{}, err
	}
	return views, info, nil
}

func (s *Service) UpdateApplication(ctx context.Context, tenantID, id string, in ApplicationInput, m Meta) (*ApplicationView, error) {
	var (
		a    *domain.Application
		view *ApplicationView
		md   map[string]string // of the audit event
	)
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if a, err = s.store.GetApplication(ctx, tenantID, id); err != nil {
			return err
		}
		// Before the write, so that a failed read cannot follow it.
		declared, err := s.tokenFieldDeclarations(ctx, a, in.TokenFields)
		if err != nil {
			return err
		}
		if m.IfMatch != "" {
			if err := checkIfMatch(m.IfMatch, applicationViewOf(a, declared)); err != nil {
				return err
			}
		}
		read := a.UpdatedAt
		if in.Type != nil && *in.Type != a.Type {
			return domain.Invalid("type", "cannot be changed after creation")
		}
		if err := s.applyAppInput(a, in); err != nil {
			return err
		}
		listed := a.TokenFields
		if err := setTokenFields(a, in.TokenFields, declared); err != nil {
			return err
		}
		if a.SSOEnabled {
			// Checked again at each sign-in, as SetApplicationSSO may run at
			// the same time.
			if err := checkSSORedirects(a.RedirectURIs); err != nil {
				return err
			}
		}
		a.UpdatedAt = s.touch(read)
		view, md = applicationViewOf(a, declared), nil
		if in.TokenFields != nil && !slices.Equal(listed, a.TokenFields) {
			names, _ := auditNames(view.TokenFields)
			md = map[string]string{"token_fields": names}
		}
		err = s.store.UpdateApplication(ctx, a, read)
		if errors.Is(err, domain.ErrConflict) {
			return domain.E(domain.KindConflict, "name_taken", "an application with this name already exists in the tenant")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	s.originsVersion.Add(1)
	s.audit(ctx, tenantID, "application.updated", m, a.ID, md)
	if a.Status != domain.StatusActive {
		// Disabling the sign-in app ends every shared sign-in of the tenant,
		// with the sessions opened from them.
		signIn, err := s.isSignInApp(ctx, tenantID, a.ID)
		if err != nil {
			return nil, err
		}
		if signIn {
			if err := s.endTenantSSOFor(ctx, tenantID, "sign_in_app_disabled", m); err != nil {
				return nil, err
			}
		}
	}
	return view, nil
}

// DeleteApplication deletes an application with its sessions. Deleting the
// tenant's sign-in app first ends every shared sign-in of the tenant, and
// afterwards revokes the sessions opened from them in other applications.
// The tenant keeps naming the deleted application until it is changed; no
// sign-in can use it.
func (s *Service) DeleteApplication(ctx context.Context, tenantID, id string, m Meta) error {
	signIn, err := s.isSignInApp(ctx, tenantID, id)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	now, ended := s.now(), 0
	if signIn {
		if ended, err = s.store.EndSSOSessions(ctx, tenantID, store.SSOFilter{All: true}, now); err != nil {
			return err
		}
	}
	if err := s.store.DeleteApplication(ctx, tenantID, id); err != nil {
		return err
	}
	s.originsVersion.Add(1)
	s.audit(ctx, tenantID, "application.deleted", m, id, nil)
	if !signIn {
		return nil
	}
	revoked, err := s.store.RevokeSSOSessions(ctx, tenantID, store.SSOFilter{All: true}, now)
	s.auditSSOEnded(ctx, tenantID, tenantID, "sign_in_app_deleted", ended, revoked, err, m)
	return err
}

// RotateApplicationSecret replaces the client secret; the old one stops working immediately.
func (s *Service) RotateApplicationSecret(ctx context.Context, tenantID, id string, m Meta) (*ApplicationView, string, error) {
	secret := security.NewToken("chs_")
	var view *ApplicationView
	err := writeCAS(false, func() (err error) {
		a, err := s.store.GetApplication(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if a.Type != domain.AppConfidential {
			return domain.E(domain.KindInvalid, "not_confidential", "public applications have no client secret")
		}
		read := a.UpdatedAt
		a.ClientSecretHash, a.UpdatedAt = security.HashToken(secret), s.touch(read)
		// Before the write, as in createApplication.
		if view, err = s.applicationView(ctx, a); err != nil {
			return err
		}
		return s.store.UpdateApplication(ctx, a, read)
	})
	if err != nil {
		return nil, "", err
	}
	s.audit(ctx, tenantID, "application.secret_rotated", m, view.ID, nil)
	return view, secret, nil
}

// OriginsVersion changes every time an application is created, updated or
// deleted through this service, whichever transport made the change. A cache
// of AllowedOrigins reloads when it sees a new value. (Other instances of
// Chabi are not notified; their caches expire on their own schedule.)
func (s *Service) OriginsVersion() uint64 { return s.originsVersion.Load() }

// AllowedOrigins lists every origin registered on an active application.
func (s *Service) AllowedOrigins(ctx context.Context) ([]string, error) {
	return s.store.ListAllowedOrigins(ctx)
}

// ---- users ----

type UserInput struct {
	Email         *string
	Password      *string
	Name          *string
	Status        *string
	EmailVerified *bool
	// Fields are the values of the tenant's fields, as JSON by name: null clears
	// one, and one that is not there stays as it is. They are left out of a
	// create's fingerprint when not sent, so that one made before they existed
	// still matches.
	Fields map[string]json.RawMessage `json:"fields,omitempty"`
}

// AdminCreateUser creates a user on behalf of an administrator.
// m.IdempotencyKey makes it idempotent; the password is left out of the
// request's fingerprint, so a retry that differs only in it replays.
func (s *Service) AdminCreateUser(ctx context.Context, tenantID string, in UserInput, m Meta) (*AdminUserView, error) {
	// The fingerprint is made of the fields too, before they are checked.
	for _, name := range slices.Sorted(maps.Keys(in.Fields)) {
		if !json.Valid(in.Fields[name]) {
			key := "fields"
			if fieldNameRe.MatchString(name) {
				key += "." + name
			}
			return nil, domain.Invalid(key, "must have a valid value")
		}
	}
	scrubbed := in
	scrubbed.Password = nil
	var v *AdminUserView
	err := s.idempotent(ctx, m, opUserCreate, tenantID, scrubbed,
		func() (id string, err error) {
			if v, err = s.adminCreateUser(ctx, tenantID, in, m); err != nil {
				return "", err
			}
			return v.ID, nil
		},
		func(id string) (err error) {
			v, err = s.GetUser(ctx, tenantID, id)
			return err
		})
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Service) adminCreateUser(ctx context.Context, tenantID string, in UserInput, m Meta) (*AdminUserView, error) {
	if _, err := s.store.GetTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	n, err := s.checkNewUser(ctx, tenantID, RegisterInput{Email: deref(in.Email), Password: deref(in.Password),
		Name: deref(in.Name), Fields: in.Fields}, editorAdmin)
	if err != nil {
		return nil, err
	}
	n.verified = in.EmailVerified != nil && *in.EmailVerified
	u, err := s.createUser(ctx, security.NewID(), tenantID, n)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "user.created", m, u.ID, auditFields(nil, n.fields.names(n.values)))
	return adminUserViewFrom(u, n.fields.declared)
}

func (s *Service) GetUser(ctx context.Context, tenantID, id string) (*AdminUserView, error) {
	u, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return s.adminUserView(ctx, u)
}

func (s *Service) ListUsers(ctx context.Context, tenantID string, f store.UserFilter, req PageRequest) ([]*AdminUserView, PageInfo, error) {
	us, info, err := listPage(req, listScope("users", tenantID, f.Email, f.Status), func(u *domain.User) store.Cursor { return store.Cursor{CreatedAt: u.CreatedAt, ID: u.ID} },
		func(p store.Page) ([]*domain.User, int, error) { return s.store.ListUsers(ctx, tenantID, f, p) })
	if err != nil {
		return nil, PageInfo{}, err
	}
	views, err := s.adminUserViews(ctx, tenantID, us)
	if err != nil {
		return nil, PageInfo{}, err
	}
	return views, info, nil
}

// UpdateUser edits profile fields. Disabling a user ends their shared
// sign-ins, revokes all their sessions and ends the trust of their remembered
// devices. Shared sign-ins are ended on every update that leaves the user
// disabled, so that saving again finishes an end that failed.
//
// Without a tag to compare, a damaged value that in does not set or clear stays
// as it is and is left out of the answer, so that an administrator can always
// disable or repair the user. With one it is refused: the tag covers every value.
func (s *Service) UpdateUser(ctx context.Context, tenantID, id string, in UserInput, m Meta) (*AdminUserView, error) {
	return updateUser(ctx, s, tenantID, id, in, editorAdmin, m, func(u *domain.User, fields *fieldSet) (*AdminUserView, error) {
		if !comparesTag(m.IfMatch) {
			return s.adminUserViewWithoutDamaged(u, fields.declared)
		}
		return adminUserViewFrom(u, fields.declared)
	})
}

// updateUser is UpdateUser for the caller by. view makes the representation
// that the caller's API returns: If-Match is compared against the one of the
// user read, and the one of the changed user, made before the write so that a
// failed read cannot follow it, is the answer.
func updateUser[V any](ctx context.Context, s *Service, tenantID, id string, in UserInput, by fieldEditor, m Meta,
	view func(*domain.User, *fieldSet) (V, error)) (V, error) {
	var (
		u        *domain.User
		answer   V
		none     V
		changed  []string
		disabled bool
	)
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if u, err = s.store.GetUser(ctx, tenantID, id); err != nil {
			return err
		}
		// After the user, and again if the user has to be read again: merge
		// takes a value whose field is not in fields for one of a deleted field.
		fields := &fieldSet{}
		if len(in.Fields) > 0 || len(u.Fields) > 0 {
			if fields, err = s.declaredFields(ctx, tenantID); err != nil {
				return err
			}
		}
		if comparesTag(m.IfMatch) {
			current, err := view(u, fields)
			if err != nil {
				return err
			}
			if err := checkIfMatch(m.IfMatch, current); err != nil {
				return err
			}
		}
		read := u.UpdatedAt
		if in.Name != nil {
			if u.Name, err = validateDisplayName("name", *in.Name, false); err != nil {
				return err
			}
		}
		if in.EmailVerified != nil {
			u.EmailVerified = *in.EmailVerified
		}
		disabled = false
		if in.Status != nil {
			if *in.Status != domain.StatusActive && *in.Status != domain.StatusDisabled {
				return domain.Invalid("status", "must be active or disabled")
			}
			disabled = *in.Status == domain.StatusDisabled && u.Status != domain.StatusDisabled
			u.Status = *in.Status
		}
		set, clear, err := fields.check(in.Fields, by)
		if err != nil {
			return err
		}
		// Into the values just read, so that updates of different fields that
		// run at the same time all survive.
		if u.Fields, changed, err = fields.merge(u.Fields, set, clear); err != nil {
			return err
		}
		u.UpdatedAt = s.touch(read)
		if answer, err = view(u, fields); err != nil {
			return err
		}
		return s.store.UpdateUser(ctx, u, read)
	})
	if err != nil {
		return none, err
	}
	var ssoErr error
	if u.Status == domain.StatusDisabled {
		ssoErr = s.endUserSSO(ctx, tenantID, id, "user_disabled", m)
	}
	if disabled {
		if _, err := s.store.RevokeUserSessions(ctx, tenantID, id, "", s.now()); err != nil {
			return none, err
		}
		s.forgetDevices(ctx, tenantID, id, "disabled", m)
	}
	s.audit(ctx, tenantID, "user.updated", m, u.ID, auditFields(map[string]string{"status": u.Status}, changed))
	if ssoErr != nil {
		return none, ssoErr
	}
	return answer, nil
}

func (s *Service) DeleteUser(ctx context.Context, tenantID, id string, m Meta) error {
	if err := s.store.DeleteUser(ctx, tenantID, id); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "user.deleted", m, id, nil)
	return nil
}

// UnlockUser clears the lockouts for wrong passwords and wrong MFA codes.
// A damaged value does not stop it, and is left out of the answer.
func (s *Service) UnlockUser(ctx context.Context, tenantID, id string, m Meta) (*AdminUserView, error) {
	// First, so that an unknown user or a failed read is refused before the write.
	u, err := s.store.GetUser(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.declarations(ctx, tenantID, len(u.Fields) > 0); err != nil {
		return nil, err
	}
	if err := s.store.ClearLoginFailures(ctx, tenantID, id, nil); err != nil {
		return nil, err
	}
	if err := s.unlockMFA(ctx, tenantID, id); err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "user.unlocked", m, id, nil)
	if u, err = s.store.GetUser(ctx, tenantID, id); err != nil {
		return nil, err
	}
	declared, err := s.declarations(ctx, tenantID, len(u.Fields) > 0)
	if err != nil {
		return nil, err
	}
	return s.adminUserViewWithoutDamaged(u, declared)
}

// ---- permissions & roles ----

// CreatePermission creates a permission. m.IdempotencyKey makes it
// idempotent.
func (s *Service) CreatePermission(ctx context.Context, tenantID, name, description string, m Meta) (*domain.Permission, error) {
	input := struct{ Name, Description string }{name, description}
	var p *domain.Permission
	err := s.idempotent(ctx, m, opPermissionCreate, tenantID, input,
		func() (id string, err error) {
			if p, err = s.createPermission(ctx, tenantID, name, description, m); err != nil {
				return "", err
			}
			return p.ID, nil
		},
		func(id string) (err error) {
			p, err = s.getPermission(ctx, tenantID, id)
			return err
		})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// getPermission finds a permission by ID; a tenant has few.
func (s *Service) getPermission(ctx context.Context, tenantID, id string) (*domain.Permission, error) {
	all, _, err := s.store.ListPermissions(ctx, tenantID, store.Page{})
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if p.ID == id {
			return p, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Service) createPermission(ctx context.Context, tenantID, name, description string, m Meta) (*domain.Permission, error) {
	if !nameRe.MatchString(name) {
		return nil, domain.Invalid("name", "must be 1-100 letters, digits, ':', '_', '.' or '-'")
	}
	// chabi: is reserved for built-in permissions; keyora: was their prefix
	// before the rename and stays reserved so no look-alike can be created.
	if lower := strings.ToLower(name); strings.HasPrefix(lower, "chabi:") || strings.HasPrefix(lower, "keyora:") {
		return nil, domain.Invalid("name", "the chabi: and keyora: prefixes are reserved")
	}
	description, err := validateText("description", description, 500)
	if err != nil {
		return nil, err
	}
	p := &domain.Permission{ID: security.NewID(), TenantID: tenantID, Name: name, Description: description, CreatedAt: s.now()}
	if err := s.store.CreatePermission(ctx, p); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, domain.E(domain.KindConflict, "name_taken", "a permission with this name already exists")
		}
		return nil, err
	}
	s.audit(ctx, tenantID, "permission.created", m, p.ID, map[string]string{"name": p.Name})
	return p, nil
}

func (s *Service) ListPermissions(ctx context.Context, tenantID string, req PageRequest) ([]*domain.Permission, PageInfo, error) {
	return listPage(req, listScope("permissions", tenantID), func(x *domain.Permission) store.Cursor { return store.Cursor{CreatedAt: x.CreatedAt, ID: x.ID} },
		func(p store.Page) ([]*domain.Permission, int, error) {
			return s.store.ListPermissions(ctx, tenantID, p)
		})
}

func (s *Service) DeletePermission(ctx context.Context, tenantID, id string, m Meta) error {
	all, _, err := s.store.ListPermissions(ctx, tenantID, store.Page{})
	if err != nil {
		return err
	}
	for _, p := range all {
		if p.ID == id && p.Name == domain.PermissionAdmin {
			return domain.E(domain.KindForbidden, "reserved", "the built-in admin permission cannot be deleted")
		}
	}
	if err := s.store.DeletePermission(ctx, tenantID, id); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "permission.deleted", m, id, nil)
	return nil
}

// CreateRole creates a role with the given permissions. m.IdempotencyKey
// makes it idempotent.
func (s *Service) CreateRole(ctx context.Context, tenantID, name, description string, permissions []string, m Meta) (*domain.Role, error) {
	input := struct {
		Name, Description string
		Permissions       []string
	}{name, description, permissions}
	if len(permissions) == 0 {
		input.Permissions = nil // none and an empty list are the same request
	}
	var r *domain.Role
	err := s.idempotent(ctx, m, opRoleCreate, tenantID, input,
		func() (id string, err error) {
			if r, err = s.createRole(ctx, tenantID, name, description, permissions, m); err != nil {
				return "", err
			}
			return r.ID, nil
		},
		func(id string) (err error) {
			r, err = s.store.GetRole(ctx, tenantID, id)
			return err
		})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Service) createRole(ctx context.Context, tenantID, name, description string, permissions []string, m Meta) (*domain.Role, error) {
	if !nameRe.MatchString(name) {
		return nil, domain.Invalid("name", "must be 1-100 letters, digits, ':', '_', '.' or '-'")
	}
	description, err := validateText("description", description, 500)
	if err != nil {
		return nil, err
	}
	now := s.now()
	r := &domain.Role{ID: security.NewID(), TenantID: tenantID, Name: name, Description: description, CreatedAt: now, UpdatedAt: now}
	if err := s.store.CreateRole(ctx, r); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, domain.E(domain.KindConflict, "name_taken", "a role with this name already exists")
		}
		return nil, err
	}
	if len(permissions) > 0 {
		// Another administrator may edit the role as soon as it exists, so
		// this is an update like any other: on the role as read, re-applied
		// to a fresh read if it changed.
		attempts := 0
		err := writeCAS(false, func() error {
			attempts++
			cur := r
			if attempts > 1 {
				fresh, err := s.store.GetRole(ctx, tenantID, r.ID)
				if err != nil {
					return err
				}
				cur = fresh
			}
			return s.setRolePermissions(ctx, tenantID, r.ID, permissions, s.touch(cur.UpdatedAt), cur.UpdatedAt)
		})
		if err != nil {
			// Delete the role only if no one else has changed it: a role
			// another request has edited is theirs too.
			if attempts == 1 {
				_ = s.store.DeleteRole(ctx, tenantID, r.ID)
			}
			return nil, err
		}
	}
	md := map[string]string{"name": r.Name}
	noteAdminPermission(md, permissions)
	s.audit(ctx, tenantID, "role.created", m, r.ID, md)
	return s.store.GetRole(ctx, tenantID, r.ID)
}

// setRolePermissions replaces a role's permissions and sets its updated_at
// to at; a non-zero expect makes the write conditional on updated_at.
func (s *Service) setRolePermissions(ctx context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	err := s.store.SetRolePermissions(ctx, tenantID, roleID, names, at, expect)
	if errors.Is(err, domain.ErrNotFound) {
		if _, rerr := s.store.GetRole(ctx, tenantID, roleID); rerr != nil {
			return rerr
		}
		return domain.Invalid("permissions", "every permission must already exist in this tenant")
	}
	return err
}

func (s *Service) GetRole(ctx context.Context, tenantID, id string) (*domain.Role, error) {
	return s.store.GetRole(ctx, tenantID, id)
}

func (s *Service) ListRoles(ctx context.Context, tenantID string, req PageRequest) ([]*domain.Role, PageInfo, error) {
	return listPage(req, listScope("roles", tenantID), func(r *domain.Role) store.Cursor { return store.Cursor{CreatedAt: r.CreatedAt, ID: r.ID} },
		func(p store.Page) ([]*domain.Role, int, error) { return s.store.ListRoles(ctx, tenantID, p) })
}

func (s *Service) UpdateRole(ctx context.Context, tenantID, id string, name, description *string, m Meta) (*domain.Role, error) {
	var r *domain.Role
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if r, err = s.store.GetRole(ctx, tenantID, id); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, r); err != nil {
			return err
		}
		read := r.UpdatedAt
		if name != nil && *name != r.Name {
			if r.Name == domain.RoleAdmin {
				return domain.E(domain.KindForbidden, "reserved", "the built-in admin role cannot be renamed")
			}
			if !nameRe.MatchString(*name) {
				return domain.Invalid("name", "must be 1-100 letters, digits, ':', '_', '.' or '-'")
			}
			r.Name = *name
		}
		if description != nil {
			if r.Description, err = validateText("description", *description, 500); err != nil {
				return err
			}
		}
		r.UpdatedAt = s.touch(read)
		err = s.store.UpdateRole(ctx, r, read)
		if errors.Is(err, domain.ErrConflict) {
			return domain.E(domain.KindConflict, "name_taken", "a role with this name already exists")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "role.updated", m, r.ID, nil)
	return r, nil
}

func (s *Service) DeleteRole(ctx context.Context, tenantID, id string, m Meta) error {
	r, err := s.store.GetRole(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if r.Name == domain.RoleAdmin {
		return domain.E(domain.KindForbidden, "reserved", "the built-in admin role cannot be deleted")
	}
	if err := s.store.DeleteRole(ctx, tenantID, id); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "role.deleted", m, id, map[string]string{"name": r.Name})
	return nil
}

func (s *Service) SetRolePermissions(ctx context.Context, tenantID, roleID string, names []string, m Meta) (*domain.Role, error) {
	err := writeCAS(m.IfMatch != "", func() error {
		r, err := s.store.GetRole(ctx, tenantID, roleID)
		if err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, r); err != nil {
			return err
		}
		if r.Name == domain.RoleAdmin && !containsString(names, domain.PermissionAdmin) {
			return domain.E(domain.KindForbidden, "reserved", "the built-in admin role must keep the chabi:admin permission")
		}
		return s.setRolePermissions(ctx, tenantID, roleID, names, s.touch(r.UpdatedAt), r.UpdatedAt)
	})
	if err != nil {
		return nil, err
	}
	list, count := auditNames(names)
	md := map[string]string{"permissions": list, "permission_count": itoa(count)}
	noteAdminPermission(md, names) // the whole list: list may be cut
	s.audit(ctx, tenantID, "role.permissions_set", m, roleID, md)
	return s.store.GetRole(ctx, tenantID, roleID)
}

// auditNamesMax is the most bytes of a list of names that an audit event holds.
const auditNamesMax = 4 << 10

// auditNames returns the distinct names in the order given, joined with spaces
// and cut before the first name that does not fit in auditNamesMax, and how
// many distinct names there are in all. The names come from a request, which
// can repeat them; an event must stay small, as a page of the export holds
// 1000.
func auditNames(names []string) (list string, distinct int) {
	seen := make(map[string]bool, len(names))
	var b strings.Builder
	full := false
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		sep := ""
		if b.Len() > 0 {
			sep = " "
		}
		if full = full || b.Len()+len(sep)+len(name) > auditNamesMax; !full {
			b.WriteString(sep + name)
		}
	}
	return b.String(), len(seen)
}

// AssignRole gives the user the role. The role is read before the write, so that
// a failed read refuses the grant instead of leaving it without its record.
func (s *Service) AssignRole(ctx context.Context, tenantID, userID, roleID string, m Meta) error {
	r, err := s.store.GetRole(ctx, tenantID, roleID)
	if err != nil {
		return err
	}
	if err := s.store.AssignRole(ctx, tenantID, userID, roleID, s.now()); err != nil {
		return err
	}
	md := map[string]string{"role_id": roleID}
	noteAdminGrant(md, r)
	s.audit(ctx, tenantID, "user.role.assigned", m, userID, md)
	return nil
}

func (s *Service) UnassignRole(ctx context.Context, tenantID, userID, roleID string, m Meta) error {
	if err := s.store.UnassignRole(ctx, tenantID, userID, roleID); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "user.role.unassigned", m, userID, map[string]string{"role_id": roleID})
	return nil
}

// ListUserRoles lists the roles assigned to the user directly, which are the
// ones UnassignRole can take away. What the user may do also counts the roles
// of their groups: see rolesOf and EffectivePermissions.
func (s *Service) ListUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.Role, error) {
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	return s.store.ListUserRoles(ctx, tenantID, userID)
}

// EffectivePermissions lists every permission the user holds through their
// roles, assigned to them or to a group they are in, each with the roles that
// grant it and where those come from. Permissions are sorted by name and roles
// by name. It reads only and writes no audit event.
func (s *Service) EffectivePermissions(ctx context.Context, tenantID, userID string) ([]domain.EffectivePermission, error) {
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	roles, err := s.store.ListEffectiveUserRoles(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	by := map[string][]domain.RoleRef{}
	for _, r := range roles {
		seen := map[string]bool{}
		for _, p := range r.Role.Permissions {
			if seen[p] {
				continue
			}
			seen[p] = true
			by[p] = append(by[p], domain.RoleRef{ID: r.Role.ID, Name: r.Role.Name, Direct: r.Direct, Groups: r.Groups})
		}
	}
	out := make([]domain.EffectivePermission, 0, len(by))
	for p, refs := range by {
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Name != refs[j].Name {
				return refs[i].Name < refs[j].Name
			}
			return refs[i].ID < refs[j].ID
		})
		lower := strings.ToLower(p)
		out = append(out, domain.EffectivePermission{
			Permission: p,
			Reserved:   strings.HasPrefix(lower, "chabi:") || strings.HasPrefix(lower, "keyora:"),
			Roles:      refs,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Permission < out[j].Permission })
	return out, nil
}

// ---- sessions & audit ----

func (s *Service) ListSessions(ctx context.Context, tenantID, userID string, activeOnly bool, req PageRequest) ([]*domain.Session, PageInfo, error) {
	f := store.SessionFilter{UserID: userID, ActiveOnly: activeOnly, Now: s.now()}
	return listPage(req, listScope("sessions", tenantID, userID, strconv.FormatBool(activeOnly)),
		func(x *domain.Session) store.Cursor { return store.Cursor{CreatedAt: x.CreatedAt, ID: x.ID} },
		func(p store.Page) ([]*domain.Session, int, error) { return s.store.ListSessions(ctx, tenantID, f, p) })
}

// RevokeSession revokes a session of the tenant. A non-empty userID further
// restricts it to that user's sessions, which is how self-service is scoped.
func (s *Service) RevokeSession(ctx context.Context, tenantID, userID, sessionID string, m Meta) error {
	sess, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess.TenantID != tenantID || (userID != "" && sess.UserID != userID) {
		return domain.ErrNotFound
	}
	return s.revokeSession(ctx, sess, m, "session.revoked")
}

func (s *Service) ListAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, req PageRequest) ([]*domain.AuditEvent, PageInfo, error) {
	return listPage(req, listScope("audit", tenantID, f.Type, f.ActorID), func(e *domain.AuditEvent) store.Cursor { return store.Cursor{CreatedAt: e.CreatedAt, ID: e.ID} },
		func(p store.Page) ([]*domain.AuditEvent, int, error) {
			return s.store.ListAuditEvents(ctx, tenantID, f, p)
		})
}

// PurgeExpired deletes expired tokens and sessions, and what else expires. With
// webhooks on, it warns of the ones that were never sent.
func (s *Service) PurgeExpired(ctx context.Context) (int, error) {
	// Keep a day of history so reuse of a just-expired token is still recognised.
	before := s.now().Add(-24 * time.Hour)
	unsent := 0
	if s.WebhooksEnabled() {
		var err error
		if unsent, err = s.store.CountUnsentWebhooks(ctx, before); err != nil {
			s.log.Error("counting unsent webhooks failed", "error", err) // no reason to keep what expired
		}
	}
	n, err := s.store.DeleteExpired(ctx, before)
	if err == nil && unsent > 0 {
		s.log.Warn("webhook events expired before they could be sent", "count", unsent)
	}
	// These have a retention of their own, which needs no day of history. They are
	// purged also if the rest failed: expired ones still hold field values.
	invitations, ierr := s.store.PurgeInvitations(ctx, s.now())
	return n + invitations, errors.Join(err, ierr)
}

// Profile is the signed-in user as /users/me shows it in every transport:
// the user with the names of their roles and permissions, read live.
type Profile struct {
	*UserView
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

// ProfileETag is the entity tag of a profile. It covers the roles and
// permissions as well as the user, so a role assigned or a permission added
// to a role changes it; UpdateProfile compares If-Match against it.
func ProfileETag(p *Profile) string { return ETag(p) }

// profileOf is u's profile, with u's roles and permissions read now. fields are
// the tenant's fields; they matter only if u has values.
func (s *Service) profileOf(ctx context.Context, u *domain.User, fields *fieldSet) (*Profile, error) {
	roles, perms, err := s.rolesOf(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	if roles == nil {
		roles = []string{}
	}
	if perms == nil {
		perms = []string{}
	}
	view, err := userViewFrom(u, fields.declared)
	if err != nil {
		return nil, err
	}
	return &Profile{UserView: view, Roles: roles, Permissions: perms}, nil
}

// GetProfile is the profile of the principal's user.
func (s *Service) GetProfile(ctx context.Context, p *Principal) (*Profile, error) {
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	fields := &fieldSet{}
	if len(u.Fields) > 0 {
		if fields, err = s.declaredFields(ctx, p.TenantID); err != nil {
			return nil, err
		}
	}
	return s.profileOf(ctx, u, fields)
}

// ProfileInput is what users change about themselves. A nil Name leaves the
// name as it is. Fields are the values of the tenant's fields, as in UserInput.
type ProfileInput struct {
	Name   *string
	Fields map[string]json.RawMessage
}

// UpdateProfile lets a user change their own display name and the fields that
// users may edit. m.IfMatch is compared against the ProfileETag of the profile,
// not the user's tag, and the updated profile is returned.
func (s *Service) UpdateProfile(ctx context.Context, p *Principal, in ProfileInput, m Meta) (*Profile, error) {
	if in.Name == nil && len(in.Fields) == 0 {
		return nil, domain.Invalid("name", "is required")
	}
	return updateUser(ctx, s, p.TenantID, p.UserID, UserInput{Name: in.Name, Fields: in.Fields}, editorUser, m,
		func(u *domain.User, fields *fieldSet) (*Profile, error) { return s.profileOf(ctx, u, fields) })
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
