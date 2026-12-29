package service

// A machine client is a confidential application that acts on its own, with a
// client-credentials token and no user. Its authority is the roles a tenant
// administrator assigned to it. That authority is read from the database every
// time, never from the shared cache, so a removed role stops counting at once.

import (
	"context"
	"sort"
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
)

var (
	errAppNotConfidential = domain.E(domain.KindInvalid, "not_confidential", "only a confidential application can hold roles")
	errAdminRoleForApp    = domain.E(domain.KindForbidden, "reserved", "the built-in admin role cannot be assigned to an application")
)

// reservedPermission reports whether the name is one of Chabi's own
// permissions, which no machine client holds.
func reservedPermission(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "chabi:") || strings.HasPrefix(lower, "keyora:")
}

// AssignApplicationRole gives a confidential application one of its tenant's
// roles. The built-in admin role is refused. Assigning a role the application
// already holds is not an error.
func (s *Service) AssignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string, m Meta) error {
	app, err := s.store.GetApplication(ctx, tenantID, applicationID)
	if err != nil {
		return err
	}
	if app.Type != domain.AppConfidential {
		return errAppNotConfidential
	}
	r, err := s.store.GetRole(ctx, tenantID, roleID)
	if err != nil {
		return err
	}
	if r.Name == domain.RoleAdmin {
		return errAdminRoleForApp
	}
	if err := s.store.AssignApplicationRole(ctx, tenantID, applicationID, roleID, s.now()); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "application.role.assigned", m, applicationID, map[string]string{"role_id": roleID})
	return nil
}

// UnassignApplicationRole takes a role from an application.
func (s *Service) UnassignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string, m Meta) error {
	if err := s.store.UnassignApplicationRole(ctx, tenantID, applicationID, roleID); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "application.role.unassigned", m, applicationID, map[string]string{"role_id": roleID})
	return nil
}

// ListApplicationRoles lists the roles assigned to an application.
func (s *Service) ListApplicationRoles(ctx context.Context, tenantID, applicationID string) ([]*domain.Role, error) {
	if _, err := s.store.GetApplication(ctx, tenantID, applicationID); err != nil {
		return nil, err
	}
	return s.store.ListApplicationRoles(ctx, tenantID, applicationID)
}

// ApplicationEffectivePermissions lists every permission the application holds
// through its roles, each with the roles that grant it. Chabi's own
// permissions are left out, whatever a role carries. Permissions are sorted by
// name and roles by name. It reads only and writes no audit event.
func (s *Service) ApplicationEffectivePermissions(ctx context.Context, tenantID, applicationID string) ([]domain.EffectivePermission, error) {
	roles, err := s.ListApplicationRoles(ctx, tenantID, applicationID)
	if err != nil {
		return nil, err
	}
	by := map[string][]domain.RoleRef{}
	for _, r := range roles {
		seen := map[string]bool{}
		for _, p := range r.Permissions {
			if seen[p] || reservedPermission(p) {
				continue
			}
			seen[p] = true
			by[p] = append(by[p], domain.RoleRef{ID: r.ID, Name: r.Name})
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
		out = append(out, domain.EffectivePermission{Permission: p, Roles: refs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Permission < out[j].Permission })
	return out, nil
}
