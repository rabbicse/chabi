package service

// A machine client is a confidential application that acts on its own, with a
// client-credentials token and no user. Its authority is the roles a tenant
// administrator assigned to it. That authority is read from the database every
// time, never from the shared cache, so a removed role stops counting at once.

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/jwt"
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

// maxScopeBytes is the longest scope parameter that is read at all.
const maxScopeBytes = 4096

// machineAuthority reads what an application may do from its roles as they are
// in the database now: the role names, and the permissions of those roles
// without Chabi's own. Both are sorted and neither is nil.
func (s *Service) machineAuthority(ctx context.Context, tenantID, applicationID string) (roles, perms []string, err error) {
	list, err := s.store.ListApplicationRoles(ctx, tenantID, applicationID)
	if err != nil {
		return nil, nil, err
	}
	roles, perms = []string{}, []string{}
	seen := map[string]bool{}
	for _, r := range list {
		roles = append(roles, r.Name)
		for _, p := range r.Permissions {
			// Filtered here, not only at assignment: a role can be given a
			// reserved permission after the application was given the role.
			if !seen[p] && !reservedPermission(p) {
				seen[p] = true
				perms = append(perms, p)
			}
		}
	}
	sort.Strings(roles)
	sort.Strings(perms)
	return roles, perms, nil
}

// intersect returns the members of a that are in b, in a's order, and nil when
// there are none.
func intersect(a, b []string) []string {
	var out []string
	for _, name := range a {
		if slices.Contains(b, name) {
			out = append(out, name)
		}
	}
	return out
}

// narrowScope returns the names a scope parameter asks for, sorted and without
// duplicates. Every name must be one of held. A name that is unknown, not held
// or malformed, and a parameter that is too long, all give the same
// domain.ErrInvalidScope, so the answer does not say which permissions exist.
func narrowScope(held []string, scope string) ([]string, error) {
	if len(scope) > maxScopeBytes {
		return nil, domain.ErrInvalidScope
	}
	has := make(map[string]bool, len(held))
	for _, p := range held {
		has[p] = true
	}
	asked := []string{}
	seen := map[string]bool{}
	for _, name := range strings.Fields(scope) {
		if !nameRe.MatchString(name) || !has[name] {
			return nil, domain.ErrInvalidScope
		}
		if !seen[name] {
			seen[name] = true
			asked = append(asked, name)
		}
	}
	sort.Strings(asked)
	return asked, nil
}

// ClientCredentialsGrant issues a short-lived token for the application itself,
// with no user and no refresh token, and returns the granted scope.
//
// The authority comes from the roles assigned to the application, read from the
// database. With no scope (empty or only spaces) the token carries the role
// names and every permission of those roles. A scope only narrows: every name
// in it must be a permission the application holds, or the grant fails with
// domain.ErrInvalidScope. A narrowed token carries no roles, because a role
// name promises all of the role's permissions. Chabi's own permissions are
// never included, so the token cannot call Chabi's API.
func (s *Service) ClientCredentialsGrant(ctx context.Context, app *domain.Application, scope string, m Meta) (*Tokens, string, error) {
	roles, granted, err := s.machineAuthority(ctx, app.TenantID, app.ID)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(scope) != "" {
		if granted, err = narrowScope(granted, scope); err != nil {
			return nil, "", err
		}
		roles = nil
	}
	joined := strings.Join(granted, " ")
	now := s.now()
	jkt, err := s.issuanceKey(ctx, app, m, "")
	if err != nil {
		return nil, "", err
	}
	cnf, tokenType := binding(jkt)
	access, err := s.signToken(s.keys.Signer(s.opt.AccessTokenAlg), jwt.Claims{
		Issuer: s.opt.Issuer, Subject: app.ClientID, Audience: jwt.Audience{app.ClientID},
		ExpiresAt: now.Add(time.Duration(app.AccessTokenTTL) * time.Second).Unix(), NotBefore: now.Unix(), IssuedAt: now.Unix(),
		ID: security.NewID(), TenantID: app.TenantID, ClientID: app.ClientID, TokenUse: jwt.UseAccess,
		Roles: roles, Permissions: granted, Scope: joined, Confirmation: cnf,
	})
	if errors.Is(err, domain.ErrTokenTooLarge) {
		who := m
		who.ActorType, who.ActorID = "application", app.ClientID
		s.auditTooLarge(ctx, app, app.ID, who)
	}
	if err != nil {
		return nil, "", err
	}
	var md map[string]string
	if joined != "" {
		// Capped, as the event of a role's permissions is: an application can
		// hold many, and it asks for a token often.
		list, count := auditNames(granted)
		md = map[string]string{"scope": list, "scope_count": itoa(count)}
	}
	m.ActorType, m.ActorID = "application", app.ClientID
	tokens := &Tokens{AccessToken: access, TokenType: tokenType, ExpiresIn: app.AccessTokenTTL}
	s.audit(ctx, app.TenantID, "token.client_credentials", m, app.ID, s.bindingMetadata(ctx, md, m, tokens))
	return tokens, joined, nil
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
	md := map[string]string{"role_id": roleID}
	noteAdminGrant(md, r)
	s.audit(ctx, tenantID, "application.role.assigned", m, applicationID, md)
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
			by[p] = append(by[p], domain.RoleRef{ID: r.ID, Name: r.Name, Direct: true, Groups: []domain.GroupRef{}})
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
