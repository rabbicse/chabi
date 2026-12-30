package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// This file has the operations on groups. They are a tenant administrator's: every method
// takes the access token of one, or Chabi's root key, and sends it as the bearer token in
// place of the client's own identification. Whoever has either controls the tenant, or all of
// Chabi, so keep it on the server. No error and no log of the SDK shows it.
//
// The methods give the "data" of an answer. For its ETag, a request with If-Match, or the
// "meta" of a list, call the route with net/http.

// Group is a set of users of a tenant who all have the roles of the group.
type Group struct {
	ID, TenantID, Name, Description string
	CreatedAt, UpdatedAt            time.Time
	Raw                             json.RawMessage
}

// Role is a role of a tenant, with the names of its permissions.
type Role struct {
	ID, TenantID, Name, Description string
	Permissions                     []string
	CreatedAt, UpdatedAt            time.Time
	Raw                             json.RawMessage
}

// GroupInput is a new group. Description may be empty, and has at most 500 bytes.
type GroupInput struct{ Name, Description string }

// GroupUpdate is a change of a group. A field that is nil keeps its value, and an empty
// Description clears it: GroupUpdate{Description: new("")}. An empty Name is refused.
type GroupUpdate struct{ Name, Description *string }

// CreateGroup makes a group. The name is unique in the tenant (CodeNameTaken), and a tenant has
// at most 500 groups (CodeGroupLimitReached).
func (c *ConfidentialClient) CreateGroup(ctx context.Context, bearer Secret, tenantID string, group GroupInput) (*Group, error) {
	if err := needed(argument{"GroupInput.Name", group.Name}); err != nil {
		return nil, err
	}
	body := members{"name": group.Name}
	body.optional("description", group.Description)
	answer, err := c.manage(ctx, routeCreateGroup, bearer, body, "", argument{"the tenant ID", tenantID})
	if err != nil {
		return nil, err
	}
	return groupOf(answer)
}

// ListGroups gives one page of the tenant's groups, the newest first. A limit of 0 is Chabi's
// default (20), and the most is 100. A page with fewer groups than its limit is the last one.
func (c *ConfidentialClient) ListGroups(ctx context.Context, bearer Secret, tenantID string, limit, offset int) ([]Group, error) {
	answer, err := c.manage(ctx, routeListGroups, bearer, nil, pageQuery(limit, offset), argument{"the tenant ID", tenantID})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of groups", groupOf)
}

// GetGroup gives a group, without its roles and members.
func (c *ConfidentialClient) GetGroup(ctx context.Context, bearer Secret, tenantID, groupID string) (*Group, error) {
	answer, err := c.manage(ctx, routeGetGroup, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID})
	if err != nil {
		return nil, err
	}
	return groupOf(answer)
}

// UpdateGroup changes the fields that are given. The roles and members stay. It overwrites
// what somebody else changed since the group was read.
func (c *ConfidentialClient) UpdateGroup(ctx context.Context, bearer Secret, tenantID, groupID string, update GroupUpdate) (*Group, error) {
	body := members{}
	if update.Name != nil {
		if err := needed(argument{"GroupUpdate.Name", *update.Name}); err != nil {
			return nil, err
		}
		body["name"] = *update.Name
	}
	if update.Description != nil {
		body["description"] = *update.Description
	}
	answer, err := c.manage(ctx, routeUpdateGroup, bearer, body, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID})
	if err != nil {
		return nil, err
	}
	return groupOf(answer)
}

// DeleteGroup deletes a group. Its members stay users, and lose the roles they had only
// through it.
func (c *ConfidentialClient) DeleteGroup(ctx context.Context, bearer Secret, tenantID, groupID string) error {
	_, err := c.manage(ctx, routeDeleteGroup, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID})
	return err
}

// ListGroupRoles gives all roles of a group, sorted by name. There are at most 50.
func (c *ConfidentialClient) ListGroupRoles(ctx context.Context, bearer Secret, tenantID, groupID string) ([]Role, error) {
	answer, err := c.manage(ctx, routeListGroupRoles, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of roles", roleOf)
}

// AssignGroupRole gives a role to every member of a group, those who join later too. It can be
// repeated. A role with the permission chabi:admin makes all of them administrators of the
// tenant. A group has at most 50 roles (CodeGroupRoleLimitReached).
func (c *ConfidentialClient) AssignGroupRole(ctx context.Context, bearer Secret, tenantID, groupID, roleID string) error {
	_, err := c.manage(ctx, routeAssignGroupRole, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID}, argument{"the role ID", roleID})
	return err
}

// UnassignGroupRole takes a role from a group. A member keeps it who also has it directly or
// through another group, and access tokens that were issued keep it until they expire. A second
// time it fails with CodeNotFound.
func (c *ConfidentialClient) UnassignGroupRole(ctx context.Context, bearer Secret, tenantID, groupID, roleID string) error {
	_, err := c.manage(ctx, routeUnassignGroupRole, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID}, argument{"the role ID", roleID})
	return err
}

// ListGroupMembers gives one page of the users in a group, the newest user first. limit and
// offset are as for ListGroups.
func (c *ConfidentialClient) ListGroupMembers(ctx context.Context, bearer Secret, tenantID, groupID string, limit, offset int) ([]User, error) {
	answer, err := c.manage(ctx, routeListGroupMembers, bearer, nil, pageQuery(limit, offset), argument{"the tenant ID", tenantID}, argument{"the group ID", groupID})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of members", userOf)
}

// AddGroupMember puts a user into a group, and so gives them all of its roles: if one has the
// permission chabi:admin, the user becomes an administrator of the tenant. It can be repeated.
// A user is in at most 50 groups (CodeUserGroupLimitReached).
func (c *ConfidentialClient) AddGroupMember(ctx context.Context, bearer Secret, tenantID, groupID, userID string) error {
	_, err := c.manage(ctx, routeAddGroupMember, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID}, argument{"the user ID", userID})
	return err
}

// RemoveGroupMember takes a user out of a group, and with it the roles they had only through
// it. Access tokens that were issued keep them until they expire. A second time it fails with
// CodeNotFound.
func (c *ConfidentialClient) RemoveGroupMember(ctx context.Context, bearer Secret, tenantID, groupID, userID string) error {
	_, err := c.manage(ctx, routeRemoveGroupMember, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the group ID", groupID}, argument{"the user ID", userID})
	return err
}

// ListUserGroups gives all groups a user is in, sorted by name. There are at most 50.
func (c *ConfidentialClient) ListUserGroups(ctx context.Context, bearer Secret, tenantID, userID string) ([]Group, error) {
	answer, err := c.manage(ctx, routeListUserGroups, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the user ID", userID})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of groups", groupOf)
}

// manage calls a route with an administrator's token. ids go into its path, in order.
func (c *ConfidentialClient) manage(ctx context.Context, to route, bearer Secret, body members, query string, ids ...argument) (json.RawMessage, error) {
	// Request takes an empty bearer for none, and would send the client secret instead.
	if err := needed(argument{"the bearer token", bearer.Reveal()}); err != nil {
		return nil, err
	}
	path, err := to.pathFor(ids)
	if err != nil {
		return nil, err
	}
	options := RequestOptions{Bearer: bearer}
	if body != nil {
		options.Body = body
	}
	return c.Request(ctx, to.method, path+query, options)
}

// partOfDots finds a "." or ".." between slashes or backslashes, also when something follows
// that some servers drop, or blanks come before it. escapeOfASCII is what decodes to one
// ASCII character.
var (
	partOfDots    = regexp.MustCompile(`(?:^|[/\\])[\x00-\x20\x7f]*\.\.?(?:[/\\;?#\x00-\x20\x7f]|$)`)
	escapeOfASCII = regexp.MustCompile(`%[0-7][0-9A-Fa-f]`)
)

// segment is an ID as one segment of a path. Any text can be one but these, which a server on
// the way could read as another path, or which no ID has:
//
//   - an empty one, one with a control character, and one that is not UTF-8;
//   - one with a "." or ".." as a part (see partOfDots), as it is or decoded up to three times.
//
// The rule is the same in the Python and the TypeScript SDK. The errors do not show the ID.
func (a argument) segment() (string, error) {
	if err := needed(a); err != nil {
		return "", err
	}
	if !utf8.ValidString(a.value) || strings.ContainsFunc(a.value, unicode.IsControl) {
		return "", errors.New("chabi: " + a.name + " holds a character that cannot be sent")
	}
	text := a.value
	for range 4 {
		if partOfDots.MatchString(text) {
			return "", errors.New("chabi: " + a.name + ` must not have "." or ".." as a part of a path`)
		}
		text = escapeOfASCII.ReplaceAllStringFunc(text, func(escape string) string {
			c, _ := strconv.ParseUint(escape[1:], 16, 8)
			return string(rune(c))
		})
	}
	return url.PathEscape(a.value), nil
}

// pathFor is the path of a route with an ID in place of each {name}. See segment.
func (r route) pathFor(ids []argument) (string, error) {
	path := r.path
	for _, id := range ids {
		segment, err := id.segment()
		if err != nil {
			return "", err
		}
		before, rest, _ := strings.Cut(path, "{") // PathEscape leaves no brace in an ID
		_, after, _ := strings.Cut(rest, "}")
		path = before + segment + after
	}
	return path, nil
}

// pageQuery leaves out what is 0. Chabi refuses what is out of range.
func pageQuery(limit, offset int) string {
	query := url.Values{}
	if limit != 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	if offset != 0 {
		query.Set("offset", strconv.Itoa(offset))
	}
	if len(query) == 0 {
		return ""
	}
	return "?" + query.Encode()
}

// date is a time as Chabi writes it (RFC 3339), which has to be there.
func (a *answer) date(name string) time.Time {
	var t time.Time
	if !a.read(name, &t) {
		a.fail(name)
	}
	return t
}

func groupOf(raw json.RawMessage) (*Group, error) {
	from := answerOf(raw, "the group")
	group := &Group{
		ID: from.text("id"), TenantID: from.text("tenant_id"), Name: from.text("name"), Description: from.optional("description"),
		CreatedAt: from.date("created_at"), UpdatedAt: from.date("updated_at"), Raw: raw,
	}
	if from.err != nil {
		return nil, from.err
	}
	return group, nil
}

func roleOf(raw json.RawMessage) (*Role, error) {
	from := answerOf(raw, "the role")
	role := &Role{
		ID: from.text("id"), TenantID: from.text("tenant_id"), Name: from.text("name"), Description: from.optional("description"),
		Permissions: from.texts("permissions"), CreatedAt: from.date("created_at"), UpdatedAt: from.date("updated_at"), Raw: raw,
	}
	if from.err != nil {
		return nil, from.err
	}
	return role, nil
}

// listOf reads a list, each entry with one. An empty list is not nil.
func listOf[T any](raw json.RawMessage, what string, one func(json.RawMessage) (*T, error)) ([]T, error) {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		from := &answer{}
		from.fail(what)
		return nil, from.err
	}
	list := make([]T, 0, len(entries))
	for _, entry := range entries {
		read, err := one(entry)
		if err != nil {
			return nil, err
		}
		list = append(list, *read)
	}
	return list, nil
}
