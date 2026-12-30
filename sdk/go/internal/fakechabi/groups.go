package fakechabi

import (
	"net/http"
	"slices"
	"strings"
)

// AdminToken is the only bearer token that the routes of groups and invitations take.
const AdminToken = "ADMIN-TOKEN-MARKER"

// groupRoutes are the routes of groups and of invitations, each with the status and the data of its answer. The
// data is fixed: the fake keeps none of them. "color" is a member that the SDK does not know.
var groupRoutes = map[string]struct {
	status int
	data   func(ids []string, body map[string]any) any
}{
	"POST tenants/*/groups":               {201, func(ids []string, body map[string]any) any { return group(ids[0], "group-1", body) }},
	"GET tenants/*/groups":                {200, groupList},
	"GET tenants/*/groups/*":              {200, oneGroup},
	"PATCH tenants/*/groups/*":            {200, oneGroup},
	"DELETE tenants/*/groups/*":           {204, nil},
	"GET tenants/*/groups/*/roles":        {200, func(ids []string, _ map[string]any) any { return []any{role(ids[0])} }},
	"PUT tenants/*/groups/*/roles/*":      {204, nil},
	"DELETE tenants/*/groups/*/roles/*":   {204, nil},
	"GET tenants/*/groups/*/members":      {200, func([]string, map[string]any) any { return []any{member()} }},
	"PUT tenants/*/groups/*/members/*":    {204, nil},
	"DELETE tenants/*/groups/*/members/*": {204, nil},
	"GET tenants/*/users/*/groups":        {200, groupList},

	"POST tenants/*/invitations":          {201, func(ids []string, body map[string]any) any { return sentInvitation(ids[0], "invitation-1", body) }},
	"GET tenants/*/invitations":           {200, func(ids []string, _ map[string]any) any { return []any{invitation(ids[0], "invitation-1", nil)} }},
	"GET tenants/*/invitations/*":         {200, func(ids []string, _ map[string]any) any { return invitation(ids[0], ids[1], nil) }},
	"DELETE tenants/*/invitations/*":      {204, nil},
	"POST tenants/*/invitations/*/resend": {200, func(ids []string, body map[string]any) any { return sentInvitation(ids[0], ids[1], body) }},
}

func groupList(ids []string, _ map[string]any) any { return []any{group(ids[0], "group-1", nil)} }

func oneGroup(ids []string, body map[string]any) any { return group(ids[0], ids[1], body) }

func group(tenant, id string, body map[string]any) map[string]any {
	data := map[string]any{
		"id": id, "tenant_id": tenant, "name": "support", "description": "", "color": "blue",
		"created_at": "2026-12-30T10:00:00.5Z", "updated_at": "2026-12-30T11:00:00Z",
	}
	for name, value := range body {
		data[name] = value
	}
	return data
}

func role(tenant string) map[string]any {
	return map[string]any{
		"id": "role-1", "tenant_id": tenant, "name": "editor", "description": "Edits", "permissions": []string{"notes:write"}, "color": "red",
		"created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T11:00:00Z",
	}
}

func member() map[string]any {
	return map[string]any{"id": "user-1", "tenant_id": "tenant-1", "email": "ada@example.com", "name": "Ada", "email_verified": true, "status": "active", "fields": map[string]any{"badge": 9007199254740991}}
}

// groups answers a route of groups or of invitations, and is nil for any other. An ID is one segment of the
// path as it was sent, so an encoded slash is a part of it.
func (c *Chabi) groups(r *http.Request, body map[string]any, badBody bool) *answer {
	path, found := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/")
	if !found {
		return nil
	}
	segments, ids := strings.Split(path, "/"), []string{}
	for i := 1; i < len(segments); i += 2 {
		ids, segments[i] = append(ids, segments[i]), "*"
	}
	key := r.Method + " " + strings.Join(segments, "/")
	route, found := groupRoutes[key]
	if !found {
		return nil
	}
	if r.Header.Get("Authorization") != "Bearer "+AdminToken {
		return refuse(401, "unauthenticated", "authentication is required")
	}
	if takesBody := r.Method == http.MethodPost || r.Method == http.MethodPatch; badBody || takesBody != (r.ContentLength != 0) {
		return refuse(400, "invalid_json", "request body must be a valid JSON object: malformed JSON")
	}
	known := invitationMembers[key]
	if known == nil {
		known = []string{"name", "description"}
	}
	for name := range body {
		if !slices.Contains(known, name) {
			return refuse(400, "invalid_json", "request body must be a valid JSON object: unknown field")
		}
	}
	if route.data == nil {
		return &answer{status: route.status}
	}
	return &answer{status: route.status, plain: map[string]any{"data": route.data(ids, body), "meta": map[string]any{"request_id": "req_groups"}}}
}
