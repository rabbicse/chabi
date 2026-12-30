package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

var admin = NewSecret(fakechabi.AdminToken)

// groupCall is one method for groups or invitations. ids are the IDs it takes, and %s in the path is where
// each one goes.
type groupCall struct {
	name, method, path, query string
	ids                       []string
	body                      map[string]any
	call                      func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error)
	want                      any
}

func groupCalls() []groupCall {
	const (
		groups = "/api/v1/tenants/%s/groups"
		one    = groups + "/%s"
	)
	at := func(hour int) time.Time { return time.Date(2026, 12, 30, hour, 0, 0, 0, time.UTC) }
	group := Group{ID: "group-1", TenantID: "tenant-1", Name: "support", CreatedAt: at(10).Add(500 * time.Millisecond), UpdatedAt: at(11)}
	described := group
	described.Description = "Answers mail"
	role := Role{ID: "role-1", TenantID: "tenant-1", Name: "editor", Description: "Edits", Permissions: []string{"notes:write"}, CreatedAt: at(10), UpdatedAt: at(11)}
	user := User{ID: "user-1", Email: "ada@example.com", Name: "Ada", EmailVerified: true, Fields: map[string]any{"badge": int64(maxExact)}}
	none := map[string]any{}
	return []groupCall{
		{"CreateGroup", "POST", groups, "", []string{"tenant-1"}, map[string]any{"name": "support", "description": "Answers mail"}, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.CreateGroup(ctx, bearer, ids[0], GroupInput{Name: "support", Description: "Answers mail"})
		}, &described},
		{"ListGroups", "GET", groups, "?limit=50&offset=100", []string{"tenant-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ListGroups(ctx, bearer, ids[0], 50, 100)
		}, []Group{group}},
		{"GetGroup", "GET", one, "", []string{"tenant-1", "group-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.GetGroup(ctx, bearer, ids[0], ids[1])
		}, &group},
		{"UpdateGroup", "PATCH", one, "", []string{"tenant-1", "group-1"}, map[string]any{"description": "Answers mail"}, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.UpdateGroup(ctx, bearer, ids[0], ids[1], GroupUpdate{Description: new("Answers mail")})
		}, &described},
		{"DeleteGroup", "DELETE", one, "", []string{"tenant-1", "group-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.DeleteGroup(ctx, bearer, ids[0], ids[1])
		}, nil},
		{"ListGroupRoles", "GET", one + "/roles", "", []string{"tenant-1", "group-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ListGroupRoles(ctx, bearer, ids[0], ids[1])
		}, []Role{role}},
		{"AssignGroupRole", "PUT", one + "/roles/%s", "", []string{"tenant-1", "group-1", "role-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.AssignGroupRole(ctx, bearer, ids[0], ids[1], ids[2])
		}, nil},
		{"UnassignGroupRole", "DELETE", one + "/roles/%s", "", []string{"tenant-1", "group-1", "role-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.UnassignGroupRole(ctx, bearer, ids[0], ids[1], ids[2])
		}, nil},
		{"ListGroupMembers", "GET", one + "/members", "?limit=100", []string{"tenant-1", "group-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ListGroupMembers(ctx, bearer, ids[0], ids[1], 100, 0)
		}, []User{user}},
		{"AddGroupMember", "PUT", one + "/members/%s", "", []string{"tenant-1", "group-1", "user-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.AddGroupMember(ctx, bearer, ids[0], ids[1], ids[2])
		}, nil},
		{"RemoveGroupMember", "DELETE", one + "/members/%s", "", []string{"tenant-1", "group-1", "user-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.RemoveGroupMember(ctx, bearer, ids[0], ids[1], ids[2])
		}, nil},
		{"ListUserGroups", "GET", "/api/v1/tenants/%s/users/%s/groups", "", []string{"tenant-1", "user-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ListUserGroups(ctx, bearer, ids[0], ids[1])
		}, []Group{group}},
	}
}

func (g groupCall) uri(ids []string) string {
	values := make([]any, len(ids))
	for i, id := range ids {
		values[i] = id
	}
	return fmt.Sprintf(g.path, values...)
}

// withoutRaw is a result without what Chabi sent, which has to be there.
func withoutRaw(t *testing.T, name string, result any) any {
	t.Helper()
	drop := func(raw *json.RawMessage) {
		if !json.Valid(*raw) {
			t.Errorf("%s: Raw is %q", name, *raw)
		}
		*raw = nil
	}
	switch result := result.(type) {
	case *Group:
		drop(&result.Raw)
	case []Group:
		for i := range result {
			drop(&result[i].Raw)
		}
	case *Invitation:
		drop(&result.Raw)
	case []Invitation:
		for i := range result {
			drop(&result[i].Raw)
		}
	case *SentInvitation:
		drop(&result.Invitation.Raw)
		if !json.Valid([]byte(result.Raw.Reveal())) {
			t.Errorf("%s: Raw is not JSON", name)
		}
		result.Raw = Secret{}
	case []Role:
		for i := range result {
			drop(&result[i].Raw)
		}
	case []User:
		for i := range result {
			drop(&result[i].Raw)
		}
	}
	return result
}

func TestGroupCallsAreTheAdministrators(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	ctx := WithForwarded(t.Context(), Forwarded{IP: netip.MustParseAddr("203.0.113.9")})
	basic := strings.TrimPrefix(basicOf(c.ClientID, clientSecret), "Basic ")
	for _, g := range managementCalls() {
		result, err := g.call(ctx, client, admin, g.ids)
		if err != nil {
			t.Errorf("%s: %v", g.name, err)
			continue
		}
		if got := withoutRaw(t, g.name, result); !reflect.DeepEqual(got, g.want) {
			t.Errorf("%s gave %+v, want %+v", g.name, got, g.want)
		}
		requests := c.Requests()
		got := requests[len(requests)-1]
		if want := g.uri(g.ids) + g.query; got.Method != g.method || got.URI != want || !reflect.DeepEqual(got.Body, g.body) {
			t.Errorf("%s sent %s %s with %v, want %s %s with %v", g.name, got.Method, got.URI, got.Body, g.method, want, g.body)
		}
		if header := got.Header.Get("Authorization"); header != "Bearer "+fakechabi.AdminToken {
			t.Errorf("%s was sent with %q", g.name, header)
		}
		if ip := got.Header.Get("X-Forwarded-For"); ip != "203.0.113.9" {
			t.Errorf("%s was sent for %q", g.name, ip)
		}
		noMarker(t, g.name, fmt.Sprint(got.URI, got.Header, got.Body), "CLIENT-SECRET-MARKER", basic, c.ClientID)
	}
	if sent := len(c.Requests()); sent != len(managementCalls()) {
		t.Errorf("%d requests were sent, want %d", sent, len(managementCalls()))
	}
}

// longID is sent as it is: Chabi says what is too long.
var longID = strings.Repeat("x", 4000)

func TestAnIDIsOnePathSegment(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	for _, g := range managementCalls() {
		for i := range g.ids {
			ids := slices.Clone(g.ids)
			for id, escaped := range map[string]string{
				"a/b": "a%2Fb", "a?b": "a%3Fb", "a#b": "a%23b", "a%2Fb": "a%252Fb", `a\b`: "a%5Cb", "a{b}": "a%7Bb%7D", "a b": "a%20b", "\u00e9": "%C3%A9",
				"a..b": "a..b", "...": "...", "a/.b": "a%2F.b", "100%": "100%25", longID: longID,
			} {
				ids[i] = id
				if _, err := g.call(t.Context(), client, admin, ids); err != nil {
					t.Errorf("%s with %q: %v", g.name, ids, err)
					continue
				}
				requests := c.Requests()
				ids[i] = escaped
				if got, want := requests[len(requests)-1].URI, g.uri(ids)+g.query; got != want {
					t.Errorf("%s was sent to %s, want %s", g.name, got, want)
				}
			}
			for _, id := range append(sharedCases(t).IDs.Refused, "\xed\xa0\x80") {
				ids[i] = id
				before := len(c.Requests())
				_, err := g.call(t.Context(), client, admin, ids)
				notSent(t, fmt.Sprintf("%s with %q", g.name, ids), c, before, err, fakechabi.AdminToken)
			}
		}
	}
}

func TestAGroupUpdateSendsOnlyWhatIsGiven(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	const route = "/api/v1/tenants/tenant-1/groups/group-1"
	for _, update := range []struct {
		given GroupUpdate
		want  map[string]any
	}{
		{GroupUpdate{Name: new("help")}, map[string]any{"name": "help"}},
		{GroupUpdate{Description: new("")}, map[string]any{"description": ""}},
		{GroupUpdate{Name: new("help"), Description: new("x")}, map[string]any{"name": "help", "description": "x"}},
		{GroupUpdate{}, map[string]any{}},
	} {
		if _, err := client.UpdateGroup(t.Context(), admin, "tenant-1", "group-1", update.given); err != nil {
			t.Error(err)
		}
		sentTo(t, c, route, update.want)
	}

	if _, err := client.CreateGroup(t.Context(), admin, "tenant-1", GroupInput{Name: "help"}); err != nil {
		t.Error(err)
	}
	sentTo(t, c, "/api/v1/tenants/tenant-1/groups", map[string]any{"name": "help"})
	before := len(c.Requests())
	_, err := client.CreateGroup(t.Context(), admin, "tenant-1", GroupInput{Description: "x"})
	notSent(t, "a group without a name", c, before, err)
	_, err = client.UpdateGroup(t.Context(), admin, "tenant-1", "group-1", GroupUpdate{Name: new(""), Description: new("x")})
	notSent(t, "an update to an empty name", c, before, err)
}

func TestGroupPages(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	for query, page := range map[string][2]int{"": {}, "?limit=7": {7, 0}, "?offset=40": {0, 40}, "?limit=-1&offset=-2": {-1, -2}} {
		_, first := client.ListGroups(t.Context(), admin, "tenant-1", page[0], page[1])
		_, second := client.ListGroupMembers(t.Context(), admin, "tenant-1", "group-1", page[0], page[1])
		if err := errors.Join(first, second); err != nil {
			t.Error(err)
		}
		requests := c.Requests()
		requests = requests[len(requests)-2:]
		if requests[0].URI != "/api/v1/tenants/tenant-1/groups"+query || requests[1].URI != "/api/v1/tenants/tenant-1/groups/group-1/members"+query {
			t.Errorf("%v was sent as %s and %s", page, requests[0].URI, requests[1].URI)
		}
	}

	// The size of a page is no secret: an error may repeat it, and keeps its request ID.
	const route = "/api/v1/tenants/tenant-1/groups"
	c.FailNext(route, 400, fakechabi.Failure{Code: CodeValidationFailed, Message: "limit: 1 is refused"})
	_, err := client.ListGroups(t.Context(), admin, "tenant-1", 1, 2)
	e := failed(t, err, ErrAPI, CodeValidationFailed)
	if !strings.Contains(e.Error(), "limit: 1 is refused") {
		t.Errorf("the error is %q", e)
	}
	answered := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(400, nil, `{"error":{"code":"validation_failed","message":"m"},"meta":{"request_id":"req_123"}}`)}, clientSecret)
	_, err = answered.ListGroups(t.Context(), admin, "tenant-1", 1, 2)
	if e := failed(t, err, ErrAPI, CodeValidationFailed); e.RequestID != "req_123" {
		t.Errorf("the request ID is %q", e.RequestID)
	}
	_, err = answered.CreateGroup(t.Context(), admin, "tenant-1", GroupInput{Name: "help", Description: "e"})
	if e := failed(t, err, ErrAPI, CodeValidationFailed); e.RequestID != "req_123" {
		t.Errorf("after a description of one letter, the request ID is %q", e.RequestID)
	}
}

func TestGroupErrors(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	const route = "/api/v1/tenants/tenant-1/groups"
	for code, call := range map[string]struct {
		route string
		do    func() error
	}{
		CodeGroupLimitReached: {route, func() error {
			_, err := client.CreateGroup(t.Context(), admin, "tenant-1", GroupInput{Name: "g"})
			return err
		}},
		CodeNameTaken: {route, func() error {
			_, err := client.CreateGroup(t.Context(), admin, "tenant-1", GroupInput{Name: "g"})
			return err
		}},
		CodeGroupRoleLimitReached: {route + "/group-1/roles/role-1", func() error {
			return client.AssignGroupRole(t.Context(), admin, "tenant-1", "group-1", "role-1")
		}},
		CodeUserGroupLimitReached: {route + "/group-1/members/user-1", func() error {
			return client.AddGroupMember(t.Context(), admin, "tenant-1", "group-1", "user-1")
		}},
	} {
		c.FailNext(call.route, 409, fakechabi.Failure{Code: code})
		if e := failed(t, call.do(), ErrAPI, code); e.Status != 409 {
			t.Errorf("%s: the status is %d", code, e.Status)
		}
	}
	if CodeGroupLimitReached != "group_limit_reached" || CodeGroupRoleLimitReached != "group_role_limit_reached" || CodeUserGroupLimitReached != "user_group_limit_reached" || CodeNameTaken != "name_taken" {
		t.Error("a code has another text")
	}
}

func TestTheAdministratorsTokenIsInNoError(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	over := func(answer roundTrip) *ConfidentialClient {
		return newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: answer}}, clientSecret)
	}
	repeats := over(func(r *http.Request) (*http.Response, error) {
		said, _ := json.Marshal(r.Header.Get("Authorization"))
		return answerWith(403, `{"error":{"code":"forbidden","message":`+string(said)+`},"meta":{"request_id":`+string(said)+`}}`)(r)
	})
	quotes := over(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("cannot send " + r.Header.Get("Authorization"))
	})
	garbage := over(answerWith(200, `"`+fakechabi.AdminToken+`"`))
	for _, g := range managementCalls() {
		for what, broken := range map[string]*ConfidentialClient{"a server that repeats it": repeats, "a transport that quotes it": quotes, "an answer that is it": garbage} {
			_, err := g.call(t.Context(), broken, admin, g.ids)
			if err == nil {
				t.Errorf("%s, %s: no error", g.name, what)
			}
			noMarkerIn(t, err, fakechabi.AdminToken)
		}
		// Nor when an ID is the token by mistake: the path is in the text of an error.
		for i := range g.ids {
			ids := slices.Clone(g.ids)
			ids[i] = fakechabi.AdminToken
			for _, broken := range []*ConfidentialClient{quotes, over(answerWith(500, "")), over(answerWith(502, "<html>")), over(answerWith(302, ""))} {
				_, err := g.call(t.Context(), broken, admin, ids)
				if err == nil {
					t.Errorf("%s: no error", g.name)
				}
				noMarkerIn(t, err, fakechabi.AdminToken)
			}
		}
		// Without a token nothing is sent: least of all the application's own secret.
		for _, bearer := range []Secret{{}, NewSecret(fakechabi.AdminToken + "\n")} {
			before := len(c.Requests())
			_, err := g.call(t.Context(), client, bearer, g.ids)
			notSent(t, g.name+" without a usable token", c, before, err, fakechabi.AdminToken)
		}
	}
}

func TestAGroupAnswerHasToBeOne(t *testing.T) {
	good := `{"id":"i","tenant_id":"t","name":"n","description":"","created_at":"2026-12-30T10:00:00Z","updated_at":"2026-12-30T10:00:00Z"}`
	for _, g := range groupCalls() {
		if g.want == nil {
			continue
		}
		isList := reflect.TypeOf(g.want).Kind() == reflect.Slice
		answers := []string{`null`, `"MARKER"`, `7`, `{"id":"MARKER"}`, `[{"id":"MARKER"}]`, `[null]`}
		if isList {
			answers = append(answers, `{}`, good)
		} else {
			answers = append(answers, `[]`, "["+good+"]")
			for _, name := range []string{"id", "tenant_id", "name", "created_at", "updated_at"} {
				answers = append(answers, strings.Replace(good, `"`+name+`":`, `"other":`, 1), strings.Replace(good, `"`+name+`":"`, `"`+name+`":7,"x":"`, 1))
			}
			answers = append(answers, strings.Replace(good, "2026-12-30T10:00:00Z", "MARKER", 1), strings.Replace(good, `"description":""`, `"description":7`, 1))
		}
		for _, data := range answers {
			client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(200, nil, `{"data":`+data+`}`)}, clientSecret)
			_, err := g.call(t.Context(), client, admin, g.ids)
			e := failed(t, err, ErrUnavailable, CodeInvalidResponse)
			noMarkerIn(t, e, "MARKER")
		}
		if isList {
			client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(200, nil, `{"data":[]}`)}, clientSecret)
			result, err := g.call(t.Context(), client, admin, g.ids)
			if got := reflect.ValueOf(result); err != nil || got.IsNil() || got.Len() != 0 {
				t.Errorf("%s made %v (%v) of an empty list", g.name, result, err)
			}
		}
	}
}
