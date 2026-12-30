package graphqlapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

const (
	invitationFields = `id tenantId email name status roleIds groupIds fields invitedByType invitedBy mailed userId expiresAt createdAt updatedAt closedAt`

	createInvitation = `mutation($t: ID!, $e: String!, $n: String, $r: [ID!], $g: [ID!], $f: UserFields, $x: Int, $s: Boolean) {
		createInvitation(tenantId: $t, email: $e, name: $n, roleIds: $r, groupIds: $g, fields: $f, expiresInSeconds: $x, sendEmail: $s) {
			invitation { ` + invitationFields + ` } token } }`
	resendInvitation = `mutation($t: ID!, $i: ID!, $x: Int, $s: Boolean) {
		resendInvitation(tenantId: $t, id: $i, expiresInSeconds: $x, sendEmail: $s) { invitation { ` + invitationFields + ` } token } }`
	revokeInvitation = `mutation($t: ID!, $i: ID!) { revokeInvitation(tenantId: $t, id: $i) }`
	getInvitation    = `query($t: ID!, $i: ID!) { invitation(tenantId: $t, id: $i) { ` + invitationFields + ` } }`
	listInvitations  = `query($t: ID!, $st: String, $limit: Int, $offset: Int, $cursor: String) {
		invitations(tenantId: $t, status: $st, limit: $limit, offset: $offset, cursor: $cursor) { items { ` + invitationFields + ` } total limit offset nextCursor } }`

	inspectInvitation = `mutation($token: String!, $clientId: String, $clientSecret: String) {
		inspectInvitation(token: $token, clientId: $clientId, clientSecret: $clientSecret) { tenantName email name expiresAt } }`
	acceptInvitation = `mutation($token: String!, $password: String!, $name: String, $fields: UserFields, $clientId: String, $clientSecret: String) {
		acceptInvitation(token: $token, password: $password, name: $name, fields: $fields, clientId: $clientId, clientSecret: $clientSecret) {
			id tenantId email name status emailVerified fields etag } }`
	startOpaqueInvitationMutation = `mutation($token: String!, $name: String, $fields: UserFields, $registrationRequest: String!, $clientId: String, $clientSecret: String) {
		startOpaqueInvitation(token: $token, name: $name, fields: $fields, registrationRequest: $registrationRequest, clientId: $clientId, clientSecret: $clientSecret) {
			registrationId registrationResponse expiresIn } }`
	finishOpaqueInvitationMutation = `mutation($token: String!, $registrationId: String!, $record: String!, $clientId: String, $clientSecret: String) {
		finishOpaqueInvitation(token: $token, registrationId: $registrationId, record: $record, clientId: $clientId, clientSecret: $clientSecret) {
			id tenantId email name status emailVerified fields etag } }`

	invitee = "grace@example.com"
)

// invite invites an address as root, without a mail, and returns the ID of the
// invitation and its token. extra are more variables of createInvitation.
func (h *harness) invite(tenantID, email string, extra M) (id, token string) {
	h.t.Helper()
	v := M{"t": tenantID, "e": email, "s": false}
	maps.Copy(v, extra)
	r := h.ok(h.gql(adminKey, createInvitation, v))
	return r.str("createInvitation.invitation.id"), r.str("createInvitation.token")
}

func (h *harness) accept(client, token string, extra M) result {
	h.t.Helper()
	v := M{"token": token, "password": password}
	maps.Copy(v, extra)
	return h.gql(client, acceptInvitation, v)
}

// mailedToken is the invitation token in the last mail to an address.
func (h *harness) mailedToken(email string) string {
	h.t.Helper()
	msg, ok := h.env.Mail.Last(email)
	if !ok || !strings.Contains(msg.Body, "chi_") {
		h.t.Fatal("no mail with an invitation")
	}
	return strings.Fields(msg.Body[strings.Index(msg.Body, "chi_"):])[0]
}

// permissionsOf are the names of a user's effective permissions.
func (h *harness) permissionsOf(tenantID, userID string) []string {
	h.t.Helper()
	r := h.ok(h.gql(adminKey, userPermissions, M{"t": tenantID, "u": userID}))
	var out []string
	for _, p := range r.at("effectivePermissions").([]any) {
		out = append(out, p.(M)["permission"].(string))
	}
	return out
}

func TestInvitationsOverGraphQL(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, adminID)
	h.closeSignUp(tid) // an invitation is the way in
	h.userField(tid, "badge", "integer", "admin", false)
	h.userField(tid, "nick", "string", "user", true)
	h.userField(tid, "old", "string", "user", true)
	for _, p := range []string{"doc:read", "doc:write"} {
		h.ok(h.gql(adminKey, `mutation($t: ID!, $n: String!) { createPermission(tenantId: $t, name: $n) { id } }`, M{"t": tid, "n": p}))
	}
	role := func(name, permission string) string {
		return h.ok(h.gql(adminKey, `mutation($t: ID!, $n: String!, $p: [String!]) { createRole(tenantId: $t, name: $n, permissions: $p) { id } }`,
			M{"t": tid, "n": name, "p": []string{permission}})).str("createRole.id")
	}
	editor, staff := role("editor", "doc:write"), h.group(tid, "staff")
	h.ok(h.gql(adminKey, assignGroupRole, M{"t": tid, "g": staff, "r": role("viewer", "doc:read")}))

	// An administrator invites. Chabi mails the token, so the answer has none.
	made := h.ok(h.gql(admin, createInvitation, M{"t": tid, "e": " Grace@Example.com ", "n": "Grace", "r": []string{editor, editor}, "g": []string{staff},
		"f": json.RawMessage(`{"badge": 9007199254740991, "old": "by admin"}`)}))
	const c = "createInvitation.invitation."
	id := made.str(c + "id")
	if made.str(c+"tenantId") != tid || made.str(c+"email") != invitee || made.str(c+"name") != "Grace" || made.str(c+"status") != "pending" ||
		!slices.Equal(stringsOf(made.at(c+"roleIds")), []string{editor}) || !slices.Equal(stringsOf(made.at(c+"groupIds")), []string{staff}) ||
		!strings.Contains(made.Raw, `"badge":9007199254740991`) || made.str(c+"fields.old") != "by admin" ||
		made.str(c+"invitedByType") != "user" || made.str(c+"invitedBy") != adminID || made.at(c+"mailed") != true ||
		made.at(c+"userId") != nil || made.at(c+"closedAt") != nil || made.str(c+"createdAt") != made.str(c+"updatedAt") {
		t.Fatalf("created: %s", made.Raw)
	}
	if want := h.env.Clock.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339); made.str(c+"expiresAt") != want {
		t.Fatalf("expires at %s, want %s", made.str(c+"expiresAt"), want)
	}
	token := h.mailedToken(invitee)
	one, list := h.ok(h.gql(admin, getInvitation, M{"t": tid, "i": id})), h.ok(h.gql(admin, listInvitations, M{"t": tid}))
	if list.size("invitations.items") != 1 || list.num("invitations.total") != 1 {
		t.Fatalf("list: %s", list.Raw)
	}
	for _, f := range strings.Fields(invitationFields) {
		want, _ := json.Marshal(made.at(c + f))
		for path, r := range map[string]result{"invitation.": one, "invitations.items.0.": list} {
			if got, _ := json.Marshal(r.at(path + f)); string(got) != string(want) {
				t.Errorf("%s%s is %s, not %s", path, f, got, want)
			}
		}
	}
	for what, r := range map[string]result{"the mailed answer": made, "get": one, "list": list} {
		if strings.Contains(r.Raw, "chi_") {
			t.Errorf("%s has the token: %s", what, r.Raw)
		}
	}
	if made.at("createInvitation.token") != nil {
		t.Errorf("the answer has a token: %s", made.Raw)
	}

	// The person looks, as often as they like, and accepts.
	for range 2 {
		seen := h.ok(h.gql(client, inspectInvitation, M{"token": token}))
		if seen.str("inspectInvitation.tenantName") != "acme" || seen.str("inspectInvitation.email") != invitee ||
			seen.str("inspectInvitation.name") != "Grace" || seen.str("inspectInvitation.expiresAt") != made.str(c+"expiresAt") {
			t.Fatalf("inspect: %s", seen.Raw)
		}
	}
	h.env.Clock.Advance(time.Minute)
	got := h.ok(h.accept(client, token, M{"fields": M{"nick": "Bo", "old": nil}}))
	const a = "acceptInvitation."
	uid := got.str(a + "id")
	if got.str(a+"tenantId") != tid || got.str(a+"email") != invitee || got.str(a+"name") != "Grace" || got.str(a+"status") != "active" ||
		got.at(a+"emailVerified") != true || !strings.Contains(got.Raw, `"fields":{"nick":"Bo"}`) || strings.Contains(got.Raw, "badge") {
		t.Fatalf("accepted: %s", got.Raw)
	}
	perms := h.permissionsOf(tid, uid)
	if !slices.Equal(perms, []string{"doc:read", "doc:write"}) {
		t.Errorf("permissions %v", perms)
	}
	if r := h.ok(h.gql(adminKey, `query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u) { fields } }`, M{"t": tid, "u": uid})); !strings.Contains(r.Raw, `"badge":9007199254740991`) || strings.Contains(r.Raw, "old") {
		t.Errorf("stored values: %s", r.Raw)
	}
	me := h.ok(h.gql(client, loginMutation, M{"email": invitee, "password": password}))
	h.ok(h.gql(me.str("login.tokens.accessToken"), `{ me { user { id } } }`, nil))
	closed := h.ok(h.gql(admin, getInvitation, M{"t": tid, "i": id}))
	if closed.str("invitation.status") != "accepted" || closed.str("invitation.userId") != uid || closed.str("invitation.closedAt") == "" ||
		!strings.Contains(closed.Raw, `"fields":{}`) {
		t.Errorf("after the acceptance: %s", closed.Raw)
	}
	h.fails(h.accept(client, token, nil), "invalid_verification_token")
	h.fails(h.gql(client, inspectInvitation, M{"token": token}), "invalid_verification_token")
	h.fails(h.gql(admin, resendInvitation, M{"t": tid, "i": id}), "invitation_closed")
	h.fails(h.gql(admin, revokeInvitation, M{"t": tid, "i": id}), "invitation_closed")

	// Without a mail the answer has the token, and must not be stored. The person
	// can send another name.
	byHand := h.ok(h.gql(adminKey, createInvitation, M{"t": tid, "e": "heidi@example.com", "n": "Heidi", "s": false, "x": 3600}))
	hid, first := byHand.str(c+"id"), byHand.str("createInvitation.token")
	if !strings.HasPrefix(first, "chi_") || byHand.at(c+"mailed") != false || byHand.str(c+"invitedByType") != "root" || byHand.Header.Get("Cache-Control") != "no-store" ||
		byHand.size(c+"roleIds") != 0 || byHand.size(c+"groupIds") != 0 || !strings.Contains(byHand.Raw, `"fields":{}`) {
		t.Fatalf("by hand: %v %s", byHand.Header, byHand.Raw)
	}
	if _, sent := h.env.Mail.Last("heidi@example.com"); sent {
		t.Error("a mail was sent")
	}
	h.env.Clock.Advance(2 * time.Hour)
	// The administrator's access token has expired too.
	admin = h.ok(h.gql(client, loginMutation, M{"email": "admin@example.com", "password": password})).str("login.tokens.accessToken")
	h.fails(h.gql(client, inspectInvitation, M{"token": first}), "invalid_verification_token")
	if r := h.ok(h.gql(admin, listInvitations, M{"t": tid, "st": "expired"})); r.size("invitations.items") != 1 || r.str("invitations.items.0.status") != "expired" {
		t.Errorf("expired: %s", r.Raw)
	}
	again := h.ok(h.gql(admin, resendInvitation, M{"t": tid, "i": hid, "x": 7200, "s": false}))
	second := again.str("resendInvitation.token")
	if second == first || again.str("resendInvitation.invitation.id") != hid || again.str("resendInvitation.invitation.status") != "pending" ||
		again.str("resendInvitation.invitation.invitedBy") != adminID || again.Header.Get("Cache-Control") != "no-store" ||
		again.str("resendInvitation.invitation.expiresAt") != h.env.Clock.Now().Add(2*time.Hour).Format(time.RFC3339) {
		t.Errorf("resent: %s", again.Raw)
	}
	h.fails(h.accept(client, first, nil), "invalid_verification_token")
	if r := h.ok(h.accept(client, second, M{"name": "H."})); r.str(a+"name") != "H." || r.at(a+"emailVerified") != false {
		t.Errorf("a name of the person's own: %s", r.Raw)
	}
	// A resend mails unless it is told not to.
	iid, old := h.invite(tid, "ivan@example.com", nil)
	if r := h.ok(h.gql(admin, resendInvitation, M{"t": tid, "i": iid})); r.at("resendInvitation.token") != nil || strings.Contains(r.Raw, "chi_") || r.at("resendInvitation.invitation.mailed") != true {
		t.Errorf("a mailed resend: %s", r.Raw)
	}
	mailed := h.mailedToken("ivan@example.com")
	if mailed == old {
		t.Error("the resend kept the token")
	}
	// Revoked: the record stays, the token does not work.
	if r := h.ok(h.gql(admin, revokeInvitation, M{"t": tid, "i": iid})); r.at("revokeInvitation") != true {
		t.Errorf("revoke: %s", r.Raw)
	}
	h.fails(h.accept(client, mailed, nil), "invalid_verification_token")
	for status, n := range map[string]int{"pending": 0, "expired": 0, "accepted": 2, "revoked": 1} {
		if r := h.ok(h.gql(admin, listInvitations, M{"t": tid, "st": status})); r.num("invitations.total") != n || r.size("invitations.items") != n {
			t.Errorf("%s: %s", status, r.Raw)
		}
	}
	h.fails(h.gql(admin, listInvitations, M{"t": tid, "st": "open"}), "validation_failed")

	// The pages.
	all := h.ok(h.gql(admin, listInvitations, M{"t": tid}))
	var cursor any
	for i := range 3 {
		r := h.ok(h.gql(admin, listInvitations, M{"t": tid, "limit": 1, "cursor": cursor}))
		if r.size("invitations.items") != 1 || r.str("invitations.items.0.id") != all.str(fmt.Sprintf("invitations.items.%d.id", i)) || r.num("invitations.total") != 3 {
			t.Fatalf("page %d: %s", i, r.Raw)
		}
		if cursor = r.at("invitations.nextCursor"); (cursor == nil) != (i == 2) {
			t.Fatalf("page %d next cursor %v", i, cursor)
		}
	}
	h.fails(h.gql(admin, listInvitations, M{"t": tid, "limit": 101}), "validation_failed")
	h.fails(h.gql(admin, listInvitations, M{"t": tid, "cursor": ""}), "validation_failed")
}

// Every refusal has the code of the service, and names what is wrong.
func TestInvitationCodes(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	otherTenant, otherClient := h.tenant("beta")
	h.user(client, "ada@example.com")
	h.ok(h.gql(adminKey, createUserField, M{"t": tid, "n": "team", "l": "Team", "ty": "string", "o": []string{"red", "blue"}, "e": "user", "r": true}))
	h.userField(tid, "rating", "integer", "admin", false)
	foreignRole, foreignGroup := h.adminRole(otherTenant), h.group(otherTenant, "staff")
	id, token := h.invite(tid, invitee, nil)

	create := func(v M) result {
		v = maps.Clone(v)
		v["t"] = tid
		if v["e"] == nil {
			v["e"] = "new@example.com"
		}
		return h.gql(adminKey, createInvitation, v)
	}
	for key, v := range map[string]M{
		"email": {"e": "nobody"}, "name": {"n": "a\nb"}, "role_ids": {"r": []string{foreignRole}}, "group_ids": {"g": []string{foreignGroup}},
		"fields.team": {"f": M{"team": "green-canary"}},
	} {
		h.refusedOn(create(v), key, "green-canary")
	}
	// The lifetime is refused by its name in REST, as every detail is.
	for _, seconds := range []int{0, 3599, 2592001} {
		h.refusedOn(create(M{"x": seconds}), "expires_in_seconds", "")
		h.refusedOn(h.gql(adminKey, resendInvitation, M{"t": tid, "i": id, "x": seconds}), "expires_in_seconds", "")
	}
	h.fails(create(M{"e": "ada@example.com"}), "email_taken")
	for _, q := range []string{getInvitation, resendInvitation, revokeInvitation} {
		h.fails(h.gql(adminKey, q, M{"t": tid, "i": "unknown"}), "not_found")
		h.fails(h.gql(adminKey, q, M{"t": otherTenant, "i": id}), "not_found")
	}

	// A refused password, name or value does not use the token up. A field for
	// administrators is to the person one that does not exist.
	red := M{"team": "red"}
	h.refusedOn(h.accept(client, token, M{"password": "short", "fields": red}), "password", "")
	h.refusedOn(h.accept(client, token, M{"name": "a\nb", "fields": red}), "name", "")
	h.refusedOn(h.accept(client, token, nil), "fields.team", "")
	h.refusedOn(h.accept(client, token, M{"fields": M{"team": "green-canary"}}), "fields.team", "green-canary")
	hidden, unknown := h.accept(client, token, M{"fields": M{"team": "red", "rating": 5}}), h.accept(client, token, M{"fields": M{"team": "red", "nosuch": 5}})
	h.refusedOn(hidden, "fields.rating", "")
	if x, y := hidden.Errors[0], unknown.Errors[0]; x.Message != y.Message || x.Extensions.Details["fields.rating"] != y.Extensions.Details["fields.nosuch"] {
		t.Errorf("a hidden field is told from none: %s and %s", hidden.Raw, unknown.Raw)
	}

	// The client is identified as for register, before the token is looked at, and
	// a good token of another tenant is one that is unknown.
	cid, secret, _ := strings.Cut(client, ":")
	spa := h.publicApp(tid)
	for name, doc := range map[string]string{"inspectInvitation": inspectInvitation, "acceptInvitation": acceptInvitation} {
		v := func(extra M) M {
			out := M{"token": token}
			if doc == acceptInvitation {
				out["password"] = "short" // so that nothing is accepted
			}
			maps.Copy(out, extra)
			return out
		}
		h.fails(h.gql("", doc, v(nil)), "invalid_client")
		h.fails(h.gql(cid+":wrong", doc, v(nil)), "invalid_client")
		h.fails(h.gql("", doc, v(M{"clientId": spa}), "Origin", "https://evil.example"), "origin_not_allowed")
		wrong, foreign := h.fails(h.gql(client, doc, v(M{"token": "chi_x"})), "invalid_verification_token"), h.fails(h.gql(otherClient, doc, v(nil)), "invalid_verification_token")
		if wrong.Errors[0].Message != foreign.Errors[0].Message || len(foreign.Errors[0].Extensions.Details) != 0 {
			t.Errorf("%s tells another tenant's token from none: %s and %s", name, foreign.Raw, wrong.Raw)
		}
	}
	h.ok(h.gql("", inspectInvitation, M{"token": token, "clientId": cid, "clientSecret": secret}))
	h.ok(h.gql("", inspectInvitation, M{"token": token, "clientId": spa}, "Origin", opaqueOrigin))

	// The address got an account meanwhile.
	h.ok(h.gql(adminKey, `mutation($t: ID!, $e: String!, $p: String!) { createUser(tenantId: $t, email: $e, password: $p) { id } }`,
		M{"t": tid, "e": invitee, "p": password}))
	h.fails(h.accept(client, token, M{"fields": red}), "email_taken")
	h.fails(h.gql(adminKey, resendInvitation, M{"t": tid, "i": id}), "email_taken")
}

// busyStore answers as MongoDB does while an acceptance is under way.
type busyStore struct {
	store.Store
	err error
}

func (s *busyStore) CreateInvitation(ctx context.Context, i *domain.Invitation) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return s.Store.CreateInvitation(ctx, i)
}

func (s *busyStore) ResendInvitation(ctx context.Context, i *domain.Invitation, hash string) error {
	if s.err != nil {
		return s.err
	}
	return s.Store.ResendInvitation(ctx, i, hash)
}

func (s *busyStore) RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error {
	if s.err != nil {
		return s.err
	}
	return s.Store.RevokeInvitation(ctx, tenantID, id, at)
}

func (s *busyStore) AcceptInvitation(ctx context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	if s.err != nil {
		return store.InvitationOutcome{}, s.err
	}
	return s.Store.AcceptInvitation(ctx, a)
}

func TestInvitationInProgress(t *testing.T) {
	busy := &busyStore{Store: memory.New()}
	h := newHarness(t, func(s *setup) { s.Store = busy })
	tid, client := h.tenant("acme")
	id, token := h.invite(tid, invitee, nil)
	busy.err = store.ErrInvitationBusy
	h.fails(h.gql(adminKey, createInvitation, M{"t": tid, "e": invitee}), "invitation_in_progress")
	h.fails(h.gql(adminKey, resendInvitation, M{"t": tid, "i": id}), "invitation_in_progress")
	h.fails(h.gql(adminKey, revokeInvitation, M{"t": tid, "i": id}), "invitation_in_progress")
	h.fails(h.accept(client, token, nil), "invitation_in_progress")
	busy.err = domain.ErrConflict
	h.fails(h.gql(adminKey, createInvitation, M{"t": tid, "e": invitee}), "conflict")
}

// The management fields are for the root key and the tenant's administrators. A
// refused call changes nothing and mails nothing.
func TestInvitationAccess(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	otherTenant, otherClient := h.tenant("beta")
	otherID, other, _ := h.user(otherClient, "admin@example.com")
	h.makeAdmin(otherTenant, otherID)
	id, token := h.invite(tid, invitee, nil)
	machine := h.ok(h.gql(client, machineToken, M{"in": M{"grantType": "CLIENT_CREDENTIALS"}})).str("token.accessToken")
	groupsSay := h.gql(machine, listGroups, M{"t": tid}).codes()
	if len(groupsSay) != 1 {
		t.Fatalf("a machine client lists groups: %v", groupsSay)
	}

	before := h.ok(h.gql(adminKey, listInvitations, M{"t": tid})).Raw
	for _, q := range []struct {
		query string
		vars  M
	}{
		{createInvitation, M{"e": "evil@example.com"}}, {listInvitations, nil}, {getInvitation, M{"i": id}},
		{resendInvitation, M{"i": id}}, {revokeInvitation, M{"i": id}},
	} {
		v := M{"t": tid}
		maps.Copy(v, q.vars)
		h.fails(h.gql("", q.query, v), "unauthenticated")
		h.fails(h.gql(access, q.query, v), "forbidden")
		h.fails(h.gql(other, q.query, v), "forbidden")
		h.fails(h.gql(machine, q.query, v), groupsSay[0])
		if v["i"] != nil {
			v["t"] = otherTenant
			h.fails(h.gql(other, q.query, v), "not_found")
		}
	}
	if after := h.ok(h.gql(adminKey, listInvitations, M{"t": tid})).Raw; after != before {
		t.Errorf("a refused call changed the invitations:\nbefore %s\nafter  %s", before, after)
	}
	for _, email := range []string{invitee, "evil@example.com"} {
		if _, sent := h.env.Mail.Last(email); sent {
			t.Errorf("a refused call mailed %s", email)
		}
	}
	h.ok(h.gql(client, inspectInvitation, M{"token": token}))

	// The rights of the sender count when the person accepts.
	h.makeAdmin(tid, uid)
	made := h.ok(h.gql(access, createInvitation, M{"t": tid, "e": "eve@example.com", "r": []string{h.adminRole(tid)}, "s": false}))
	h.ok(h.gql(client, inspectInvitation, M{"token": made.str("createInvitation.token")}))
	h.ok(h.gql(adminKey, `mutation($t: ID!, $u: ID!, $r: ID!) { unassignRole(tenantId: $t, userId: $u, roleId: $r) }`, M{"t": tid, "u": uid, "r": h.adminRole(tid)}))
	h.fails(h.gql(client, inspectInvitation, M{"token": made.str("createInvitation.token")}), "invalid_verification_token")
	h.fails(h.accept(client, made.str("createInvitation.token"), nil), "invalid_verification_token")
}

func (e *opaqueEnv) startInvitation(auth, token string, extra M) result {
	e.t.Helper()
	v := M{"token": token, "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}
	maps.Copy(v, extra)
	return e.gql(auth, startOpaqueInvitationMutation, v)
}

func (e *opaqueEnv) finishInvitation(auth, token, id, record string) result {
	e.t.Helper()
	return e.gql(auth, finishOpaqueInvitationMutation, M{"token": token, "registrationId": id, "record": record})
}

func TestOPAQUEInvitationOverGraphQL(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	e.closeSignUp(e.tenant)
	e.userField(e.tenant, "nick", "string", "user", true)
	e.userField(e.tenant, "old", "string", "user", true)
	e.userField(e.tenant, "rating", "integer", "admin", false)
	id, token := e.invite(e.tenant, invitee, M{"n": "Grace", "r": []string{e.adminRole(e.tenant)}, "f": M{"old": "by admin", "rating": 5}})
	e.note("invitation token", token)

	e.fails(e.startInvitation(e.client, "chi_x", nil), "invalid_verification_token")
	e.refusedOn(e.startInvitation(e.client, token, M{"fields": M{"nick": 5}}), "fields.nick", "")
	e.refusedOn(e.startInvitation(e.client, token, M{"name": "a\nb"}), "name", "")
	reg, record := e.registered("startOpaqueInvitation", e.startInvitation(e.client, token, M{"name": "G.", "fields": M{"nick": "Bo", "old": nil}}))
	// The registration belongs to its token.
	_, second := e.invite(e.tenant, "heidi@example.com", nil)
	e.fails(e.finishInvitation(e.client, second, reg, record), "invalid_input")
	e.fails(e.finishInvitation(e.client, "chi_x", reg, record), "invalid_verification_token")

	const f = "finishOpaqueInvitation."
	r := e.ok(e.finishInvitation(e.client, token, reg, record))
	if r.str(f+"email") != invitee || r.str(f+"name") != "G." || r.str(f+"tenantId") != e.tenant || r.at(f+"emailVerified") != false ||
		!strings.Contains(r.Raw, `"fields":{"nick":"Bo"}`) || strings.Contains(r.Raw, "rating") {
		t.Fatalf("accepted: %s", r.Raw)
	}
	if got := e.permissionsOf(e.tenant, r.str(f+"id")); !slices.Equal(got, []string{"chabi:admin"}) {
		t.Errorf("permissions %v", got)
	}
	if r := e.ok(e.gql(adminKey, getInvitation, M{"t": e.tenant, "i": id})); r.str("invitation.status") != "accepted" {
		t.Errorf("the invitation: %s", r.Raw)
	}
	e.signIn(invitee)
	e.fails(e.finishInvitation(e.client, token, reg, record), "invalid_verification_token")
	e.fails(e.startInvitation(e.client, token, nil), "invalid_verification_token")
	for kind, values := range e.seen {
		for _, v := range values {
			if strings.Contains(e.logs.String(), v) {
				t.Errorf("the log has a %s", kind)
			}
		}
	}
}

// personCall is one of the four calls of the invited person, on an invitation
// whose token is given.
type personCall struct {
	name string
	call func(e *opaqueEnv, token string) result
}

// personCalls are all four. The registration of the finish is made up, so only
// what comes before it can be told apart.
var personCalls = []personCall{
	{"inspectInvitation", func(e *opaqueEnv, token string) result { return e.gql(e.client, inspectInvitation, M{"token": token}) }},
	{"acceptInvitation", func(e *opaqueEnv, token string) result { return e.accept(e.client, token, nil) }},
	{"startOpaqueInvitation", func(e *opaqueEnv, token string) result { return e.startInvitation(e.client, token, nil) }},
	{"finishOpaqueInvitation", func(e *opaqueEnv, token string) result {
		return e.finishInvitation(e.client, token, "x", pake.EncodeText([]byte("rec:x")))
	}},
}

// Only the check of the client stops a disabled tenant or application, so every
// field has to make it.
func TestInvitationDisabledTenantOrApplication(t *testing.T) {
	const (
		tenantStatus = `mutation($t: ID!, $s: String!) { updateTenant(id: $t, status: $s) { status } }`
		appStatus    = `mutation($t: ID!, $a: ID!, $s: String!) { updateApplication(tenantId: $t, id: $a, input: {status: $s}) { status } }`
	)
	e := newOpaqueEnv(t, true, nil)
	app := e.ok(e.gql(adminKey, `query($t: ID!) { applications(tenantId: $t) { items { id } } }`, M{"t": e.tenant})).str("applications.items.0.id")
	_, token := e.invite(e.tenant, invitee, nil)
	for what, set := range map[string]func(on bool){
		"tenant": func(on bool) {
			e.ok(e.gql(adminKey, tenantStatus, M{"t": e.tenant, "s": map[bool]string{true: "active", false: "suspended"}[on]}))
		},
		"application": func(on bool) {
			e.ok(e.gql(adminKey, appStatus, M{"t": e.tenant, "a": app, "s": map[bool]string{true: "active", false: "disabled"}[on]}))
		},
	} {
		set(false)
		for _, p := range personCalls {
			if r := p.call(e, token); len(r.Errors) != 1 || r.codeAt(p.name) != "invalid_client" || r.at(p.name) != nil {
				t.Errorf("%s, %s disabled: got %s, want invalid_client", p.name, what, r.Raw)
			}
		}
		set(true)
	}
	// Nothing was used up, and nobody was created.
	e.ok(e.gql(e.client, inspectInvitation, M{"token": token}))
	e.ok(e.accept(e.client, token, nil))
}

// One request cannot try many tokens under aliases: each use of a field counts.
func TestAliasedInvitationMutationsAreThrottled(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	record := pake.EncodeText([]byte("rec:x"))
	request := pake.EncodeText(paketest.RegistrationRequest())
	for name, use := range map[string]string{
		"inspectInvitation":      `inspectInvitation(token: "chi_x") { email }`,
		"acceptInvitation":       `acceptInvitation(token: "chi_x", password: "` + password + `") { id }`,
		"startOpaqueInvitation":  `startOpaqueInvitation(token: "chi_x", registrationRequest: "` + request + `") { registrationId }`,
		"finishOpaqueInvitation": `finishOpaqueInvitation(token: "chi_x", registrationId: "x", record: "` + record + `") { id }`,
	} {
		limited := *e.harness
		limited.srv = e.serve(func(s *setup) { s.API.Limiter = fixedLimiter(3) })
		doc := "mutation {"
		for i := range 8 {
			doc += fmt.Sprintf(" a%d: %s", i, use)
		}
		r, got := limited.gql(e.client, doc+" }", nil), map[string]int{}
		for i := range 8 {
			got[r.codeAt(fmt.Sprintf("a%d", i))]++
		}
		if got["invalid_verification_token"] != 3 || got["rate_limited"] != 5 {
			t.Errorf("%s: %v, want 3 answered and 5 refused", name, got)
		}
	}
}

// setInvitationToken makes a token of the test's own the one that opens a
// pending invitation.
func (h *harness) setInvitationToken(tenantID, id, token string) {
	h.t.Helper()
	ctx := context.Background()
	inv, err := h.env.Store.GetInvitation(ctx, tenantID, id, h.env.Clock.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	old := inv.TokenHash
	inv.TokenHash = security.HashToken(token)
	if err := h.env.Store.ResendInvitation(ctx, inv, old); err != nil {
		h.t.Fatal(err)
	}
}

// hasPieceOf reports whether text has any six characters in a row of what
// follows the prefix of the token.
func hasPieceOf(text, token string) bool {
	body := strings.TrimPrefix(token, "chi_")
	for i := range len(body) - 5 {
		if strings.Contains(text, body[i:i+6]) {
			return true
		}
	}
	return false
}

// Only a token is masked: a name that has its prefix inside stays readable.
func TestErrorsKeepNamesThatLookLikeATokenInside(t *testing.T) {
	h := newHarness(t, nil)
	for name, query := range map[string]string{
		"machi_name":    `mutation { inspectInvitation(token: "x", machi_name: "x") { email } }`,
		"tai_chi_level": `mutation { inspectInvitation(token: "x") { tai_chi_level } }`,
	} {
		if r := h.gql("", query, nil); r.codes()[0] != "invalid_query" || !strings.Contains(r.Errors[0].Message, `"`+name+`"`) {
			t.Errorf("%s is not named: %s", name, r.Raw)
		}
	}
}

// A token is a secret: whatever is wrong with a request, no error repeats it and
// no log line has it.
func TestInvitationTokenIsInNoErrorAndNoLog(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	id, _ := e.invite(e.tenant, invitee, nil)
	const token = "chi_Qw3-Er_T6yUi-Op_As9Df-Gh_Jk2Lz-Xc_Vb7Nm-Q_W"
	e.setInvitationToken(e.tenant, id, token)
	// A bare word cannot have a "-".
	word := strings.ReplaceAll(token, "-", "_")
	leaked := func(text string) bool { return hasPieceOf(text, token) || hasPieceOf(text, word) }
	check := func(what string, r result, code string) {
		t.Helper()
		if len(r.Errors) == 0 || r.Errors[0].Extensions.Code != code {
			t.Errorf("%s: got %s, want %s", what, r.Raw, code)
		}
		if leaked(r.Raw) {
			t.Errorf("%s: the answer repeats the token: %s", what, r.Raw)
		}
		if leaked(e.logs.String()) {
			t.Fatalf("%s: the log has the token", what)
		}
	}

	// What the engine refuses.
	quoted := `"` + token + `"`
	documents := map[string]string{
		"a list":                   `inspectInvitation(token: [` + quoted + `]) { email }`,
		"an object":                `inspectInvitation(token: {a: ` + quoted + `}) { email }`,
		"a string too many":        `inspectInvitation(token: ` + quoted + ` ` + quoted + `) { email }`,
		"no name":                  `inspectInvitation(` + quoted + `) { email }`,
		"a string for a selection": `inspectInvitation(token: "x") { ` + quoted + ` }`,
		"in a Boolean":             `inspectInvitation(token: "x") { email @include(if: ` + quoted + `) }`,
		"in an Int":                `createInvitation(tenantId: "x", email: "x", expiresInSeconds: ` + quoted + `) { token }`,
		"in an enum":               `token(input: {grantType: ` + quoted + `}) { accessToken }`,
		"in an input":              `token(input: ` + quoted + `) { accessToken }`,
		"in the fields":            `acceptInvitation(token: ` + quoted + `, password: "p", fields: ` + quoted + `) { id }`,
		"an unknown field":         `acceptInvitation(token: ` + quoted + `, password: "p") { nosuch }`,
		"after a line break":       `inspectInvitation(token: ["token:\n` + token + `"]) { email }`,
		"a line break, misplaced":  `inspectInvitation("token:\n` + token + `") { email }`,
		"after a hard space":       `inspectInvitation(token: ["token:\u00a0` + token + `"]) { email }`,
		"in a link":                `inspectInvitation(token: ["https://app.example.com/join?t=` + token + `"]) { email }`,
	}
	for what, doc := range documents {
		check(what, e.gql(e.client, "mutation { "+doc+" }", nil), "invalid_query")
	}
	check("a bare word", e.gql(e.client, `mutation { inspectInvitation(token: `+word+`) { email } }`, nil), "invalid_query")
	for what, v := range map[string]any{"a list": []string{token}, "an object": M{"a": token}, "a list of lists": []any{[]string{token}}} {
		for name, doc := range map[string]string{"inspectInvitation": inspectInvitation, "acceptInvitation": acceptInvitation,
			"startOpaqueInvitation": startOpaqueInvitationMutation, "finishOpaqueInvitation": finishOpaqueInvitationMutation} {
			check(name+" with a variable that is "+what, e.gql(e.client, doc,
				M{"token": v, "password": "p", "registrationRequest": "x", "registrationId": "x", "record": "x"}), "invalid_query")
		}
	}
	for _, typ := range []string{"Int", "Boolean", "Float", "GrantType", "TokenInput", "[Int!]"} {
		check("a variable of type "+typ, e.gql(e.client, `mutation($x: `+typ+`) { inspectInvitation(token: $x) { email } }`, M{"x": token}), "invalid_query")
	}
	check("the operation's name", e.post(e.client, "application/json",
		strings.NewReader(`{"operationName": `+quoted+`, "query": "mutation A { logout } mutation B { logout }"}`)), "invalid_query")
	check("not JSON", e.post(e.client, "application/json", strings.NewReader(`{"query": `+quoted)), "invalid_json")

	// What the service refuses.
	check("a wrong password", e.accept(e.client, token, M{"password": "short"}), "validation_failed")
	check("a wrong value", e.accept(e.client, token, M{"fields": M{"nosuch": token}}), "validation_failed")
	check("the token as the registration", e.finishInvitation(e.client, token, token, pake.EncodeText([]byte("rec:x"))), "invalid_input")
	check("the token as the request", e.startInvitation(e.client, token, M{"registrationRequest": token + "="}), "invalid_input")
	check("no client", e.gql("", inspectInvitation, M{"token": token}), "invalid_client")
	check("one letter more", e.gql(e.client, inspectInvitation, M{"token": token + "x"}), "invalid_verification_token")
	e.ok(e.accept(e.client, token, nil))
	check("a used token", e.gql(e.client, inspectInvitation, M{"token": token}), "invalid_verification_token")

	// Nothing is served from an address, and the log of the refusal has no query.
	res, err := http.Get(e.srv.URL + "/graphql?query=" + url.QueryEscape(`mutation { inspectInvitation(token: `+quoted+`) { email } }`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 405 || leaked(e.logs.String()) || !strings.Contains(e.logs.String(), `"msg":"request"`) {
		t.Errorf("GET: %d, or the log has the token, or no request was logged", res.StatusCode)
	}
}

// Every way a token is made, handed over and used, and neither the log nor the
// audit trail has it or its hash.
func TestInvitationTokensAreNotLoggedOverGraphQL(t *testing.T) {
	audits := &auditStore{Store: memory.New()}
	e := newOpaqueEnv(t, true, func(s *setup) { s.Store = audits })
	tokens := map[string]string{}
	id, first := e.invite(e.tenant, invitee, nil)
	tokens["created"] = first
	resend := func(v M) result {
		v["t"], v["i"] = e.tenant, id
		return e.ok(e.gql(adminKey, resendInvitation, v))
	}
	tokens["resent"] = resend(M{"s": false}).str("resendInvitation.token")
	resend(M{})
	tokens["mailed by a resend"] = e.mailedToken(invitee)
	for _, p := range personCalls {
		e.fails(p.call(e, first), "invalid_verification_token") // replaced
	}
	mailed := tokens["mailed by a resend"]
	e.ok(e.gql(e.client, inspectInvitation, M{"token": mailed}))
	e.fails(e.accept(e.client, mailed, M{"password": "short"}), "validation_failed")
	e.ok(e.accept(e.client, mailed, nil))

	e.ok(e.gql(adminKey, createInvitation, M{"t": e.tenant, "e": "heidi@example.com"}))
	other := e.mailedToken("heidi@example.com")
	tokens["mailed by a create"] = other
	reg, record := e.registered("startOpaqueInvitation", e.startInvitation(e.client, other, nil))
	e.ok(e.finishInvitation(e.client, other, reg, record))

	logs, trail := e.logs.String(), audits.all()
	if !strings.Contains(logs, `"msg":"request"`) || strings.Count(trail, "Type:invitation.accepted") != 2 {
		t.Fatal("the log or the audit trail lacks what was done, so the check would prove nothing")
	}
	for where, text := range map[string]string{"log": logs, "audit trail": trail} {
		for how, token := range tokens {
			if strings.Contains(text, token) || strings.Contains(text, security.HashToken(token)) {
				t.Errorf("the %s has the %s token or its hash", where, how)
			}
		}
	}
}

// An answer with a token must not be kept for a retry, so there is no key to
// ask for one.
func TestInvitationsTakeNoIdempotencyKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	id, token := h.invite(tid, invitee, nil)
	for _, q := range []string{
		`mutation($t: ID!) { createInvitation(tenantId: $t, email: "new@example.com", idempotencyKey: "k") { token } }`,
		`mutation($t: ID!, $id: ID!) { resendInvitation(tenantId: $t, id: $id, idempotencyKey: "k") { token } }`,
	} {
		if r := h.gql(adminKey, q, vars(q, tid, "", id)); len(r.Errors) == 0 || r.Errors[0].Extensions.Code != "invalid_query" || r.Data != nil {
			t.Errorf("%s: got %s, want invalid_query", q, r.Raw)
		}
	}
	if l := h.ok(h.gql(adminKey, listInvitations, M{"t": tid})); l.num("invitations.total") != 1 {
		t.Errorf("a refused create invited: %s", l.Raw)
	}
	h.ok(h.gql(client, inspectInvitation, M{"token": token})) // not resent
}

// restData is the data of a REST answer that must succeed.
func (h *harness) restData(method, path, auth string, body M) M {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	if id, secret, ok := strings.Cut(auth, ":"); ok {
		req.SetBasicAuth(id, secret)
	} else {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct{ Data M }
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode > 299 || out.Data == nil {
		h.t.Fatalf("%s %s: %d %v", method, path, res.StatusCode, err)
	}
	return out.Data
}

// sameValues wants the members of an object in GraphQL to be those of REST, with
// its names in camelCase. What REST leaves out is null.
func sameValues(t *testing.T, what string, got any, want M) {
	t.Helper()
	g, _ := got.(M)
	camel := M{}
	for name, v := range want {
		parts := strings.Split(name, "_")
		for i, p := range parts[1:] {
			parts[i+1] = strings.ToUpper(p[:1]) + p[1:]
		}
		camel[strings.Join(parts, "")] = v
	}
	for name, v := range g {
		if _, ok := camel[name]; !ok && v == nil {
			camel[name] = nil
		}
	}
	x, _ := json.Marshal(g)
	y, _ := json.Marshal(camel)
	if len(g) == 0 || string(x) != string(y) {
		t.Errorf("%s differs\nGraphQL: %s\nREST:    %s", what, x, y)
	}
}

func TestInvitationsAnswerAsREST(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	h, tid := e.harness, e.tenant
	h.userField(tid, "nick", "string", "user", true)
	h.userField(tid, "rating", "integer", "admin", false)
	_, plain, _ := h.user(e.client, "ada@example.com")
	list := "/api/v1/tenants/" + tid + "/invitations"
	const auth, opaque = "/api/v1/auth/invitations/", "/api/v1/auth/opaque/invitation/"
	extra := M{"n": "Grace", "g": []string{h.group(tid, "staff")}, "r": []string{h.adminRole(tid)}, "f": M{"nick": "Bo", "rating": 5}}
	id, token := h.invite(tid, invitee, extra)
	other, otherToken := h.invite(tid, "heidi@example.com", extra)

	// The same record and the same person, read over both.
	read := func(when, id string) {
		t.Helper()
		sameValues(t, when, h.ok(h.gql(adminKey, getInvitation, M{"t": tid, "i": id})).at("invitation"), h.restData("GET", list+"/"+id, adminKey, nil))
	}
	read("a pending invitation", id)
	sameValues(t, "inspect", h.ok(h.gql(e.client, inspectInvitation, M{"token": token})).at("inspectInvitation"),
		h.restData("POST", auth+"inspect", e.client, M{"token": token}))

	// Management refusals.
	for _, c := range []struct {
		what, code, auth string
		query            string
		vars             M
		method, path     string
		body             M
	}{
		{"create by a user", "forbidden", plain, createInvitation, M{"e": "x@example.com"}, "POST", list, M{"email": "x@example.com"}},
		{"create for nobody", "validation_failed", adminKey, createInvitation, M{"e": "nobody"}, "POST", list, M{"email": "nobody"}},
		{"create, too short", "validation_failed", adminKey, createInvitation, M{"e": "x@example.com", "x": 60}, "POST", list, M{"email": "x@example.com", "expires_in_seconds": 60}},
		{"create, unknown role", "validation_failed", adminKey, createInvitation, M{"e": "x@example.com", "r": []string{"x"}}, "POST", list, M{"email": "x@example.com", "role_ids": []string{"x"}}},
		{"create, unknown group", "validation_failed", adminKey, createInvitation, M{"e": "x@example.com", "g": []string{"x"}}, "POST", list, M{"email": "x@example.com", "group_ids": []string{"x"}}},
		{"create, unknown field", "validation_failed", adminKey, createInvitation, M{"e": "x@example.com", "f": M{"nosuch": 1}}, "POST", list, M{"email": "x@example.com", "fields": M{"nosuch": 1}}},
		{"create, taken", "email_taken", adminKey, createInvitation, M{"e": "ada@example.com"}, "POST", list, M{"email": "ada@example.com"}},
		{"list, status", "validation_failed", adminKey, listInvitations, M{"st": "open"}, "GET", list + "?status=open", nil},
		{"list, limit", "validation_failed", adminKey, listInvitations, M{"limit": 101}, "GET", list + "?limit=101", nil},
		{"list by nobody", "unauthenticated", "", listInvitations, M{}, "GET", list, nil},
		{"get", "not_found", adminKey, getInvitation, M{"i": "x"}, "GET", list + "/x", nil},
		{"resend, too long", "validation_failed", adminKey, resendInvitation, M{"i": id, "x": 2592001}, "POST", list + "/" + id + "/resend", M{"expires_in_seconds": 2592001}},
		{"resend", "not_found", adminKey, resendInvitation, M{"i": "x"}, "POST", list + "/x/resend", M{}},
		{"revoke", "not_found", adminKey, revokeInvitation, M{"i": "x"}, "DELETE", list + "/x", nil},
	} {
		t.Run(c.what, func(t *testing.T) {
			sub := *h
			sub.t = t
			c.vars["t"] = tid
			sub.sameAsREST(sub.gql(c.auth, c.query, c.vars), c.code, sub.rest(c.method, c.path, c.auth, c.body))
		})
	}

	// The person's refusals.
	request, record := pake.EncodeText(paketest.RegistrationRequest()), pake.EncodeText([]byte("rec:x"))
	for _, c := range []struct {
		what, code, client string
		query              string
		vars               M
		path               string
		body               M
	}{
		{"inspect", "invalid_verification_token", e.client, inspectInvitation, M{"token": "chi_x"}, auth + "inspect", M{"token": "chi_x"}},
		{"inspect by nobody", "invalid_client", "", inspectInvitation, M{"token": token}, auth + "inspect", M{"token": token}},
		{"accept", "invalid_verification_token", e.client, acceptInvitation, M{"token": "chi_x", "password": "p"}, auth + "accept", M{"token": "chi_x", "password": "p"}},
		{"accept, password", "validation_failed", e.client, acceptInvitation, M{"token": token, "password": "p"}, auth + "accept", M{"token": token, "password": "p"}},
		{"accept, name", "validation_failed", e.client, acceptInvitation, M{"token": token, "password": password, "name": "a\nb"}, auth + "accept", M{"token": token, "password": password, "name": "a\nb"}},
		{"accept, hidden field", "validation_failed", e.client, acceptInvitation, M{"token": token, "password": password, "fields": M{"rating": 1}}, auth + "accept", M{"token": token, "password": password, "fields": M{"rating": 1}}},
		{"start", "invalid_verification_token", e.client, startOpaqueInvitationMutation, M{"token": "chi_x", "registrationRequest": request}, opaque + "start", M{"token": "chi_x", "registration_request": request}},
		{"start, encoding", "invalid_input", e.client, startOpaqueInvitationMutation, M{"token": token, "registrationRequest": "+/"}, opaque + "start", M{"token": token, "registration_request": "+/"}},
		{"start, field", "validation_failed", e.client, startOpaqueInvitationMutation, M{"token": token, "registrationRequest": request, "fields": M{"nick": 1}}, opaque + "start", M{"token": token, "registration_request": request, "fields": M{"nick": 1}}},
		{"finish", "invalid_verification_token", e.client, finishOpaqueInvitationMutation, M{"token": "chi_x", "registrationId": "x", "record": record}, opaque + "finish", M{"token": "chi_x", "registration_id": "x", "record": record}},
		{"finish, registration", "invalid_input", e.client, finishOpaqueInvitationMutation, M{"token": token, "registrationId": "x", "record": record}, opaque + "finish", M{"token": token, "registration_id": "x", "record": record}},
	} {
		t.Run(c.what, func(t *testing.T) {
			sub := *h
			sub.t = t
			sub.sameAsREST(sub.gql(c.client, c.query, c.vars), c.code, sub.rest("POST", c.path, c.client, c.body))
		})
	}

	// Accepted once over each, by two persons with the same invitation.
	mine := h.ok(h.accept(e.client, token, nil))
	theirs := h.restData("POST", auth+"accept", e.client, M{"token": otherToken, "password": password})
	for g, r := range map[string]string{"tenantId": "tenant_id", "name": "name", "status": "status", "emailVerified": "email_verified", "fields": "fields"} {
		x, _ := json.Marshal(mine.at("acceptInvitation." + g))
		if y, _ := json.Marshal(theirs[r]); string(x) != string(y) {
			t.Errorf("accept: %s is %s, in REST %s", g, x, y)
		}
	}
	read("accepted over GraphQL", id)
	read("accepted over REST", other)
	for _, path := range []string{id, other} {
		h.sameAsREST(h.gql(adminKey, resendInvitation, M{"t": tid, "i": path}), "invitation_closed", h.rest("POST", list+"/"+path+"/resend", adminKey, M{}))
		h.sameAsREST(h.gql(adminKey, revokeInvitation, M{"t": tid, "i": path}), "invitation_closed", h.rest("DELETE", list+"/"+path, adminKey, nil))
	}
	gone, _ := h.invite(tid, "ivan@example.com", nil)
	h.ok(h.gql(adminKey, revokeInvitation, M{"t": tid, "i": gone}))
	read("a revoked invitation", gone)
}
