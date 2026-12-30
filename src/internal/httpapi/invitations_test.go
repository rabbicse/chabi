package httpapi_test

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

const (
	inspectPath       = "/api/v1/auth/invitations/inspect"
	acceptPath        = "/api/v1/auth/invitations/accept"
	opaqueInviteStart = "/api/v1/auth/opaque/invitation/start"
	opaqueInviteEnd   = "/api/v1/auth/opaque/invitation/finish"

	invitee = "grace@example.com"
	spaURL  = "https://app.example.com"
)

// heldStore answers every write of an invitation with err while it is set, as a
// store does in which another call is accepting the invitation.
type heldStore struct {
	store.Store
	err error
}

func (s *heldStore) CreateInvitation(ctx context.Context, inv *domain.Invitation) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return s.Store.CreateInvitation(ctx, inv)
}

func (s *heldStore) ResendInvitation(ctx context.Context, inv *domain.Invitation, oldHash string) error {
	if s.err != nil {
		return s.err
	}
	return s.Store.ResendInvitation(ctx, inv, oldHash)
}

func (s *heldStore) RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error {
	if s.err != nil {
		return s.err
	}
	return s.Store.RevokeInvitation(ctx, tenantID, id, at)
}

func (s *heldStore) AcceptInvitation(ctx context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	if s.err != nil {
		return store.InvitationOutcome{}, s.err
	}
	return s.Store.AcceptInvitation(ctx, a)
}

// inviteWorld is a tenant that has closed sign-up, with an administrator, a role,
// a group, a hidden and a visible field, and OPAQUE on. client is its confidential
// application and spa the client ID of a public one.
type inviteWorld struct {
	*opaqueHarness
	held                           *heldStore
	base, list, spa                string
	adminID, access, role, groupID string
}

func newInviteWorld(t *testing.T) *inviteWorld {
	t.Helper()
	w := &inviteWorld{opaqueHarness: newOPAQUEHarness(t, true, nil)}
	w.held = &heldStore{Store: w.audits.Store}
	w.audits.Store = w.held
	w.base = "/api/v1/tenants/" + w.tenantID
	w.list = w.base + "/invitations"
	w.spa = w.expect(w.do("POST", w.base+"/applications", adminKey,
		M{"name": "spa", "type": "public", "allowed_origins": []string{spaURL}}), 201, "").get(t, "client_id")
	w.adminID, w.access, _ = w.user(w.client, "admin@example.com")
	w.makeAdmin(w.tenantID, w.adminID)
	w.expect(w.do("POST", w.base+"/permissions", adminKey, M{"name": "docs:read"}), 201, "")
	w.role = w.expect(w.do("POST", w.base+"/roles", adminKey, M{"name": "reader", "permissions": []string{"docs:read"}}), 201, "").get(t, "id")
	w.groupID = w.expect(w.do("POST", w.base+"/groups", adminKey, M{"name": "crew"}), 201, "").get(t, "id")
	w.declareCanaries(w.tenantID)
	w.closeSignUp(w.tenantID)
	return w
}

// invited is the data of the answer to a create or a resend.
type invited struct {
	Invitation map[string]any `json:"invitation"`
	Token      *string        `json:"token"`
}

func (i invited) id() string { id, _ := i.Invitation["id"].(string); return id }

// invite invites the address and returns the invitation's ID and its token,
// which Chabi does not mail.
func (w *inviteWorld) invite(email string, extra M) (id, token string) {
	w.t.Helper()
	body := M{"email": email, "send_email": false}
	maps.Copy(body, extra)
	got := data[invited](w.t, w.expect(w.do("POST", w.list, w.access, body), 201, ""))
	if got.Token == nil || !strings.HasPrefix(*got.Token, "chi_") {
		w.t.Fatalf("no token in %+v", got)
	}
	w.note("invitation token", *got.Token)
	return got.id(), *got.Token
}

var mailedTokenRe = regexp.MustCompile(`chi_[A-Za-z0-9_-]+`)

// mailedToken is the token in the last mail to the address.
func (w *inviteWorld) mailedToken(email string) string {
	w.t.Helper()
	m, ok := w.env.Mail.Last(email)
	token := mailedTokenRe.FindString(m.Body)
	if !ok || token == "" {
		w.t.Fatalf("no token was mailed to %s", email)
	}
	w.note("invitation token", token)
	return token
}

func (w *inviteWorld) inspect(token string) response {
	return w.do("POST", inspectPath, w.client, M{"token": token})
}

func (w *inviteWorld) accept(token string, extra M) response {
	body := M{"token": token, "password": password}
	maps.Copy(body, extra)
	return w.do("POST", acceptPath, w.client, body)
}

func (w *inviteWorld) get(id string) map[string]any {
	w.t.Helper()
	return data[map[string]any](w.t, w.expect(w.do("GET", w.list+"/"+id, w.access, nil), 200, ""))
}

// wantSecretAnswer wants an answer that no cache keeps and that has no tag.
func wantSecretAnswer(t *testing.T, what string, r response) {
	t.Helper()
	if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("ETag") != "" {
		t.Errorf("%s: Cache-Control %q and ETag %q, want no-store and no tag", what, r.Header.Get("Cache-Control"), r.Header.Get("ETag"))
	}
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }

// TestInvitationsOverREST follows one invitation from the create to the first
// sign-in of the person, while sign-up is closed.
func TestInvitationsOverREST(t *testing.T) {
	w := newInviteWorld(t)
	if r := w.expect(w.do("GET", w.list, w.access, nil), 200, ""); string(r.Body.Data) != "[]" {
		t.Fatalf("want an empty list: %s", r.Raw)
	}

	made := w.expect(w.do("POST", w.list, w.access, M{"email": " Grace@Example.com ", "name": "Grace", "role_ids": []string{w.role, w.role},
		"group_ids": []string{w.groupID}, "fields": bothValues(), "expires_in_seconds": 3600}), 201, "")
	wantSecretAnswer(t, "create", made)
	inv := data[invited](t, made)
	now := w.env.Clock.Now()
	want := map[string]any{"id": inv.id(), "tenant_id": w.tenantID, "email": invitee, "name": "Grace", "status": "pending",
		"role_ids": []any{w.role}, "group_ids": []any{w.groupID}, "fields": map[string]any(bothValues()),
		"invited_by_type": "user", "invited_by": w.adminID, "mailed": true,
		"expires_at": stamp(now.Add(time.Hour)), "created_at": stamp(now), "updated_at": stamp(now)}
	if inv.id() == "" || !reflect.DeepEqual(inv.Invitation, want) {
		t.Fatalf("created %v\nwant    %v", inv.Invitation, want)
	}
	if strings.Contains(made.Raw, `"token"`) {
		t.Errorf("a mailed token is in the answer: %s", made.Raw)
	}
	token, one := w.mailedToken(invitee), w.list+"/"+inv.id()

	// Neither the token nor its hash is in what an administrator reads later.
	for what, r := range map[string]response{"create": made, "list": w.do("GET", w.list, w.access, nil), "get": w.do("GET", one, w.access, nil)} {
		if strings.Contains(r.Raw, "chi_") || strings.Contains(r.Raw, token) || strings.Contains(r.Raw, security.HashToken(token)) {
			t.Errorf("%s shows the token: %s", what, r.Raw)
		}
	}
	list := w.expect(w.do("GET", w.list, w.access, nil), 200, "")
	if got := data[[]map[string]any](t, list); len(got) != 1 || !reflect.DeepEqual(got[0], want) || list.Body.Meta.Pagination.Total != 1 {
		t.Errorf("list: %s", list.Raw)
	}
	if got := w.get(inv.id()); !reflect.DeepEqual(got, want) {
		t.Errorf("get: %v", got)
	}

	// The person reads it, as often as they like, and sees only this.
	for range 2 {
		seen := data[map[string]any](t, w.expect(w.inspect(token), 200, ""))
		if !reflect.DeepEqual(seen, map[string]any{"tenant_name": "acme", "email": invitee, "name": "Grace", "expires_at": want["expires_at"]}) {
			t.Fatalf("inspect: %v", seen)
		}
	}

	// A refusal does not use it up. The fields that only administrators set stay.
	w.expect(w.accept(token, M{"password": "short"}), 400, "validation_failed")
	w.env.Clock.Advance(time.Minute)
	accepted := w.expect(w.accept(token, M{"name": "Grace H", "fields": M{visibleName: "mine"}}), 201, "")
	wantSecretAnswer(t, "accept", accepted)
	seesHidden(t, accepted)
	user := accepted.get(t, "id")
	if accepted.get(t, "email") != invitee || accepted.get(t, "name") != "Grace H" || !strings.Contains(accepted.Raw, `"email_verified":true`) ||
		fieldsIn(t, accepted) != `{"visible_note":"mine"}` || strings.Contains(accepted.Raw, "access_token") {
		t.Errorf("accepted: %s", accepted.Raw)
	}
	stored := w.expect(w.do("GET", w.base+"/users/"+user, w.access, nil), 200, "")
	if fieldsIn(t, stored) != `{"hidden_note":"HIDDEN-CANARY","visible_note":"mine"}` {
		t.Errorf("stored: %s", stored.Raw)
	}
	for path, id := range map[string]string{"/roles": w.role, "/groups": w.groupID} {
		if got := data[[]named](t, w.expect(w.do("GET", w.base+"/users/"+user+path, w.access, nil), 200, "")); len(got) != 1 || got[0].ID != id {
			t.Errorf("%s of the user: %+v", path, got)
		}
	}
	w.expect(w.do("POST", "/api/v1/auth/login", w.client, M{"email": invitee, "password": password}), 200, "")

	// It is closed, for the person and for the administrator.
	closed := stamp(w.env.Clock.Now())
	maps.Copy(want, map[string]any{"status": "accepted", "fields": map[string]any{}, "user_id": user, "updated_at": closed, "closed_at": closed})
	if got := w.get(inv.id()); !reflect.DeepEqual(got, want) {
		t.Errorf("after the acceptance: %v\nwant %v", got, want)
	}
	w.expect(w.inspect(token), 400, "invalid_verification_token")
	w.expect(w.accept(token, nil), 400, "invalid_verification_token")
	w.expect(w.do("DELETE", one, w.access, nil), 409, "invitation_closed")
	w.expect(w.do("POST", one+"/resend", w.access, M{}), 409, "invitation_closed")
	w.expect(w.do("POST", w.list, w.access, M{"email": invitee}), 409, "email_taken")
}

// TestInvitationTokenHandedOver: the caller gets the token only when they ask for
// it, each resend ends the one before, and a revoked invitation stays listed.
func TestInvitationTokenHandedOver(t *testing.T) {
	w := newInviteWorld(t)
	made := w.expect(w.do("POST", w.list, adminKey, M{"email": invitee, "send_email": false}), 201, "")
	wantSecretAnswer(t, "create", made)
	inv := data[invited](t, made)
	if inv.Token == nil || *inv.Token == "" || inv.Invitation["mailed"] != false || inv.Invitation["invited_by_type"] != "root" {
		t.Fatalf("created: %s", made.Raw)
	}
	for _, none := range []string{`"role_ids":[]`, `"group_ids":[]`, `"fields":{}`, `"name":""`} {
		if !strings.Contains(made.Raw, none) {
			t.Errorf("no %s in %s", none, made.Raw)
		}
	}
	if _, mailed := w.env.Mail.Last(invitee); mailed {
		t.Error("the token was mailed as well")
	}
	first, one := *inv.Token, w.list+"/"+inv.id()
	resend := func(body any) (invited, response) {
		t.Helper()
		w.env.Clock.Advance(time.Minute)
		r := w.expect(w.do("POST", one+"/resend", w.access, body), 200, "")
		wantSecretAnswer(t, "resend", r)
		return data[invited](t, r), r
	}

	second, _ := resend(M{"send_email": false, "expires_in_seconds": 7200})
	if second.Token == nil || *second.Token == first || second.id() != inv.id() || second.Invitation["invited_by"] != w.adminID ||
		second.Invitation["expires_at"] != stamp(w.env.Clock.Now().Add(2*time.Hour)) {
		t.Fatalf("resent: %+v", second)
	}
	w.expect(w.inspect(first), 400, "invalid_verification_token")
	w.expect(w.inspect(*second.Token), 200, "")
	for what, body := range map[string]any{"no body": nil, "an empty object": M{}, "nulls": M{"expires_in_seconds": nil, "send_email": nil}} {
		third, r := resend(body)
		if strings.Contains(r.Raw, "chi_") || strings.Contains(r.Raw, `"token"`) || third.Invitation["mailed"] != true ||
			third.Invitation["expires_at"] != stamp(w.env.Clock.Now().Add(7*24*time.Hour)) {
			t.Errorf("resent with %s: %s", what, r.Raw)
		}
		w.expect(w.inspect(w.mailedToken(invitee)), 200, "")
	}
	w.expect(w.inspect(*second.Token), 400, "invalid_verification_token")

	last := w.mailedToken(invitee)
	if r := w.expect(w.do("DELETE", one, w.access, nil), 204, ""); r.Raw != "" {
		t.Errorf("a revocation has a body: %s", r.Raw)
	}
	w.expect(w.inspect(last), 400, "invalid_verification_token")
	if got := w.get(inv.id()); got["status"] != "revoked" || got["closed_at"] == nil || got["user_id"] != nil {
		t.Errorf("revoked: %v", got)
	}
}

func TestInvitationList(t *testing.T) {
	w := newInviteWorld(t)
	ids := map[string]string{}
	add := func(status string, ttl int) string {
		w.env.Clock.Advance(time.Second)
		id, token := w.invite(status+"@example.com", M{"expires_in_seconds": ttl, "fields": bothValues()})
		ids[status] = id
		return token
	}
	add("expired", 3600)
	w.expect(w.accept(add("accepted", 86400), nil), 201, "")
	add("revoked", 86400)
	w.expect(w.do("DELETE", w.list+"/"+ids["revoked"], adminKey, nil), 204, "")
	add("pending", 86400)
	w.env.Clock.Advance(time.Hour)

	page := func(query string) ([]string, response) {
		t.Helper()
		r := w.expect(w.do("GET", w.list+query, adminKey, nil), 200, "")
		var got []string
		for _, inv := range data[[]map[string]any](t, r) {
			got = append(got, inv["id"].(string))
			if closed := inv["status"] != "pending"; reflect.DeepEqual(inv["fields"], map[string]any{}) != closed {
				t.Errorf("fields of a %s invitation: %v", inv["status"], inv["fields"])
			}
		}
		return got, r
	}
	for status, id := range ids {
		if got, r := page("?status=" + status); !slices.Equal(got, []string{id}) || r.Body.Meta.Pagination.Total != 1 || !strings.Contains(r.Raw, `"status":"`+status+`"`) {
			t.Errorf("%s: %s", status, r.Raw)
		}
	}
	newest := []string{ids["pending"], ids["revoked"], ids["accepted"], ids["expired"]}
	if got, _ := page(""); !slices.Equal(got, newest) {
		t.Errorf("all: %v, want %v", got, newest)
	}
	got, r := page("?limit=3")
	rest, end := page("?limit=3&cursor=" + r.Body.Meta.Pagination.NextCursor)
	if !slices.Equal(append(got, rest...), newest) || len(rest) != 1 || end.Body.Meta.Pagination.NextCursor != "" {
		t.Errorf("pages %v and %v, want %v", got, rest, newest)
	}
	for query, name := range map[string]string{"?status=open": "status", "?limit=0": "limit", "?status=pending&cursor=" + r.Body.Meta.Pagination.NextCursor: "cursor"} {
		if r := w.expect(w.do("GET", w.list+query, adminKey, nil), 400, "validation_failed"); field(r, name) == "" {
			t.Errorf("%s: the refusal does not name %s: %s", query, name, r.Raw)
		}
	}
}

// TestInvitationRefusals goes through the codes that the routes can answer, but
// for those of the token, the client and the limits, which have tests of their own.
func TestInvitationRefusals(t *testing.T) {
	w := newInviteWorld(t)
	id, token := w.invite(invitee, nil)
	one := w.list + "/" + id
	gone := w.list + "/00000000-0000-0000-0000-000000000000"
	many := make([]string, 51)
	for i := range many {
		many[i] = strings.Repeat("x", i+1)
	}

	for name, body := range map[string]M{
		"email":                  {},
		"name":                   {"name": strings.Repeat("x", 201)},
		"role_ids":               {"role_ids": []string{w.groupID}},
		"group_ids":              {"group_ids": many},
		"fields.no_such_note":    {"fields": unknownOnly()},
		"expires_in_seconds":     {"expires_in_seconds": 3599},
		"fields." + visibleName:  {"fields": M{visibleName: 5}},
		"expires_in_seconds max": {"expires_in_seconds": 2592001},
	} {
		if name != "email" {
			body["email"] = "new@example.com"
		}
		name, _, _ = strings.Cut(name, " ")
		if r := w.expect(w.do("POST", w.list, w.access, body), 400, "validation_failed"); field(r, name) == "" || len(r.Body.Error.Details) != 1 {
			t.Errorf("create: the refusal does not name %s alone: %s", name, r.Raw)
		}
	}
	if r := w.expect(w.do("POST", one+"/resend", w.access, M{"expires_in_seconds": 0}), 400, "validation_failed"); field(r, "expires_in_seconds") == "" {
		t.Errorf("resend: the refusal does not name expires_in_seconds: %s", r.Raw)
	}

	// A member that is not known is refused, and so is what is not JSON.
	reg := b64(regRequest)
	for _, c := range []struct {
		path, auth string
		body       M
	}{
		{w.list, w.access, M{"email": "new@example.com", "expires_in": 3600}},
		{w.list, w.access, M{"email": "new@example.com", "mailed": true}},
		{one + "/resend", w.access, M{"role_ids": []string{w.role}}},
		{inspectPath, w.client, M{"token": token, "email": invitee}},
		{acceptPath, w.client, M{"token": token, "password": password, "email": invitee}},
		{acceptPath, w.client, M{"token": token, "password": password, "role_ids": []string{w.role}}},
		{opaqueInviteStart, w.client, M{"token": token, "registration_request": reg, "email": invitee}},
		{opaqueInviteEnd, w.client, M{"token": token, "registration_id": "x", "record": reg, "name": "x"}},
	} {
		w.expect(w.do("POST", c.path, c.auth, c.body), 400, "invalid_json")
		w.expect(w.do("POST", c.path, c.auth, "["), 400, "invalid_json")
		w.expect(w.do("POST", c.path, c.auth, c.body, "Content-Type", "text/plain"), 400, "unsupported_media_type")
		if r := w.expect(w.do("POST", c.path, c.auth, c.body, "Idempotency-Key", "k1"), 400, "validation_failed"); field(r, "idempotency_key") == "" {
			t.Errorf("%s: the refusal does not name the header: %s", c.path, r.Raw)
		}
	}

	// What does not exist.
	w.expect(w.do("GET", gone, w.access, nil), 404, "not_found")
	w.expect(w.do("DELETE", gone, w.access, nil), 404, "not_found")
	w.expect(w.do("POST", gone+"/resend", w.access, M{}), 404, "not_found")
	w.expect(w.do("POST", "/api/v1/tenants/unknown/invitations", adminKey, M{"email": invitee}), 404, "not_found")

	// Another call has the invitation at this moment, or won against this one.
	regID, record := w.registration(opaqueInviteStart, w.client, M{"token": token})
	writes := map[string]func() response{
		"create":        func() response { return w.do("POST", w.list, w.access, M{"email": invitee}) },
		"resend":        func() response { return w.do("POST", one+"/resend", w.access, M{}) },
		"revoke":        func() response { return w.do("DELETE", one, w.access, nil) },
		"accept":        func() response { return w.accept(token, nil) },
		"OPAQUE finish": func() response { return w.opaqueFinish(token, regID, record) },
	}
	w.held.err = store.ErrInvitationBusy
	for _, write := range writes {
		w.expect(write(), 409, "invitation_in_progress")
	}
	w.held.err = domain.ErrConflict
	w.expect(writes["create"](), 409, "conflict")
	w.held.err = domain.ErrNotFound
	w.expect(writes["resend"](), 409, "conflict")
	w.expect(writes["revoke"](), 409, "conflict")
	w.held.err = nil

	// An account for the address, made after the invitation.
	w.expect(w.do("POST", w.base+"/users", w.access, M{"email": invitee, "password": password}), 201, "")
	for _, what := range []string{"create", "resend", "accept", "OPAQUE finish"} {
		w.expect(writes[what](), 409, "email_taken")
	}
	w.expect(w.do("POST", opaqueInviteStart, w.client, M{"token": token, "registration_request": reg}), 409, "email_taken")
	w.expect(w.inspect(token), 200, "") // still open
	w.expect(writes["revoke"](), 204, "")
	w.expect(writes["revoke"](), 409, "invitation_closed")
}

func (w *inviteWorld) opaqueFinish(token, id, record string) response {
	return w.do("POST", opaqueInviteEnd, w.client, M{"token": token, "registration_id": id, "record": record})
}

// TestAcceptedNameAndFields: a name that is left out or null keeps the
// invitation's, a field that is left out keeps its value, and null clears it.
func TestAcceptedNameAndFields(t *testing.T) {
	w := newInviteWorld(t)
	for i, c := range []struct {
		sent         M
		name, fields string
	}{
		{M{}, "Grace", `{"visible_note":"VISIBLE-CANARY"}`},
		{M{"name": nil, "fields": nil}, "Grace", `{"visible_note":"VISIBLE-CANARY"}`},
		{M{"name": "", "fields": M{}}, "", `{"visible_note":"VISIBLE-CANARY"}`},
		{M{"name": "Grace H", "fields": M{visibleName: nil}}, "Grace H", `{}`},
	} {
		for how, accept := range map[string]func(token string) response{
			"password": func(token string) response { return w.accept(token, c.sent) },
			"OPAQUE": func(token string) response {
				body := M{"token": token}
				maps.Copy(body, c.sent)
				id, record := w.registration(opaqueInviteStart, w.client, body)
				return w.opaqueFinish(token, id, record)
			},
		} {
			_, token := w.invite(strings.ToLower(how)+string(rune('a'+i))+"@example.com", M{"name": "Grace", "fields": bothValues()})
			r := w.expect(accept(token), 201, "")
			if r.get(t, "name") != c.name || fieldsIn(t, r) != c.fields {
				t.Errorf("case %d with %s: want name %q and fields %s: %s", i, how, c.name, c.fields, r.Raw)
			}
		}
	}
}

// TestOPAQUEInvitationOverREST: the pair makes an account that signs in with
// OPAQUE. Nothing secret of it is in the log or the audit trail.
func TestOPAQUEInvitationOverREST(t *testing.T) {
	w := newInviteWorld(t)
	_, token := w.invite(invitee, M{"name": "Grace", "role_ids": []string{w.role}, "fields": bothValues()})
	_, other := w.invite("other@example.com", nil)

	id, record := w.registration(opaqueInviteStart, w.client, M{"token": token, "fields": M{visibleName: "mine"}})
	w.expect(w.opaqueFinish(other, id, record), 400, "invalid_input") // of another token
	w.expect(w.opaqueFinish(token, "x", record), 400, "invalid_input")
	made := w.expect(w.opaqueFinish(token, id, record), 201, "")
	wantSecretAnswer(t, "finish", made)
	seesHidden(t, made)
	if made.get(t, "email") != invitee || made.get(t, "name") != "Grace" || !strings.Contains(made.Raw, `"email_verified":false`) ||
		fieldsIn(t, made) != `{"visible_note":"mine"}` || strings.Contains(made.Raw, "stored:") {
		t.Errorf("accepted: %s", made.Raw)
	}
	w.expect(w.opaqueFinish(token, id, record), 400, "invalid_verification_token")
	w.expect(w.do("POST", opaqueInviteStart, w.client, M{"token": token, "registration_request": b64(regRequest)}), 400, "invalid_verification_token")
	w.expect(w.finish(w.start(invitee)), 200, "")

	w.expect(w.accept(other, nil), 201, "")
	w.note("invitation token hash", security.HashToken(token), security.HashToken(other))
	w.note("field value", visibleValue, hiddenValue)
	w.checkNothingLogged("invitation token", "invitation token hash", "field value")
}

// clientCalls are the person's calls with a token, by the name of the route. Each
// one takes credentials: HTTP Basic in auth, or members in extra.
func (w *inviteWorld) clientCalls() map[string]func(token, auth string, extra M, headers ...string) response {
	call := func(path string, body M) func(string, string, M, ...string) response {
		return func(token, auth string, extra M, headers ...string) response {
			all := M{"token": token}
			maps.Copy(all, body)
			maps.Copy(all, extra)
			return w.do("POST", path, auth, all, headers...)
		}
	}
	return map[string]func(string, string, M, ...string) response{
		"inspect":       call(inspectPath, nil),
		"accept":        call(acceptPath, M{"password": password}),
		"OPAQUE start":  call(opaqueInviteStart, M{"registration_request": b64(regRequest)}),
		"OPAQUE finish": call(opaqueInviteEnd, M{"registration_id": "x", "record": b64([]byte("rec:x"))}),
	}
}

// TestInvitationClients: the person's calls authenticate the application as
// registration does, and a disabled application or tenant is refused.
func TestInvitationClients(t *testing.T) {
	w := newInviteWorld(t)
	_, token := w.invite(invitee, nil)
	clientID, secret, _ := strings.Cut(w.client, ":")
	type creds struct {
		auth  string
		extra M
	}
	good := map[string]creds{
		"confidential, Basic": {w.client, nil},
		"confidential, body":  {"", M{"client_id": clientID, "client_secret": secret}},
		"public":              {"", M{"client_id": w.spa}},
	}
	refused := func(what string, status int, code string, c creds, headers ...string) {
		t.Helper()
		for name, call := range w.clientCalls() {
			if r := call(token, c.auth, c.extra, headers...); r.Status != status || r.code() != code {
				t.Errorf("%s, %s: got %d %q, want %d %q", name, what, r.Status, r.code(), status, code)
			}
		}
	}
	refused("no client", 401, "invalid_client", creds{})
	refused("a wrong secret", 401, "invalid_client", creds{auth: clientID + ":wrong"})
	refused("no secret", 401, "invalid_client", creds{extra: M{"client_id": clientID}})
	refused("an unknown client", 401, "invalid_client", creds{extra: M{"client_id": "app_unknown"}})
	refused("the administrator's token", 401, "invalid_client", creds{auth: w.access})
	refused("another origin", 403, "origin_not_allowed", good["public"], "Origin", "https://evil.example")

	// An application is disabled in the store only: no route does it.
	setApps := func(status string) {
		t.Helper()
		apps, _, err := w.env.Store.ListApplications(t.Context(), w.tenantID, store.Page{})
		if err != nil || len(apps) != 2 {
			t.Fatalf("applications: %v, %v", apps, err)
		}
		for _, a := range apps {
			a.Status = status
			if err := w.env.Store.UpdateApplication(t.Context(), a, a.UpdatedAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	setTenant := func(status string) { w.expect(w.do("PATCH", w.base, adminKey, M{"status": status}), 200, "") }
	for what, c := range good {
		setApps("disabled")
		refused("disabled application, "+what, 401, "invalid_client", c)
		setApps("active")
		setTenant("suspended")
		refused("disabled tenant, "+what, 401, "invalid_client", c)
		setTenant("active")
	}

	// Each kind of client can do all of it, a browser of the public one too.
	calls := w.clientCalls()
	for what, c := range good {
		headers := []string{}
		if what == "public" {
			headers = []string{"Origin", spaURL}
		}
		_, token := w.invite("a"+strings.Trim(b64([]byte(what)), "-_")+"@example.com", nil)
		w.expect(calls["inspect"](token, c.auth, c.extra, headers...), 200, "")
		w.expect(calls["OPAQUE start"](token, c.auth, c.extra, headers...), 200, "")
		w.expect(calls["accept"](token, c.auth, c.extra, headers...), 201, "")
	}
}

// TestInvitationTokensThatOpenNothing: every bad token has one answer, on every
// route, and a token is read from the body only.
func TestInvitationTokensThatOpenNothing(t *testing.T) {
	w := newInviteWorld(t)
	_, good := w.invite(invitee, nil)
	revoked, revokedToken := w.invite("revoked@example.com", nil)
	w.expect(w.do("DELETE", w.list+"/"+revoked, w.access, nil), 204, "")
	otherTenant, _ := w.tenant("beta")
	foreign := *data[invited](t, w.expect(w.do("POST", "/api/v1/tenants/"+otherTenant+"/invitations", adminKey,
		M{"email": invitee, "send_email": false}), 201, "")).Token

	want := w.expect(w.inspect("chi_unknown"), 400, "invalid_verification_token").Body.Error
	for name, call := range w.clientCalls() {
		for what, token := range map[string]string{"unknown": "chi_unknown", "empty": "", "revoked": revokedToken, "another tenant's": foreign} {
			r := call(token, w.client, nil)
			if r.Status != 400 || !reflect.DeepEqual(r.Body.Error, want) {
				t.Errorf("%s, %s: %d %s", name, what, r.Status, r.Raw)
			}
			if token != "" && strings.Contains(r.Raw, token) {
				t.Errorf("%s, %s: the answer repeats the token: %s", name, what, r.Raw)
			}
		}
	}
	for path, body := range map[string]M{
		inspectPath: {}, acceptPath: {"password": password}, opaqueInviteStart: {"registration_request": b64(regRequest)},
		opaqueInviteEnd: {"registration_id": "x", "record": b64([]byte("rec:x"))},
	} {
		w.expect(w.do("POST", path+"?token="+good, w.client, body), 400, "invalid_verification_token")
	}
	w.expect(w.do("GET", inspectPath+"?token="+good, w.client, nil), 405, "method_not_allowed")
	w.expect(w.inspect(good), 200, "")
}

// TestInvitationCallsAreRateLimited: each of the person's calls spends the
// credential limit. The token of a former administrator's invitation writes an
// audit event at every use, so the limit is all that bounds these events.
func TestInvitationCallsAreRateLimited(t *testing.T) {
	w := newInviteWorld(t)
	adminRole := ""
	for _, r := range data[[]named](t, w.expect(w.do("GET", w.base+"/roles", adminKey, nil), 200, "")) {
		if slices.Contains(r.Permissions, domain.PermissionAdmin) {
			adminRole = r.ID
		}
	}
	_, good := w.invite(invitee, nil)
	_, former := w.invite("next-admin@example.com", M{"role_ids": []string{adminRole}})
	w.expect(w.inspect(former), 200, "")
	w.expect(w.do("DELETE", w.base+"/users/"+w.adminID+"/roles/"+adminRole, adminKey, nil), 204, "")

	refusals := func() int { return strings.Count(w.audits.all(), "Type:invitation.refused") }
	free := w.srv
	defer func() { w.srv = free }()
	for name, call := range w.clientCalls() {
		// Each route has a server of its own, so that no other one spends the limit.
		w.srv = newServer(t, w.env, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 2) })
		before := refusals()
		for range 2 {
			w.expect(call(former, w.client, nil), 400, "invalid_verification_token")
		}
		if got := refusals() - before; got != 2 {
			t.Errorf("%s: %d events for two uses of the token", name, got)
		}
		for _, token := range []string{former, good, "chi_unknown"} {
			if r := w.expect(call(token, w.client, nil), 429, "rate_limited"); r.Header.Get("Retry-After") == "" {
				t.Errorf("%s: the 429 does not say when to try again", name)
			}
		}
		if got := refusals() - before; got != 2 {
			t.Errorf("%s: %d events, though the limit let two uses through", name, got)
		}
	}
}

// TestInvitationTokensAreNotLogged makes every call that takes or answers a token,
// the refused ones too, and looks for the tokens and their hashes in the access
// log and the audit trail.
func TestInvitationTokensAreNotLogged(t *testing.T) {
	w := newInviteWorld(t)
	var tokens []string
	invite := func(email string) (string, string) {
		id, token := w.invite(email, nil)
		tokens = append(tokens, token)
		return id, token
	}
	id, first := invite(invitee)
	w.expect(w.inspect(first), 200, "")
	resent := data[invited](t, w.expect(w.do("POST", w.list+"/"+id+"/resend", w.access, M{"send_email": false}), 200, ""))
	second := *resent.Token
	tokens = append(tokens, second)
	for _, call := range w.clientCalls() {
		w.expect(call(first, w.client, nil), 400, "invalid_verification_token") // replaced
	}
	w.expect(w.do("POST", inspectPath+"?token="+second, w.client, M{}), 400, "invalid_verification_token")
	w.expect(w.do("GET", inspectPath+"?token="+second, w.client, nil), 405, "method_not_allowed")
	w.expect(w.accept(second, M{"password": "short"}), 400, "validation_failed")
	w.expect(w.accept(second, nil), 201, "")
	_, third := invite("other@example.com")
	regID, record := w.registration(opaqueInviteStart, w.client, M{"token": third})
	w.expect(w.opaqueFinish(third, regID, record), 201, "")

	logs, trail := w.logs.String(), w.audits.all()
	for _, path := range []string{w.list, w.list + "/" + id + "/resend", inspectPath, acceptPath, opaqueInviteStart, opaqueInviteEnd} {
		if !strings.Contains(logs, `"path":"`+path+`"`) {
			t.Errorf("the log has no request to %s, so the check would prove nothing for it", path)
		}
	}
	if !strings.Contains(trail, "Type:invitation.accepted") {
		t.Error("the audit trail has no acceptance, so the check would prove nothing")
	}
	for where, text := range map[string]string{"log": logs, "audit trail": trail} {
		for _, token := range tokens {
			if strings.Contains(text, token) || strings.Contains(text, security.HashToken(token)) {
				t.Errorf("the %s has the token %s or its hash", where, token)
			}
		}
	}
}

// TestOpenAPIDescribesInvitations compares the schema of an invitation with what
// is sent, and wants the codes where they are answered.
func TestOpenAPIDescribesInvitations(t *testing.T) {
	w := newInviteWorld(t)
	id, token := w.invite(invitee, nil)
	info := data[map[string]json.RawMessage](t, w.expect(w.inspect(token), 200, ""))
	w.expect(w.accept(token, nil), 201, "")
	members := func(block string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`(?m)^ {8}(\w+):`).FindAllStringSubmatch(block, -1) {
			out = append(out, m[1])
		}
		slices.Sort(out)
		return out
	}
	if got, want := members(specBlock(t, "    Invitation:", "    ")), slices.Sorted(maps.Keys(w.get(id))); !slices.Equal(got, want) {
		t.Errorf("Invitation has %v, want %v", got, want)
	}
	if got, want := members(specBlock(t, "    InvitationInfo:", "    ")), slices.Sorted(maps.Keys(info)); !slices.Equal(got, want) {
		t.Errorf("InvitationInfo has %v, want %v", got, want)
	}
	conflict := specBlock(t, "    InvitationConflict:", "    ")
	for _, err := range []*domain.Error{domain.ErrEmailTaken, domain.ErrInvitationClosed, domain.ErrInvitationInProgress, domain.ErrConflict} {
		if !strings.Contains(conflict, "`"+err.Code+"`") {
			t.Errorf("InvitationConflict does not list %s", err.Code)
		}
	}
	for op, statuses := range map[string]string{
		"createInvitation": "201 400 401 403 404 409", "listInvitations": "200 400 401 403", "getInvitation": "200 401 403 404",
		"resendInvitation": "200 400 401 403 404 409", "revokeInvitation": "204 401 403 404 409",
		"inspectInvitation": "200 400 401 403 429", "acceptInvitation": "201 400 401 403 409 429",
		"opaqueInvitationStart": "200 400 401 403 404 409 429", "opaqueInvitationFinish": "201 400 401 403 404 409 429",
	} {
		block := specBlock(t, "      operationId: "+op, "    ")
		var got []string
		for _, m := range regexp.MustCompile(`(?m)^ {8}"(\d+)":`).FindAllStringSubmatch(block, -1) {
			got = append(got, m[1])
		}
		if strings.Join(got, " ") != statuses {
			t.Errorf("%s answers %v, want %s", op, got, statuses)
		}
		if !strings.Contains(block, "ot independently reviewed") {
			t.Errorf("%s is not described as not independently reviewed", op)
		}
		if strings.HasPrefix(op, "opaque") && !strings.Contains(block, "xperimental") {
			t.Errorf("%s is not described as experimental", op)
		}
		if strings.Contains(statuses, "409") && !strings.Contains(block, `"409": { $ref: "#/components/responses/InvitationConflict" }`) {
			t.Errorf("%s does not answer InvitationConflict", op)
		}
	}

	// The members of each request: those of the document are these, and the route
	// knows them all. One that a route takes and nobody lists here is not noticed.
	inline := regexp.MustCompile(`(?m)^ {20}(\w+):`)
	schemas := regexp.MustCompile(`(?m)^ {12,16}(?:- |schema: \{ )\$ref: "#/components/schemas/(\w+)"`)
	for op, c := range map[string]struct{ path, auth, members string }{
		"createInvitation":       {w.list, w.access, "email expires_in_seconds fields group_ids name role_ids send_email"},
		"resendInvitation":       {w.list + "/" + id + "/resend", w.access, "expires_in_seconds send_email"},
		"inspectInvitation":      {inspectPath, w.client, "client_id client_secret token"},
		"acceptInvitation":       {acceptPath, w.client, "client_id client_secret fields name password token"},
		"opaqueInvitationStart":  {opaqueInviteStart, w.client, "client_id client_secret fields name registration_request token"},
		"opaqueInvitationFinish": {opaqueInviteEnd, w.client, "client_id client_secret record registration_id token"},
	} {
		request := specBlock(t, "      operationId: "+op, "      responses")
		var got []string
		for _, m := range inline.FindAllStringSubmatch(request, -1) {
			got = append(got, m[1])
		}
		for _, m := range schemas.FindAllStringSubmatch(request, -1) {
			got = append(got, members(specBlock(t, "    "+m[1]+":", "    "))...)
		}
		slices.Sort(got)
		if strings.Join(got, " ") != c.members {
			t.Errorf("the request of %s has %v, want %s", op, got, c.members)
		}
		body := M{}
		for _, name := range strings.Fields(c.members) {
			body[name] = nil
		}
		if r := w.do("POST", c.path, c.auth, body); r.code() == "invalid_json" {
			t.Errorf("%s does not take what is described: %s", op, r.Raw)
		}
	}
}
