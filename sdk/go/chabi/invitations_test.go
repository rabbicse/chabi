package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

var (
	invitationToken = NewSecret(fakechabi.InvitationToken)
	invitedPassword = NewSecret("INVITED-PASSWORD-MARKER")
)

const invitationsRoute = "/api/v1/tenants/tenant-1/invitations"

// managementCalls are all methods that take an administrator's token. The tests in groups_test.go
// that say how such a call is sent hold for each.
func managementCalls() []groupCall { return append(groupCalls(), invitationCalls()...) }

func invitationCalls() []groupCall {
	const (
		all = "/api/v1/tenants/%s/invitations"
		one = all + "/%s"
	)
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	plain := Invitation{
		ID: "invitation-1", TenantID: "tenant-1", Email: "grace@example.com", Status: InvitationPending, RoleIDs: []string{}, GroupIDs: []string{},
		Fields: map[string]any{}, InvitedByType: "user", InvitedBy: "admin-1", Mailed: true,
		ExpiresAt: at(37, 10), CreatedAt: at(30, 10).Add(500 * time.Millisecond), UpdatedAt: at(30, 11),
	}
	full := plain
	full.Email, full.Name, full.RoleIDs, full.GroupIDs, full.Mailed = "ada@example.com", "Ada", []string{"role-1"}, []string{"group-1", "group-2"}, false
	full.Fields = map[string]any{"badge": int64(maxExact)}
	none := map[string]any{}
	return []groupCall{
		{"CreateInvitation", "POST", all, "", []string{"tenant-1"}, map[string]any{
			"email": "ada@example.com", "name": "Ada", "role_ids": []any{"role-1"}, "group_ids": []any{"group-1", "group-2"},
			"fields": map[string]any{"badge": number("9007199254740991")}, "expires_in_seconds": 3600.0, "send_email": false,
		}, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.CreateInvitation(ctx, bearer, ids[0], InvitationInput{
				Email: "ada@example.com", Name: new("Ada"), RoleIDs: []string{"role-1"}, GroupIDs: []string{"group-1", "group-2"},
				Fields: map[string]any{"badge": maxExact}, ExpiresIn: new(time.Hour), SendEmail: new(false),
			})
		}, &SentInvitation{Invitation: full, Token: invitationToken}},
		{"ListInvitations", "GET", all, "?limit=50&offset=100&status=pending", []string{"tenant-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ListInvitations(ctx, bearer, ids[0], InvitationPending, 50, 100)
		}, []Invitation{plain}},
		{"GetInvitation", "GET", one, "", []string{"tenant-1", "invitation-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.GetInvitation(ctx, bearer, ids[0], ids[1])
		}, &plain},
		{"ResendInvitation", "POST", one + "/resend", "", []string{"tenant-1", "invitation-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return c.ResendInvitation(ctx, bearer, ids[0], ids[1], InvitationSending{})
		}, &SentInvitation{Invitation: plain}},
		{"RevokeInvitation", "DELETE", one, "", []string{"tenant-1", "invitation-1"}, none, func(ctx context.Context, c *ConfidentialClient, bearer Secret, ids []string) (any, error) {
			return nil, c.RevokeInvitation(ctx, bearer, ids[0], ids[1])
		}, nil},
	}
}

func TestAnInvitationSendsOnlyWhatIsGiven(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	const email = "ada@example.com"
	for _, one := range []struct {
		given InvitationInput
		want  map[string]any
	}{
		{InvitationInput{}, map[string]any{}},
		{InvitationInput{Name: new("")}, map[string]any{"name": ""}},
		{InvitationInput{ExpiresIn: new(time.Duration(0))}, map[string]any{"expires_in_seconds": 0.0}},
		{InvitationInput{ExpiresIn: new(-time.Second)}, map[string]any{"expires_in_seconds": -1.0}}, // Chabi says what is out of range
		{InvitationInput{SendEmail: new(true)}, map[string]any{"send_email": true}},
		{InvitationInput{RoleIDs: []string{"r"}}, map[string]any{"role_ids": []any{"r"}}},
		{InvitationInput{GroupIDs: []string{"g"}}, map[string]any{"group_ids": []any{"g"}}},
		{InvitationInput{RoleIDs: []string{}, GroupIDs: []string{}, Fields: map[string]any{}}, map[string]any{"role_ids": []any{}, "group_ids": []any{}}},
	} {
		one.given.Email, one.want["email"] = email, email
		must(client.CreateInvitation(t.Context(), admin, "tenant-1", one.given))(t)
		sentTo(t, c, invitationsRoute, one.want)
	}
	for _, one := range []struct {
		given InvitationSending
		want  map[string]any
	}{
		{InvitationSending{}, map[string]any{}},
		{InvitationSending{ExpiresIn: new(time.Duration(0))}, map[string]any{"expires_in_seconds": 0.0}},
		{InvitationSending{ExpiresIn: new(720 * time.Hour), SendEmail: new(false)}, map[string]any{"expires_in_seconds": 2592000.0, "send_email": false}},
	} {
		must(client.ResendInvitation(t.Context(), admin, "tenant-1", "invitation-1", one.given))(t)
		sentTo(t, c, invitationsRoute+"/invitation-1/resend", one.want)
	}
	for query, page := range map[string]struct {
		status        string
		limit, offset int
	}{"": {}, "?limit=7": {limit: 7}, "?status=revoked": {status: InvitationRevoked}, "?offset=40&status=a%26limit%3D1": {status: "a&limit=1", offset: 40}} {
		must(client.ListInvitations(t.Context(), admin, "tenant-1", page.status, page.limit, page.offset))(t)
		if got := lastTo(t, c, invitationsRoute).URI; got != invitationsRoute+query {
			t.Errorf("the list was asked for with %s, want %s", got, query)
		}
	}
	// An answer can hold a token, so Chabi keeps none for a key and refuses one.
	for _, r := range c.Requests() {
		if r.Header.Get("Idempotency-Key") != "" {
			t.Errorf("%s was sent with an Idempotency-Key", r.URI)
		}
	}

	before := len(c.Requests())
	for what, given := range map[string]InvitationInput{
		"no address": {}, "a part of a second": {Email: email, ExpiresIn: new(3600 * time.Nanosecond)}, "a name that is not UTF-8": {Email: email, Name: new("MARKER\xff")},
		"a float64": {Email: email, Fields: map[string]any{"badge": 4938170.5}},
	} {
		_, err := client.CreateInvitation(t.Context(), admin, "tenant-1", given)
		notSent(t, what, c, before, err, "MARKER", "4938170")
	}
	_, err := client.ResendInvitation(t.Context(), admin, "tenant-1", "invitation-1", InvitationSending{ExpiresIn: new(1500 * time.Millisecond)})
	notSent(t, "a part of a second", c, before, err)
}

// The person's calls are the application's own, as Register is.
func TestInspectAndAcceptAnInvitation(t *testing.T) {
	options := fakechabi.Options{Fields: declaredFields()}
	public := fakechabi.NewWith(t, options)
	server, confidential := confidentialApp(t, options)
	for name, app := range map[string]struct {
		c      *fakechabi.Chabi
		client interface {
			InspectInvitation(context.Context, Secret) (*InvitationInfo, error)
			AcceptInvitation(context.Context, InvitationAcceptance) (*User, error)
		}
		authorization string
		own           map[string]any
	}{
		"public":       {public, publicOf(t, public), "", map[string]any{"client_id": public.ClientID}},
		"confidential": {server, confidential, basicOf(server.ClientID, clientSecret), map[string]any{}},
	} {
		sent := func(route string, want map[string]any) {
			t.Helper()
			for member, value := range app.own {
				want[member] = value
			}
			sentTo(t, app.c, route, want)
			got := lastTo(t, app.c, route)
			if got.Method != "POST" || got.URI != route || got.Header.Get("Authorization") != app.authorization {
				t.Errorf("%s: sent %s %s with %q", name, got.Method, got.URI, got.Header.Get("Authorization"))
			}
			noMarker(t, name+": outside the body", fmt.Sprint(got.URI, got.Header), fakechabi.InvitationToken, invitedPassword.Reveal())
		}
		info := must(app.client.InspectInvitation(t.Context(), invitationToken))(t)
		if info.TenantName != "Example" || info.Email != "grace@example.com" || info.Name != "Grace" ||
			!info.ExpiresAt.Equal(time.Date(2027, 1, 6, 10, 0, 0, 0, time.UTC)) || !json.Valid(info.Raw) {
			t.Errorf("%s: the invitation is %+v", name, *info)
		}
		sent(fakechabi.InspectInvitation, map[string]any{"token": fakechabi.InvitationToken})

		// Without the optional members. The fake refuses it: the tenant requires a team.
		_, err := app.client.AcceptInvitation(t.Context(), InvitationAcceptance{Token: invitationToken, Password: invitedPassword})
		if e := failed(t, err, ErrAPI, CodeValidationFailed); e.Details()["fields.team"] == "" {
			t.Errorf("%s: the details are %v", name, e.Details())
		}
		sent(fakechabi.AcceptInvitation, map[string]any{"token": fakechabi.InvitationToken, "password": invitedPassword.Reveal()})

		user := must(app.client.AcceptInvitation(t.Context(), InvitationAcceptance{
			Token: invitationToken, Password: invitedPassword, Name: new(""), Fields: map[string]any{"team": "Sales", "badge": maxExact, "remote": nil},
		}))(t)
		sent(fakechabi.AcceptInvitation, map[string]any{
			"token": fakechabi.InvitationToken, "password": invitedPassword.Reveal(), "name": "",
			"fields": map[string]any{"team": "Sales", "badge": number("9007199254740991"), "remote": nil},
		})
		if user.Email != "grace@example.com" || user.Name != "" || !user.EmailVerified {
			t.Errorf("%s: the user is %+v", name, *user)
		}
		sameFields(t, name, user.Fields, map[string]any{"team": "Sales", "badge": int64(maxExact)})
		_, err = app.client.InspectInvitation(t.Context(), invitationToken)
		failed(t, err, ErrAPI, CodeInvalidVerificationToken)

		before := len(app.c.Requests())
		_, err = app.client.InspectInvitation(t.Context(), Secret{})
		notSent(t, "no token to inspect", app.c, before, err)
		for what, given := range map[string]InvitationAcceptance{
			"no token": {Password: invitedPassword}, "no password": {Token: invitationToken},
			"a name that is not UTF-8": {Token: invitationToken, Password: invitedPassword, Name: new("NAME-MARKER\xff")},
			"a float64":                {Token: invitationToken, Password: invitedPassword, Fields: map[string]any{"badge": 1.5}},
		} {
			_, err = app.client.AcceptInvitation(t.Context(), given)
			notSent(t, what, app.c, before, err, "MARKER")
		}
	}
}

func TestOnlyAConfidentialClientManagesInvitations(t *testing.T) {
	for _, g := range invitationCalls() {
		if _, found := reflect.TypeFor[*PublicClient]().MethodByName(g.name); found {
			t.Errorf("the public client has %s", g.name)
		}
	}
}

func TestInvitationErrors(t *testing.T) {
	c, client := confidentialApp(t, fakechabi.Options{})
	const one = invitationsRoute + "/invitation-1"
	for _, refused := range []struct {
		code, text, route string
		status            int
		do                func() error
	}{
		{CodeSignUpClosed, "sign_up_closed", fakechabi.Register, 403, func() error {
			_, err := client.Register(t.Context(), Registration{Email: "ada@example.com", Password: NewSecret(goodPassword)})
			return err
		}},
		{CodeInvitationClosed, "invitation_closed", one, 409, func() error { return client.RevokeInvitation(t.Context(), admin, "tenant-1", "invitation-1") }},
		{CodeConflict, "conflict", invitationsRoute, 409, func() error {
			_, err := client.CreateInvitation(t.Context(), admin, "tenant-1", InvitationInput{Email: "ada@example.com"})
			return err
		}},
		{CodeInvitationInProgress, "invitation_in_progress", fakechabi.AcceptInvitation, 409, func() error {
			_, err := client.AcceptInvitation(t.Context(), InvitationAcceptance{Token: invitationToken, Password: invitedPassword})
			return err
		}},
		{CodeInvalidVerificationToken, "invalid_verification_token", fakechabi.InspectInvitation, 400, func() error {
			_, err := client.InspectInvitation(t.Context(), invitationToken)
			return err
		}},
	} {
		c.FailNext(refused.route, refused.status, fakechabi.Failure{Code: refused.text})
		if e := failed(t, refused.do(), ErrAPI, refused.code); e.Status != refused.status {
			t.Errorf("%s: the status is %d", refused.code, e.Status)
		}
	}
}

// ---- the token is a secret ----

// personsCalls send the token of an invitation.
func personsCalls(ctx context.Context, client *ConfidentialClient) map[string]func() error {
	return map[string]func() error{
		"InspectInvitation": func() error { _, err := client.InspectInvitation(ctx, invitationToken); return err },
		"AcceptInvitation": func() error {
			_, err := client.AcceptInvitation(ctx, InvitationAcceptance{Token: invitationToken, Password: invitedPassword, Fields: map[string]any{"team": "FIELD-MARKER"}})
			return err
		},
	}
}

func TestTheTokenOfAnInvitationIsInNoError(t *testing.T) {
	over := func(answer roundTrip) *ConfidentialClient {
		return newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: &http.Client{Transport: answer}}, clientSecret)
	}
	const token = fakechabi.InvitationToken
	said := `"no: ` + token + `"`
	header := func(r *http.Request) (*http.Response, error) {
		res, err := answerWith(409, `{"error":{"code":"conflict","message":"m"}}`)(r)
		if err == nil {
			res.Header.Set("X-Request-ID", "req-"+token)
		}
		return res, err
	}
	for what, client := range map[string]*ConfidentialClient{
		"a message":             over(answerWith(400, `{"error":{"code":"validation_failed","message":`+said+`,"details":{"token":`+said+`}}}`)),
		"a request ID":          over(answerWith(400, `{"error":{"code":"validation_failed","message":"m"},"meta":{"request_id":"req-`+strings.ToLower(token)+`"}}`)),
		"a request ID header":   over(header),
		"a code":                over(answerWith(400, `{"error":{"code":"`+token+`","message":"m"}}`)),
		"an answer that is it":  over(answerWith(200, `{"data":"`+token+`"}`)),
		"members that are it":   over(answerWith(200, `{"data":{"id":7,"email":"`+token+`","tenant_name":"`+token+`"}}`)),
		"text that is not JSON": over(answerWith(502, token)),
		"a transport that quotes it": over(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("cannot send " + token)
		}),
	} {
		for name, call := range personsCalls(t.Context(), client) {
			err := call()
			if err == nil {
				t.Errorf("%s, %s: no error", name, what)
				continue
			}
			noMarkerIn(t, err, "MARKER", strings.ToLower(token))
			var e *Error
			if errors.As(err, &e) && strings.HasPrefix(what, "a request ID") && (e.RequestID != "" || errors.Is(err, ErrUnavailable)) {
				t.Errorf("%s, %s: the request ID is %q (%v)", name, what, e.RequestID, err)
			}
		}
	}

	// The answers that have a new token. A malformed one is refused, and nothing of it is quoted.
	good := `"invitation":` + string(must(json.Marshal(goodInvitation()))(t))
	for _, data := range []string{
		`{` + good + `,"token":["` + token + `"]}`, `{` + good + `,"token":{"x":"` + token + `"}}`, `{"token":"` + token + `"}`, `{"invitation":null,"token":"` + token + `"}`,
		`{"invitation":{"id":"` + token + `"},"token":"` + token + `"}`, `"` + token + `"`, `["` + token + `"]`, `null`,
	} {
		client := over(answerWith(200, `{"data":`+data+`}`))
		_, created := client.CreateInvitation(t.Context(), admin, "tenant-1", InvitationInput{Email: "ada@example.com"})
		_, resent := client.ResendInvitation(t.Context(), admin, "tenant-1", "invitation-1", InvitationSending{})
		for _, err := range []error{created, resent} {
			noMarkerIn(t, failed(t, err, ErrUnavailable, CodeInvalidResponse), "MARKER")
		}
	}
}

// A value of less than 16 bytes hides only a request ID that is that value.
func TestAShortPasswordHidesOnlyARequestIDThatIsIt(t *testing.T) {
	for id, want := range map[string]string{"sh0rt-pw": "", "req-sh0rt-pw": "req-sh0rt-pw"} {
		client := answeredBy(t, 409, `{"error":{"code":"email_taken","message":"m"},"meta":{"request_id":"`+id+`"}}`)
		_, err := client.AcceptInvitation(t.Context(), InvitationAcceptance{Token: invitationToken, Password: NewSecret("sh0rt-pw")})
		if e := failed(t, err, ErrAPI, CodeEmailTaken); e.RequestID != want {
			t.Errorf("the request ID %q became %q", id, e.RequestID)
		}
	}
}

// ---- the answers ----

func goodInvitation() map[string]any {
	return map[string]any{
		"id": "i-1", "tenant_id": "t-1", "email": "ada@example.com", "name": "", "status": "accepted", "role_ids": []string{"r-1"}, "group_ids": []string{},
		"fields": map[string]any{}, "invited_by_type": "root", "invited_by": "", "mailed": true, "user_id": "u-1", "expires_at": "2026-12-30T10:00:00Z",
		"created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z", "closed_at": "2026-12-30T12:00:00Z",
	}
}

func TestAnInvitationAnswerHasToBeOne(t *testing.T) {
	null := json.RawMessage("null")
	text := []any{7, []string{"MARKER"}}
	needed := append([]any{nil, null, ""}, text...)
	list := []any{nil, null, "MARKER", []any{"MARKER", 7}, []any{nil}}
	date := []any{"MARKER", 7}
	neededDate := append([]any{nil, null, ""}, date...)
	bad := map[string][]any{
		"id": needed, "tenant_id": needed, "email": needed, "status": needed, "invited_by_type": needed, "name": text, "invited_by": text, "user_id": text,
		"role_ids": list, "group_ids": list, "mailed": {nil, null, "true", 1}, "expires_at": neededDate, "created_at": neededDate, "updated_at": neededDate, "closed_at": date,
		"fields": {"MARKER", 7, []any{"MARKER"}, map[string]any{"badge": 1.5}, map[string]any{"team": []any{"MARKER"}}, map[string]any{"team": nil}},
	}
	reads := map[string]func(json.RawMessage) (any, error){
		"GetInvitation": func(one json.RawMessage) (any, error) {
			client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(200, nil, `{"data":`+string(one)+`}`)}, clientSecret)
			return client.GetInvitation(t.Context(), admin, "t-1", "i-1")
		},
		"ListInvitations": func(one json.RawMessage) (any, error) {
			client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(200, nil, `{"data":[`+string(one)+`]}`)}, clientSecret)
			return client.ListInvitations(t.Context(), admin, "t-1", "", 0, 0)
		},
		"CreateInvitation": func(one json.RawMessage) (any, error) {
			client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(201, nil, `{"data":{"invitation":`+string(one)+`}}`)}, clientSecret)
			return client.CreateInvitation(t.Context(), admin, "t-1", InvitationInput{Email: "ada@example.com"})
		},
	}
	for name, read := range reads {
		if _, err := read(alteredAnswer(goodInvitation(), "added_later", "x")); err != nil {
			t.Errorf("%s: a good answer gave %v", name, err)
		}
		for member, values := range bad {
			for _, value := range values {
				got, err := read(alteredAnswer(goodInvitation(), member, value))
				if err == nil || !reflect.ValueOf(got).IsNil() {
					t.Errorf("%s: %v as %s was accepted", name, value, member)
					continue
				}
				e := failed(t, err, ErrUnavailable, CodeInvalidResponse)
				if !strings.Contains(e.Message, member) {
					t.Errorf("%s: %v as %s is reported as %q", name, value, member, e.Message)
				}
				noMarkerIn(t, e, "MARKER")
			}
		}
	}

	closed := must(invitationOf(alteredAnswer(goodInvitation(), "x", nil)))(t)
	if closed.Status != InvitationAccepted || closed.UserID != "u-1" || !closed.ClosedAt.Equal(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)) || !slices.Equal(closed.RoleIDs, []string{"r-1"}) {
		t.Errorf("the invitation is %+v", *closed)
	}
	for _, value := range []any{nil, null} {
		if open := must(invitationOf(alteredAnswer(goodInvitation(), "closed_at", value)))(t); !open.ClosedAt.IsZero() {
			t.Errorf("an open invitation was closed at %v", open.ClosedAt)
		}
	}

	info := map[string]any{"tenant_name": "MARKER", "email": "ada@example.com", "name": "", "expires_at": "2026-12-30T10:00:00Z"}
	for member, values := range map[string][]any{"tenant_name": needed, "email": needed, "name": text, "expires_at": neededDate} {
		for _, value := range values {
			_, err := answeredBy(t, 200, `{"data":`+string(alteredAnswer(info, member, value))+`}`).InspectInvitation(t.Context(), invitationToken)
			e := failed(t, err, ErrUnavailable, CodeInvalidResponse)
			if !strings.Contains(e.Message, member) {
				t.Errorf("%v as %s is reported as %q", value, member, e.Message)
			}
			noMarkerIn(t, e, "MARKER")
		}
	}
}

// How long an invitation works and the status that a list is asked for are no secrets: an error may
// repeat them, and keeps its request ID.
func TestTheLifetimeAndTheStatusHideNothing(t *testing.T) {
	ask := func(said, id string, call func(*ConfidentialClient) error) *Error {
		t.Helper()
		text := must(json.Marshal(map[string]any{"error": map[string]any{"code": CodeValidationFailed, "message": said}, "meta": map[string]any{"request_id": id}}))(t)
		client := newConfidential(t, ClientConfig{BaseURL: "https://id.example.com", ClientID: "app", HTTPClient: canned(400, nil, string(text))}, clientSecret)
		return failed(t, call(client), ErrAPI, CodeValidationFailed)
	}
	shown := func(what, said, id string, call func(*ConfidentialClient) error) {
		t.Helper()
		if e := ask(said, id, call); e.Message != said || e.RequestID != id {
			t.Errorf("%s: got the message %q and the request ID %q", what, e.Message, e.RequestID)
		}
	}
	const lifetime = "expires_in_seconds: 60 is not from 3600 to 2592000"
	shown("create", lifetime, "60", func(c *ConfidentialClient) error {
		_, err := c.CreateInvitation(t.Context(), admin, "tenant-1", InvitationInput{Email: "ada@example.com", ExpiresIn: new(time.Minute)})
		return err
	})
	shown("resend", lifetime, "60", func(c *ConfidentialClient) error {
		_, err := c.ResendInvitation(t.Context(), admin, "tenant-1", "invitation-1", InvitationSending{ExpiresIn: new(time.Minute)})
		return err
	})
	shown("list", "status: pending is refused", "req-pending-1", func(c *ConfidentialClient) error {
		_, err := c.ListInvitations(t.Context(), admin, "tenant-1", InvitationPending, 0, 0)
		return err
	})
	// A user field with one of these names keeps its value to itself.
	for name, value := range map[string]any{"status": "FIELD-MARKER", "expires_in_seconds": 493817} {
		e := ask("FIELD-MARKER or 493817", "", func(c *ConfidentialClient) error {
			_, err := c.CreateInvitation(t.Context(), admin, "tenant-1", InvitationInput{Email: "ada@example.com", Fields: map[string]any{name: value}})
			return err
		})
		noMarkerIn(t, e, "MARKER", "493817")
	}
}
