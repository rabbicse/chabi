package chabi

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

// maxExact is the largest whole number a user field can have. The next odd one, which a
// float64 cannot hold, shows what goes through one.
const maxExact = 9007199254740991

func declaredFields() []fakechabi.Field {
	return []fakechabi.Field{
		{Name: "team", Label: "Team", Type: "string", Options: []string{"Research", "Sales"}, MaxLength: 200, Required: true},
		{Name: "badge", Label: "Badge number", Type: "integer"},
		{Name: "remote", Label: "Works remotely", Type: "boolean"},
	}
}

func number(text string) json.Number { return json.Number(text) }

func sameFields(t *testing.T, what string, got, want map[string]any) {
	t.Helper()
	if got == nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s: the fields are %#v, want %#v", what, got, want)
	}
}

func TestFieldsAreSentAndRead(t *testing.T) {
	c := fakechabi.NewWith(t, fakechabi.Options{Fields: declaredFields()})
	client := publicOf(t, c)
	given := map[string]any{"team": "Research <&>\u00e9", "badge": maxExact, "remote": false}
	user := must(client.Register(t.Context(), Registration{Email: "new@example.com", Password: NewSecret(goodPassword), Fields: given}))(t)
	read := map[string]any{"team": "Research <&>\u00e9", "badge": int64(maxExact), "remote": false}
	sameFields(t, "the new user", user.Fields, read)
	sentTo(t, c, fakechabi.Register, map[string]any{
		"client_id": c.ClientID, "email": "new@example.com", "password": goodPassword,
		"fields": map[string]any{"team": "Research <&>\u00e9", "badge": number("9007199254740991"), "remote": false},
	})

	tokens := must(client.Login(t.Context(), Credentials{Email: "new@example.com", Password: NewSecret(goodPassword)}))(t)
	sameFields(t, "the user of the tokens", tokens.User.Fields, read)
	sameFields(t, "the profile", must(client.Profile(t.Context(), tokens.AccessToken))(t).Fields, read)

	// nil clears, and what is left out stays.
	profile := must(client.UpdateProfile(t.Context(), tokens.AccessToken, ProfileUpdate{Fields: map[string]any{"team": nil, "badge": -maxExact}}))(t)
	sentTo(t, c, fakechabi.Me, map[string]any{"fields": map[string]any{"team": nil, "badge": number("-9007199254740991")}})
	sameFields(t, "the changed profile", profile.Fields, map[string]any{"badge": int64(-maxExact), "remote": false})
	if got := lastTo(t, c, fakechabi.Me); got.Method != "PATCH" || got.Header.Get("Authorization") != "Bearer "+tokens.AccessToken.Reveal() {
		t.Errorf("the update was sent as %s with %q", got.Method, got.Header.Get("Authorization"))
	}
	if profile = must(client.UpdateProfile(t.Context(), tokens.AccessToken, ProfileUpdate{Name: new("Grace")}))(t); profile.Name != "Grace" || len(profile.Fields) != 2 {
		t.Errorf("the profile is %s with %#v", profile.Name, profile.Fields)
	}
	sentTo(t, c, fakechabi.Me, map[string]any{"name": "Grace"})
	must(client.UpdateProfile(t.Context(), tokens.AccessToken, ProfileUpdate{Name: new(""), Fields: map[string]any{"remote": true}}))(t)
	sentTo(t, c, fakechabi.Me, map[string]any{"name": "", "fields": map[string]any{"remote": true}})

	// Without values there is no member, as an older server would refuse it. Chabi says what is wrong.
	_, err := client.UpdateProfile(t.Context(), tokens.AccessToken, ProfileUpdate{Fields: map[string]any{}})
	failed(t, err, ErrAPI, CodeValidationFailed)
	sentTo(t, c, fakechabi.Me, map[string]any{})
	_, err = client.Register(t.Context(), Registration{Email: "b@example.com", Password: NewSecret(goodPassword), Fields: map[string]any{}})
	if e := failed(t, err, ErrAPI, CodeValidationFailed); e.Details()["fields.team"] != "is required" {
		t.Errorf("the details are %v", e.Details())
	}
	sentTo(t, c, fakechabi.Register, map[string]any{"client_id": c.ClientID, "email": "b@example.com", "password": goodPassword})

	before := len(c.Requests())
	_, err = client.UpdateProfile(t.Context(), Secret{}, ProfileUpdate{Name: new("x")})
	notSent(t, "no access token", c, before, err)
}

// Every whole number of Go is sent with all its digits. What could have lost some, and what no
// field can have, is refused before anything is sent.
func TestOnlyExactValuesAreSent(t *testing.T) {
	c := fakechabi.NewWith(t, fakechabi.Options{Fields: declaredFields()})
	client := publicOf(t, c)
	access := must(client.Login(t.Context(), credentialsOf(c.User)))(t).AccessToken
	for _, value := range []any{
		int(7), int8(7), int16(7), int32(7), int64(7), uint(7), uint8(7), uint16(7), uint32(7), uint64(7), number("7"),
		int64(maxExact), uint64(maxExact), number("9007199254740991"), int64(-maxExact), number("-9007199254740991"),
	} {
		profile := must(client.UpdateProfile(t.Context(), access, ProfileUpdate{Fields: map[string]any{"badge": value}}))(t)
		text := fmt.Sprint(value)
		sentTo(t, c, fakechabi.Me, map[string]any{"fields": map[string]any{"badge": number(text)}})
		if fmt.Sprintf("%T %[1]v", profile.Fields["badge"]) != "int64 "+text {
			t.Errorf("%T %[1]v came back as %T %[2]v", value, profile.Fields["badge"])
		}
	}
	type text string
	marker := "MARKER"
	for name, value := range map[string]any{
		"a float64": float64(9007199254740991), "a whole float64": 4938170.0, "a float32": float32(1.5), "a decimal": number("4938170.5"),
		"an exponent": number("4938170e2"), "an empty number": number(""), "text as a number": number("MARKER"), "a number beyond int64": number("49381709223372036854775808"),
		"a list": []string{marker}, "a map": map[string]any{marker: marker}, "a pointer": &marker, "a Secret": NewSecret(marker), "another type": text(marker),
		"raw JSON": json.RawMessage(`"MARKER"`), "bytes": []byte(marker),
	} {
		fields := map[string]any{"team": "Sales", "badge": value}
		before := len(c.Requests())
		for what, call := range map[string]func() error{
			"UpdateProfile": func() error {
				_, err := client.UpdateProfile(t.Context(), access, ProfileUpdate{Fields: fields})
				return err
			},
			"Register": func() error {
				_, err := client.Register(t.Context(), Registration{Email: "x@example.com", Password: NewSecret(goodPassword), Fields: fields})
				return err
			},
		} {
			err := call()
			notSent(t, what+" with "+name, c, before, err, "MARKER", "4938170", "9007199254740991", "9.007199254740991e+15", "Sales")
			if err != nil && !strings.Contains(err.Error(), `"badge"`) {
				t.Errorf("%s with %s: the error does not name the field: %v", what, name, err)
			}
		}
	}
}

// fieldReaders are the ways values of user fields come in, each given the JSON of the member, or
// "" for none.
func fieldReaders(t *testing.T) map[string]func(member string) (map[string]any, error) {
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	with := func(object, member string) json.RawMessage {
		if member == "" {
			return json.RawMessage(object + "}")
		}
		return json.RawMessage(object + `,"fields":` + member + "}")
	}
	const user = `{"id":"u-1","email":"ada@example.com"`
	return map[string]func(string) (map[string]any, error){
		"a user": func(member string) (map[string]any, error) {
			u, err := userOf(with(user, member))
			if err != nil {
				return nil, err
			}
			return u.Fields, nil
		},
		"a profile": func(member string) (map[string]any, error) {
			p, err := profileOf(with(user+`,"roles":[]`, member))
			if err != nil {
				return nil, err
			}
			return p.Fields, nil
		},
		"the user of tokens": func(member string) (map[string]any, error) {
			tokens, err := tokensOf(json.RawMessage(`{"access_token":"a","expires_in":1,"user":`+string(with(user, member))+"}"), time.Now())
			if err != nil {
				return nil, err
			}
			return tokens.User.Fields, nil
		},
		"an invitation": func(member string) (map[string]any, error) {
			i, err := invitationOf(with(`{"id":"i","tenant_id":"t","email":"e","status":"pending","role_ids":[],"group_ids":[],"invited_by_type":"root","mailed":true,`+
				`"expires_at":"2026-12-30T10:00:00Z","created_at":"2026-12-30T10:00:00Z","updated_at":"2026-12-30T10:00:00Z"`, member))
			if err != nil {
				return nil, err
			}
			return i.Fields, nil
		},
		"a token": func(member string) (map[string]any, error) {
			changes := map[string]any{}
			if member != "" {
				changes["fields"] = json.RawMessage(member)
			}
			claims, err := v.Verify(t.Context(), c.SignAccessToken(changes))
			if err != nil {
				return nil, err
			}
			return claims.Fields, nil
		},
	}
}

func TestFieldValuesAreReadExactly(t *testing.T) {
	for what, read := range fieldReaders(t) {
		for member, want := range map[string]map[string]any{
			"": {}, "null": {}, "{}": {}, // an older server sends none
			`{"badge":9007199254740991}`:           {"badge": int64(maxExact)},
			`{"badge":-9007199254740991}`:          {"badge": int64(-maxExact)},
			`{"badge":9007199254740993}`:           {"badge": int64(maxExact + 2)},
			`{"badge":9223372036854775807}`:        {"badge": int64(1<<63 - 1)},
			`{"badge":-9223372036854775808}`:       {"badge": int64(-1 << 63)},
			`{"badge":0,"seats":-0}`:               {"badge": int64(0), "seats": int64(0)},
			`{"team":"9007199254740991"}`:          {"team": "9007199254740991"},
			`{"team":"","note":"\u003ca\u003e\n"}`: {"team": "", "note": "<a>\n"},
			` { "remote" : true , "x" : false } `:  {"remote": true, "x": false},
		} {
			got, err := read(member)
			if err != nil {
				t.Errorf("%s with %q: %v", what, member, err)
				continue
			}
			sameFields(t, what+" with "+member, got, want)
		}
	}
}

func TestMalformedFieldsAreRefused(t *testing.T) {
	malformed := slices.Concat(sharedCases(t).Fields.Malformed, []string{
		`{"badge":1.0}`, `{"badge":4938170e2}`, `{"badge":4938170E-1}`, `{"badge":1e999}`, `{"remote":true,"team":["MARKER"]}`, `["MARKER"]`, "7.5", "false",
	})
	for what, read := range fieldReaders(t) {
		for _, member := range malformed {
			fields, err := read(member)
			var e *Error
			if fields != nil || !errors.As(err, &e) {
				t.Errorf("%s with %s gave %v, %v", what, member, fields, err)
				continue
			}
			if what == "a token" {
				if !errors.Is(err, ErrToken) || e.Code != CodeInvalidToken || e.Reason() != "malformed" {
					t.Errorf("%s with %s: got %v because of %q", what, member, err, e.Reason())
				}
			} else if failed(t, err, ErrUnavailable, CodeInvalidResponse); !strings.Contains(e.Message, "fields") {
				t.Errorf("%s with %s is reported as %q", what, member, e.Message)
			}
			noMarkerIn(t, err, "MARKER", "4938170", "9223372036854775808")
		}
	}
	// As with the other claims, an outage does not hide it.
	c := fakechabi.New(t)
	v := verifierOf(t, c)
	c.FailJWKS(true)
	refuses(t, "a decimal while the keys are not to be had", v, c.SignAccessToken(map[string]any{"fields": map[string]any{"badge": 1.5}}), CodeInvalidToken, "malformed")
}

func TestSignUpFields(t *testing.T) {
	withoutRaw := func(list []SignUpField) []SignUpField {
		for i := range list {
			if !json.Valid(list[i].Raw) {
				t.Errorf("Raw is %q", list[i].Raw)
			}
			list[i].Raw = nil
		}
		return list
	}
	want := []SignUpField{
		{Name: "team", Label: "Team", Type: FieldString, Options: []string{"Research", "Sales"}, MaxLength: 200, RequiredAtSignUp: true},
		{Name: "badge", Label: "Badge number", Type: FieldInteger, Options: []string{}},
		{Name: "remote", Label: "Works remotely", Type: FieldBoolean, Options: []string{}},
	}
	// The ID needs an escape in the query.
	c := fakechabi.NewWith(t, fakechabi.Options{ClientID: "app &+1", Fields: declaredFields()})
	if got := withoutRaw(must(publicOf(t, c).SignUpFields(t.Context()))(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := lastTo(t, c, fakechabi.SignUpFields); got.Method != "GET" || got.URI != fakechabi.SignUpFields+"?client_id=app+%26%2B1" || got.Header.Get("Authorization") != "" {
		t.Errorf("asked with %s %s", got.Method, got.URI)
	}
	// A confidential application says who it is in the header, and nothing in the URL.
	server, client := confidentialApp(t, fakechabi.Options{Fields: declaredFields()})
	if got := withoutRaw(must(client.SignUpFields(t.Context()))(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := lastTo(t, server, fakechabi.SignUpFields); got.URI != fakechabi.SignUpFields || got.Header.Get("Authorization") != basicOf(server.ClientID, clientSecret) {
		t.Errorf("asked with %s and %q", got.URI, got.Header.Get("Authorization"))
	}
	if list := must(publicOf(t, fakechabi.New(t)).SignUpFields(t.Context()))(t); list == nil || len(list) != 0 {
		t.Errorf("no fields are %#v", list)
	}

	good := map[string]any{"name": "team", "label": "MARKER", "type": "string", "options": []string{"MARKER"}, "max_length": 5, "required_at_sign_up": false, "added_later": 1}
	ask := func(entry json.RawMessage) ([]SignUpField, error) {
		return answeredBy(t, 200, `{"data":[`+string(entry)+`]}`).SignUpFields(t.Context())
	}
	if list, err := ask(alteredAnswer(good, "x", nil)); err != nil || len(list) != 1 || list[0].MaxLength != 5 {
		t.Errorf("got %v, %v", list, err)
	}
	null := json.RawMessage("null")
	for member, values := range map[string][]any{
		"name": {nil, null, "", 7}, "label": {nil, null, "", 7}, "type": {nil, null, "", 7}, "options": {nil, null, "MARKER", []any{"MARKER", 7}, []any{nil}},
		"max_length": {nil, null, "5", 5.5, json.RawMessage("99999999999999999999")}, "required_at_sign_up": {nil, null, "true", 1},
	} {
		for _, value := range values {
			list, err := ask(alteredAnswer(good, member, value))
			if e := failed(t, err, ErrUnavailable, CodeInvalidResponse); list != nil || !strings.Contains(e.Message, member) {
				t.Errorf("%v as %s gave %v, %v", value, member, list, err)
			}
			noMarkerIn(t, err, "MARKER")
		}
	}
	for _, body := range []string{"", `{"data":null}`, `{"data":{}}`, `{"data":[null]}`, `{"data":"MARKER"}`} {
		_, err := answeredBy(t, 200, body).SignUpFields(t.Context())
		noMarkerIn(t, failed(t, err, ErrUnavailable, CodeInvalidResponse), "MARKER")
	}
}

// ---- what is shown ----

// fieldBearing are the values of the SDK that hold values of user fields.
func fieldBearing() map[string]any {
	fields := map[string]any{"team": "FIELD-MARKER", "badge": int64(maxExact), "remote": true}
	raw := json.RawMessage(`{"fields":{"team":"FIELD-MARKER","badge":9007199254740991,"remote":true}}`)
	user := User{ID: "shown-1", Email: "ada@example.com", Fields: fields, Raw: raw}
	profile := Profile{User: user, Roles: []string{"member"}}
	claims := Claims{Subject: "shown-1", Roles: []string{"member"}, Fields: fields, Raw: raw}
	registration := Registration{Email: "shown-1@example.com", Password: NewSecret("PASSWORD-MARKER"), Fields: fields}
	update := ProfileUpdate{Name: new("shown-1"), Fields: fields}
	invitation := Invitation{ID: "shown-1", Fields: fields, Raw: raw}
	sent := SentInvitation{Invitation: invitation, Token: NewSecret("TOKEN-MARKER")}
	input := InvitationInput{Email: "shown-1@example.com", Fields: fields}
	acceptance := InvitationAcceptance{Token: NewSecret("TOKEN-MARKER"), Name: new("shown-1"), Fields: fields}
	return map[string]any{
		"User": user, "*User": &user, "Profile": profile, "*Profile": &profile, "Claims": claims, "*Claims": &claims,
		"Registration": registration, "*Registration": &registration, "ProfileUpdate": update, "*ProfileUpdate": &update,
		"Invitation": invitation, "*Invitation": &invitation, "SentInvitation": sent, "*SentInvitation": &sent,
		"InvitationInput": input, "*InvitationInput": &input, "InvitationAcceptance": acceptance, "*InvitationAcceptance": &acceptance,
	}
}

// fmt does not ask a type for %w and %p, and cannot in an unexported field: the comment of User
// says so. With the verbs that people print a struct with, a pointer in such a field is an address.
func TestNoFieldValueIsPrinted(t *testing.T) {
	type pointers struct {
		User         *User
		Profile      *Profile
		Claims       *Claims
		Registration *Registration
		Update       *ProfileUpdate
	}
	type hiddenPointers struct {
		user         *User
		profile      *Profile
		claims       *Claims
		registration *Registration
		update       *ProfileUpdate
	}
	type embedded struct{ User }
	verbs := slices.DeleteFunc(slices.Clone(allVerbs), func(verb string) bool { return strings.HasSuffix(verb, "w") || strings.HasSuffix(verb, "p") })
	none := func(what string, v any, json bool) {
		t.Helper()
		for form, text := range printedWith(v, verbs) {
			if form != slogJSON || json { // a struct, slice or map goes through json.Marshal there
				noMarker(t, what+", "+form, text, "MARKER", "9007199254740991")
				if strings.Contains(text, "true") {
					t.Errorf("%s, %s: a boolean is in %.200s", what, form, text)
				}
			}
		}
	}
	values := fieldBearing()
	for name, v := range values {
		none(name, v, true)
		if text := fmt.Sprintf("%+v", v); !strings.Contains(text, "shown-1") {
			t.Errorf("%s: what is of use is gone too: %s", name, text)
		}
		if text := printed(v)["slog text"]; !strings.Contains(text, "shown-1") {
			t.Errorf("%s: what is of use is gone from the log: %s", name, text)
		}
		none(name+" in a struct", holder{v}, false)
		none(name+" in a pointer to a struct", &holder{v}, false)
		none(name+" in a slice", []any{v}, false)
		none(name+" in a map", map[string]any{"k": v}, false)
		none(name+" behind a pointer", &v, false)
	}
	user, profile, claims := values["User"].(User), values["Profile"].(Profile), values["Claims"].(Claims)
	registration, update := values["Registration"].(Registration), values["ProfileUpdate"].(ProfileUpdate)
	pointer := &user
	none("pointers in exported fields", pointers{&user, &profile, &claims, &registration, &update}, false)
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		inside := hiddenPointers{&user, &profile, &claims, &registration, &update}
		for _, v := range []any{inside, &inside, hider{&user}, hider{Tokens{User: &user}}, hider{&Tokens{User: &user}}} {
			noMarker(t, "unexported fields, "+verb, fmt.Sprintf(verb, v), "MARKER", "9007199254740991")
		}
	}
	none("a pointer to a pointer", &pointer, false)
	none("a list of users", []User{user}, false)
	none("a list of *User", []*User{&user}, false)
	none("a struct that embeds a user", embedded{user}, true)
	none("tokens", Tokens{User: &user}, true)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		noMarkerIn(t, fmt.Errorf("failed for "+verb, &registration), "MARKER", "9007199254740991")
	}
	for _, v := range []any{(*User)(nil), (*Profile)(nil), (*Claims)(nil), (*ProfileUpdate)(nil), (*Invitation)(nil), (*SentInvitation)(nil), User{}, Profile{}, Claims{}, ProfileUpdate{}, Invitation{}, SentInvitation{}, InvitationInput{}, InvitationAcceptance{}} {
		if forms := printed(v); forms["%v"] == "" || strings.Contains(forms["%v"], "PANIC") {
			t.Errorf("%T prints as %q", v, forms["%v"])
		}
	}
	// The limits that the comments state: an unexported field, and slog's JSON handler, which uses
	// json.Marshal for a struct.
	if text := fmt.Sprintf("%v", hider{user}); !strings.Contains(text, "MARKER") {
		t.Errorf("the limit is gone; correct the comments: %s", text)
	}
	if text := printed(holder{user})[slogJSON]; !strings.Contains(text, "MARKER") {
		t.Errorf("the limit is gone; correct the comments: %s", text)
	}
}

// A server or a proxy that repeats a value does not get it into an error.
func TestNoErrorRepeatsAFieldValue(t *testing.T) {
	const hidden = "status 400; the message repeats a secret of the request and is not shown"
	cases := sharedCases(t).Fields.Repeats
	for _, c := range cases {
		text := must(json.Marshal(map[string]any{"error": map[string]any{"code": "validation_failed", "message": c.Text, "details": map[string]any{"fields.x": c.Text}}}))(t)
		client := answeredBy(t, 400, string(text))
		fields := decodeAny(c.Fields).(map[string]any)
		_, registered := client.Register(t.Context(), Registration{Email: "ada@example.com", Password: NewSecret(goodPassword), Fields: fields})
		_, updated := client.UpdateProfile(t.Context(), NewSecret("access"), ProfileUpdate{Name: new("Ada"), Fields: fields})
		_, requested := client.Request(t.Context(), "PATCH", "/api/v1/tenants/t/users/u", RequestOptions{Bearer: NewSecret("root"), Body: map[string]any{"fields": fields}})
		for call, err := range map[string]error{"Register": registered, "UpdateProfile": updated, "Request": requested} {
			if e := failed(t, err, ErrAPI, CodeValidationFailed); e.Message != hidden {
				t.Errorf("%s, %s: got the message %q", call, c.Name, e.Message)
			}
			noMarkerIn(t, err, "MARKER", "493817")
		}
	}
	// The name of a field is no secret, and neither is a name or an email address beside the fields.
	const message = "badge of Ada, ada@example.com is wrong"
	text := must(json.Marshal(map[string]any{"error": map[string]any{"code": "validation_failed", "message": message}}))(t)
	_, err := answeredBy(t, 400, string(text)).Register(t.Context(), Registration{
		Email: "ada@example.com", Name: "Ada", Password: NewSecret(goodPassword), Fields: map[string]any{"badge": 7, "remote": true, "team": nil},
	})
	if e := failed(t, err, ErrAPI, CodeValidationFailed); e.Message != message {
		t.Errorf("got the message %q", e.Message)
	}
}

func TestTheGateGivesEveryCallerItsOwnFields(t *testing.T) {
	first := &Tokens{User: &User{ID: "u", Fields: map[string]any{"team": "a"}}}
	second := copyOf(first)
	if !maps.Equal(second.User.Fields, first.User.Fields) {
		t.Fatalf("the copy has %v", second.User.Fields)
	}
	second.User.Fields["team"] = "b"
	if first.User.Fields["team"] != "a" {
		t.Error("two callers share the fields")
	}
}

func TestSharedFieldBodies(t *testing.T) {
	const hidden = "status 400; the message repeats a secret of the request and is not shown"
	for _, c := range sharedCases(t).Fields.Bodies {
		text := must(json.Marshal(map[string]any{"error": map[string]any{"code": "validation_failed", "message": c.Text}}))(t)
		_, err := answeredBy(t, 400, string(text)).Request(t.Context(), "PATCH", "/api/v1/users/me", RequestOptions{Bearer: NewSecret("access"), Body: c.Body})
		if e := failed(t, err, ErrAPI, CodeValidationFailed); e.Message != hidden {
			t.Errorf("%s: got the message %q", c.Name, e.Message)
		}
	}
	// A struct without tags is written like that.
	text := `{"error":{"code":"validation_failed","message":"no MARKER here"}}`
	_, err := answeredBy(t, 400, text).Request(t.Context(), "PATCH", "/api/v1/users/me", RequestOptions{
		Bearer: NewSecret("access"), Body: ProfileUpdate{Fields: map[string]any{"email": "MARKER"}},
	})
	noMarkerIn(t, failed(t, err, ErrAPI, CodeValidationFailed), "MARKER")
}

func TestSharedRequestIDs(t *testing.T) {
	ask := func(name, id string, shown bool, r request) {
		t.Helper()
		inMeta := must(json.Marshal(map[string]any{"error": map[string]any{"code": "email_taken", "message": "m"}, "meta": map[string]any{"request_id": id}}))(t)
		for where, client := range map[string]httpOptions{
			"the body":   {client: canned(409, nil, string(inMeta))},
			"the header": {client: canned(409, map[string]string{"X-Request-ID": id}, `{"error":{"code":"email_taken","message":"m"}}`)},
		} {
			_, err := mustTransport(t, "https://id.example.com", client).call(t.Context(), r)
			want := ""
			if shown {
				want = id
			}
			if e := failed(t, err, ErrAPI, CodeEmailTaken); e.RequestID != want {
				t.Errorf("%s, in %s: got the request ID %q, want %q", name, where, e.RequestID, want)
			}
		}
	}
	post := func(body any) request { return request{method: "POST", path: "/x", json: body} }
	for _, c := range sharedCases(t).Fields.RequestIDs {
		ask(c.Name, c.RequestID, c.Shown, post(map[string]any{"email": "ada@example.com", "password": NewSecret(goodPassword), "fields": c.Fields}))
	}
	// The rule is for all of a body, but not for what the application is known by.
	ask("a short code in a form", "id-c0de-1", true, request{method: "POST", path: "/x", form: url.Values{"code": {"c0de"}}})
	ask("the whole of it in a form", "C0DE", false, request{method: "POST", path: "/x", form: url.Values{"code": {"c0de"}}})
	ask("percent-encoded", "a%2Fb", false, post(map[string]any{"password": "a/b"}))
	ask("15 bytes", "id-0123456789abcde", true, post(map[string]any{"password": "0123456789abcde"}))
	ask("16 bytes", "id-0123456789abcdef", false, post(map[string]any{"password": "0123456789abcdef"}))
	ask("a short bearer token", "id-t0ken-1", false, request{method: "GET", path: "/x", authorization: "Bearer t0ken"})
	ask("a short client secret", "id-s3cret-1", false, request{method: "POST", path: "/x", authorization: basicOf("app", "s3cret")})
	ask("a short client secret in a form", "id-s3cret-1", false, request{method: "POST", path: "/x", form: url.Values{"client_secret": {"s3cret"}}})
	ask("a short client secret in JSON", "id-s3cret-1", false, post(map[string]any{"client_secret": "s3cret"}))
	ask("a short value of the query", "id-t0ken-1", false, request{method: "GET", path: "/x?token=t0ken"})
}

func TestARefusedValueNamesOnlyAPossibleField(t *testing.T) {
	c := fakechabi.New(t)
	client := publicOf(t, c)
	register := func(r Registration) error {
		r.Email, r.Password = "ada@example.com", NewSecret(goodPassword)
		_, err := client.Register(t.Context(), r)
		return err
	}
	update := func(u ProfileUpdate) error {
		_, err := client.UpdateProfile(t.Context(), NewSecret("access"), u)
		return err
	}
	const broken = "MARKER\xff"
	long := strings.Repeat("a", 41)
	for name, named := range map[string]bool{
		"badge": true, "a": true, long[1:]: true, long: false, "MARKER": false, "marker@example.com": false, "9marker": false, "marker\n": false, "": false, broken: false,
	} {
		for what, value := range map[string]any{"a float64": 4938.170625, "a json.Number": number("4938.170625"), "a broken string": broken} {
			fields := map[string]any{name: value}
			for _, err := range []error{register(Registration{Fields: fields}), update(ProfileUpdate{Fields: fields})} {
				notSent(t, what, c, 0, err, "MARKER", "4938.170625")
				if err == nil {
					continue
				}
				if named && !strings.Contains(err.Error(), fmt.Sprintf("%q", name)) || !named && !strings.Contains(err.Error(), "a value in fields") {
					t.Errorf("%s as %q gave %v", what, name, err)
				}
				if !named && (strings.Contains(err.Error(), "marker") || strings.Contains(err.Error(), long)) {
					t.Errorf("%s: the name is in %v", what, err)
				}
			}
		}
	}
	for _, err := range []error{register(Registration{Name: broken}), update(ProfileUpdate{Name: new(broken)})} {
		notSent(t, "a name that is not UTF-8", c, 0, err, "MARKER")
		if err != nil && !strings.Contains(err.Error(), ".Name") {
			t.Errorf("the error does not say what is wrong: %v", err)
		}
	}
}
