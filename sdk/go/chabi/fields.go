package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"
)

// This file has the values of a tenant's user fields: what is sent, what is read, and what a
// user changes. A value is a string, an int64 or a bool. It never goes through a float64, which
// does not hold every whole number that a field can have, and no error has one in it.

// The types of a user field, in SignUpField.Type.
const (
	FieldString  = "string"
	FieldInteger = "integer"
	FieldBoolean = "boolean"
)

// SignUpField is a user field that a sign-up form asks for.
type SignUpField struct {
	// Name is the key of the value in Registration.Fields, and Label is what a form calls it.
	Name, Label string
	// Type is FieldString, FieldInteger or FieldBoolean.
	Type string
	// Options are the only values that a string can have. Any text is allowed when it is empty.
	Options []string
	// MaxLength is the most characters that a string can have, and 0 for the other types.
	MaxLength int
	// RequiredAtSignUp says that Register needs a value.
	RequiredAtSignUp bool
	Raw              json.RawMessage
}

// ProfileUpdate is a change that users make to their own profile. What is left out keeps its
// value. What [Registration] says about its Fields and about printing holds here too.
type ProfileUpdate struct {
	// Name is the new name, or nil.
	Name *string
	// Fields are the new values by the name of the field. A nil value clears the field.
	Fields map[string]any
}

func (u ProfileUpdate) shown() []shown {
	if u.Name == nil {
		return nil
	}
	return []shown{{"Name", *u.Name}}
}

// Format implements fmt.Formatter without the values of the fields.
func (u ProfileUpdate) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "ProfileUpdate", u.shown())
}

// LogValue implements slog.LogValuer without the values of the fields.
func (u ProfileUpdate) LogValue() slog.Value { return logShown(u.shown()) }

// SignUpFields gives the user fields that users of the application's tenant fill in themselves,
// the oldest first, for a sign-up form. The list can be empty. A field that only administrators
// set is not in it.
func (a *authAPI) SignUpFields(ctx context.Context) ([]SignUpField, error) {
	own, authorization := a.identify()
	path := routeSignUpFields.path
	if len(own) > 0 { // a public application: a GET has no body
		query := url.Values{}
		for name, value := range own {
			query.Set(name, value)
		}
		path += "?" + query.Encode()
	}
	answer, err := a.call(ctx, request{method: routeSignUpFields.method, path: path, authorization: authorization})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of sign-up fields", signUpFieldOf)
}

// UpdateProfile changes the name and the user fields of the user an access token belongs to, and
// gives the profile after that. A user can set the fields that SignUpFields lists. Chabi answers
// any other name as one that does not exist: CodeValidationFailed, with the key "fields.<name>" in
// Error.Details.
//
// It overwrites what somebody else changed since the profile was read.
func (a *authAPI) UpdateProfile(ctx context.Context, accessToken Secret, update ProfileUpdate) (*Profile, error) {
	if err := needed(argument{"the access token", accessToken.Reveal()}); err != nil {
		return nil, err
	}
	body := members{}
	if update.Name != nil {
		if err := checkText("ProfileUpdate.Name", *update.Name); err != nil {
			return nil, err
		}
		body["name"] = *update.Name
	}
	if err := body.fields("ProfileUpdate.Fields", update.Fields); err != nil {
		return nil, err
	}
	answer, err := a.call(ctx, request{method: routeUpdateProfile.method, path: routeUpdateProfile.path, json: body, authorization: bearer(accessToken)})
	if err != nil {
		return nil, err
	}
	return profileOf(answer)
}

// possibleName is what the name of a field looks like (src/internal/service/userfields.go).
var possibleName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// valueIn is what an error calls a value. A name that no field can have may be what a user typed,
// and is not repeated.
func valueIn(what, name string) string {
	if !possibleName.MatchString(name) {
		return "chabi: " + what + ": a value in fields"
	}
	return fmt.Sprintf("chabi: %s: the value for %q", what, name)
}

// checkText refuses what json.Marshal would change: a byte that is not UTF-8 becomes another
// character, and Chabi would keep that one.
func checkText(what, text string) error {
	if !utf8.ValidString(text) {
		return fmt.Errorf("chabi: %s is not valid UTF-8", what)
	}
	return nil
}

// fields puts the values of user fields into a body, or refuses one that is of a type no field
// has. That includes the float types, also for a whole number: a large one has been rounded by
// then. The error does not show the value: see valueIn.
func (m members) fields(what string, given map[string]any) error {
	if len(given) == 0 {
		return nil
	}
	values := make(map[string]any, len(given))
	for _, name := range slices.Sorted(maps.Keys(given)) { // the same error every time
		value := given[name]
		switch v := value.(type) {
		case string:
			if !utf8.ValidString(v) {
				return errors.New(valueIn(what, name) + " is not valid UTF-8")
			}
		case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		case json.Number:
			whole, err := strconv.ParseInt(v.String(), 10, 64)
			if err != nil { // err quotes the value
				return errors.New(valueIn(what, name) + " is not a whole number, or is too large")
			}
			value = whole
		default:
			return errors.New(valueIn(what, name) + " must be a string, a bool, nil or an integer type; decode JSON with UseNumber, because a float64 may have lost digits")
		}
		values[name] = value
	}
	m["fields"] = values
	return nil
}

// fieldValues reads the values of user fields. No values are an empty map, and not nil. ok is
// false when one is no text, whole number that an int64 holds, true or false.
func fieldValues(raw map[string]json.RawMessage) (values map[string]any, ok bool) {
	values = make(map[string]any, len(raw))
	for name, text := range raw {
		if values[name], ok = fieldValue(text); !ok {
			return nil, false
		}
	}
	return values, true
}

// fieldValue reads one value, of which it is known that it is JSON.
func fieldValue(text json.RawMessage) (any, bool) {
	switch string(text) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	if len(text) > 0 && text[0] == '"' {
		var value string
		err := json.Unmarshal(text, &value)
		return value, err == nil
	}
	whole, err := strconv.ParseInt(string(text), 10, 64)
	return whole, err == nil
}

// fields are the values of user fields in an answer. A server from before user fields sends none.
func (a *answer) fields() map[string]any {
	var raw map[string]json.RawMessage
	a.read("fields", &raw)
	values, ok := fieldValues(raw)
	if !ok {
		a.fail("fields")
	}
	return values
}

func signUpFieldOf(raw json.RawMessage) (*SignUpField, error) {
	from := answerOf(raw, "the sign-up field")
	field := &SignUpField{Name: from.text("name"), Label: from.text("label"), Type: from.text("type"), Options: from.texts("options"), Raw: raw}
	if field.Options == nil {
		from.fail("options")
	}
	if !from.read("max_length", &field.MaxLength) {
		from.fail("max_length")
	}
	if !from.read("required_at_sign_up", &field.RequiredAtSignUp) {
		from.fail("required_at_sign_up")
	}
	if from.err != nil {
		return nil, from.err
	}
	return field, nil
}
