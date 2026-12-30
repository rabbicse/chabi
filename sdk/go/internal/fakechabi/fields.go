package fakechabi

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
)

// Field is a user field that the tenant declares and that users fill in themselves. Type is
// "string", "integer" or "boolean". The fake looks at the type of a value only.
type Field struct {
	Name, Label, Type string
	Options           []string
	MaxLength         int
	Required          bool
}

// keepNumbers puts the values of user fields into a body again, with each number as the text
// that was sent (a json.Number): a float64 would not show what became of its digits.
func keepNumbers(text []byte, body map[string]any) {
	var again map[string]any
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	if _, found := body["fields"]; found && decoder.Decode(&again) == nil {
		body["fields"] = again["fields"]
	}
}

var wholeNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func (f Field) fits(value any) bool {
	switch value := value.(type) {
	case string:
		return f.Type == "string"
	case bool:
		return f.Type == "boolean"
	case json.Number:
		return f.Type == "integer" && wholeNumber.MatchString(value.String())
	}
	return false
}

// setFields gives a user's values after a request. null removes one, and one that is left out
// stays (src/internal/service/fieldvalues.go).
func (c *Chabi) setFields(have map[string]any, body map[string]any, signUp bool) (map[string]any, *answer) {
	refused := func(name, why string) (map[string]any, *answer) {
		a := refuse(400, "validation_failed", "request validation failed")
		a.details = map[string]string{"fields." + name: why}
		return nil, a
	}
	values := map[string]any{}
	maps.Copy(values, have)
	given, _ := body["fields"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(given)) {
		i := slices.IndexFunc(c.options.Fields, func(f Field) bool { return f.Name == name })
		switch value := given[name]; {
		case i < 0:
			return refused(name, "is not a field you can set")
		case value == nil:
			delete(values, name)
		case !c.options.Fields[i].fits(value):
			return refused(name, "is of the wrong type")
		default:
			values[name] = value
		}
	}
	for _, f := range c.options.Fields {
		if signUp && f.Required && values[f.Name] == nil {
			return refused(f.Name, "is required")
		}
	}
	return values, nil
}

// signUpFields reads the client ID from the query and no secret from there.
func (c *Chabi) signUpFields(r *http.Request, _ map[string]any) *answer {
	if refused := c.client(r, map[string]any{"client_id": r.URL.Query().Get("client_id")}, false); refused != nil {
		return refused
	}
	list := []any{}
	for _, f := range c.options.Fields {
		list = append(list, map[string]any{
			"name": f.Name, "label": f.Label, "type": f.Type, "options": append([]string{}, f.Options...), "max_length": f.MaxLength,
			"required_at_sign_up": f.Required,
		})
	}
	return &answer{status: 200, plain: map[string]any{"data": list, "meta": map[string]any{"request_id": "req_fields"}}}
}

func (c *Chabi) updateMe(r *http.Request, body map[string]any) *answer {
	_, u, refused := c.bearer(r)
	if refused != nil {
		return refused
	}
	given, _ := body["fields"].(map[string]any)
	name, named := body["name"].(string)
	if !named && len(given) == 0 {
		a := refuse(400, "validation_failed", "request validation failed")
		a.details = map[string]string{"name": "is required"}
		return a
	}
	values, refused := c.setFields(u.Fields, body, false)
	if refused != nil {
		return refused
	}
	if u.Fields = values; named {
		u.Name = name
	}
	return &answer{status: 200, data: profile(u)}
}
