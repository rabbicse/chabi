package service

// The values that users have for the declared fields. A value is JSON in one
// canonical form, stored under the ID of its field. No value may be logged,
// audited or repeated in an error; the names of fields may be.

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
)

const (
	// maxFieldInteger is the largest integer that every JSON reader keeps exact.
	maxFieldInteger int64 = 1<<53 - 1
	// maxFieldBytes is for the values of one user in the fields that users edit,
	// and again for those that only administrators edit. With one limit for both,
	// or one for what the user sees, users could fill it up: they would learn how
	// long the hidden values are, or stop an administrator from writing.
	maxFieldBytes = 2048
)

var integerRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// fieldEditor is who writes the values of a user.
type fieldEditor int

const (
	editorUser fieldEditor = iota // the user: fields with edit "user" only
	editorAdmin
)

// fieldSet is the fields that a tenant declares, as one read gave them.
type fieldSet struct {
	declared []*domain.UserField
	byID     map[string]*domain.UserField
	byName   map[string]*domain.UserField
}

// declaredFields reads the tenant's fields from the main store.
func (s *Service) declaredFields(ctx context.Context, tenantID string) (*fieldSet, error) {
	declared, err := s.declarations(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}
	set := &fieldSet{declared: declared, byID: map[string]*domain.UserField{}, byName: map[string]*domain.UserField{}}
	for _, f := range declared {
		set.byID[f.ID], set.byName[f.Name] = f, f
	}
	return set, nil
}

// checkFields checks the values of a new user and returns them by the ID of
// their field, with the fields they were checked against, which the answer
// needs too. A null is the same as no value. With signUp, a value is needed for
// every field that is required at sign-up.
//
// Without input and without signUp nothing is read, and the set is empty for
// that reason, not because the tenant declares nothing. A caller who goes on to
// use merge or requireSignUp needs declaredFields: with the empty set, merge
// drops every value and requireSignUp asks for none.
func (s *Service) checkFields(ctx context.Context, tenantID string, in map[string]json.RawMessage, by fieldEditor, signUp bool) (*fieldSet, map[string]json.RawMessage, error) {
	if len(in) == 0 && !signUp {
		return &fieldSet{}, nil, nil
	}
	fields, err := s.declaredFields(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	set, _, err := fields.check(in, by)
	if err != nil {
		return nil, nil, err
	}
	values, _, err := fields.merge(nil, set, nil)
	if err != nil {
		return nil, nil, err
	}
	if signUp {
		if err := fields.requireSignUp(values); err != nil {
			return nil, nil, err
		}
	}
	return fields, values, nil
}

// check checks the values that by sends, by name, and returns by ID the ones to
// set, in their canonical form, and the ones to clear. For a user, a field that
// only administrators edit gets the answer of one that does not exist.
func (fs *fieldSet) check(in map[string]json.RawMessage, by fieldEditor) (set map[string]json.RawMessage, clear []string, err error) {
	const unknown = "is not a field you can set"
	set = map[string]json.RawMessage{}
	// Sorted, so that the first error does not depend on the order of the map.
	for _, name := range slices.Sorted(maps.Keys(in)) {
		if !fieldNameRe.MatchString(name) {
			// The name can be of any length and content, so it is not repeated.
			return nil, nil, domain.Invalid("fields", "has a name that "+unknown)
		}
		f := fs.byName[name]
		if f == nil || (by != editorAdmin && f.Edit != domain.UserFieldEditUser) {
			return nil, nil, fieldError(name, unknown)
		}
		if string(in[name]) == "null" {
			clear = append(clear, f.ID)
			continue
		}
		value, refusal := canonicalValue(f, in[name])
		if refusal != "" {
			return nil, nil, fieldError(name, refusal)
		}
		set[f.ID] = value
	}
	return set, clear, nil
}

// merge applies what check returned to the values that a user has. It returns
// the user's new values, without those whose field is gone, and the names of the
// fields that changed, sorted. fs must have been read after have: a field that
// is not in it is taken for a deleted one.
func (fs *fieldSet) merge(have, set map[string]json.RawMessage, clear []string) (values map[string]json.RawMessage, changed []string, err error) {
	before, values := fs.apply(have, set, clear)
	for _, f := range fs.declared {
		was, had := before[f.ID]
		is, has := values[f.ID]
		if had != has || !bytes.Equal(was, is) {
			changed = append(changed, f.Name)
		}
	}
	slices.Sort(changed)
	if err := fs.checkSize(values, before); err != nil {
		return nil, nil, err
	}
	return values, changed, nil
}

// apply is merge without a check of the size. before is have without the values
// whose field is gone.
func (fs *fieldSet) apply(have, set map[string]json.RawMessage, clear []string) (before, values map[string]json.RawMessage) {
	before = map[string]json.RawMessage{}
	for id, value := range have {
		if fs.byID[id] != nil {
			before[id] = value
		}
	}
	values = maps.Clone(before)
	maps.Copy(values, set)
	for _, id := range clear {
		delete(values, id)
	}
	return before, values
}

// checkSize refuses values that take more than maxFieldBytes in one half. A user
// can be over the limit, as a change of who edits a field moves its values from
// one half to the other, and as accepting an invitation adds what the person sent
// to what was filled in. They can still write what is no longer than before.
func (fs *fieldSet) checkSize(values, before map[string]json.RawMessage) error {
	for _, byUser := range []bool{true, false} {
		if n := fs.size(values, byUser); n > maxFieldBytes && n > fs.size(before, byUser) {
			who := "the user sets"
			if !byUser {
				who = "administrators set"
			}
			return domain.Invalid("fields", "the values that "+who+" must be at most "+itoa(maxFieldBytes)+" bytes of JSON in all")
		}
	}
	return nil
}

// size is the length of the values of the fields that users edit, or of those
// that only administrators edit.
func (fs *fieldSet) size(values map[string]json.RawMessage, byUser bool) int {
	n := 0
	for id, value := range values {
		if (fs.byID[id].Edit == domain.UserFieldEditUser) == byUser {
			n += len(value)
		}
	}
	return n
}

// requireSignUp refuses values, by ID, that lack one which is required at
// sign-up. A string of spaces only is no value.
func (fs *fieldSet) requireSignUp(values map[string]json.RawMessage) error {
	for _, name := range slices.Sorted(maps.Keys(fs.byName)) {
		f := fs.byName[name]
		if !f.RequiredAtSignUp {
			continue
		}
		value, ok := values[f.ID]
		var text string
		if ok && f.Type == domain.UserFieldString {
			if err := json.Unmarshal(value, &text); err != nil || strings.TrimSpace(text) == "" {
				ok = false
			}
		}
		if !ok {
			return fieldError(name, "is required")
		}
	}
	return nil
}

// userEditable are the values, by ID, whose field exists and may be edited by
// the user.
func (fs *fieldSet) userEditable(values map[string]json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for id, value := range values {
		if f := fs.byID[id]; f != nil && f.Edit == domain.UserFieldEditUser {
			out[id] = value
		}
	}
	return out
}

// names are the sorted names of the fields that values, by ID, are for.
func (fs *fieldSet) names(values map[string]json.RawMessage) []string {
	var out []string
	for id := range values {
		if f := fs.byID[id]; f != nil {
			out = append(out, f.Name)
		}
	}
	slices.Sort(out)
	return out
}

// auditFields adds the names of fields to the metadata of an event, if there
// are any. The names only: an event never holds a value.
func auditFields(md map[string]string, names []string) map[string]string {
	if len(names) == 0 {
		return md
	}
	if md == nil {
		md = map[string]string{}
	}
	md["fields"], _ = auditNames(names)
	return md
}

func fieldError(name, message string) error { return domain.Invalid("fields."+name, message) }

// canonicalValue checks a value of f other than null and returns the form that
// is stored, or why it is refused. The reason never repeats the value.
func canonicalValue(f *domain.UserField, raw json.RawMessage) (value json.RawMessage, refusal string) {
	switch f.Type {
	case domain.UserFieldInteger:
		n, ok := wholeNumber(raw)
		if !ok {
			return nil, "must be a whole number between " + strconv.FormatInt(-maxFieldInteger, 10) + " and " + strconv.FormatInt(maxFieldInteger, 10)
		}
		return strconv.AppendInt(nil, n, 10), ""
	case domain.UserFieldBoolean:
		if !isBoolean(raw) {
			return nil, "must be true or false"
		}
		return bytes.Clone(raw), ""
	}
	text, ok := exactString(raw)
	switch {
	case !ok:
		return nil, "must be a string of valid UTF-8"
	case utf8.RuneCountInString(text) > f.MaxLength:
		return nil, "must be at most " + itoa(f.MaxLength) + " characters"
	case strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' }):
		return nil, "must not contain control characters other than tab and newline"
	case len(f.Options) > 0 && !slices.Contains(f.Options, text):
		return nil, "must be one of the options"
	}
	value, err := exactJSON(text)
	if err != nil {
		return nil, "must be a string of valid UTF-8"
	}
	return value, ""
}

// validValue reports whether a stored value has the type of its field. The type
// cannot change and every write checks it, so another one is damage. The length
// and the options are not looked at: they can have changed since the write.
func validValue(f *domain.UserField, raw json.RawMessage) (ok bool) {
	switch f.Type {
	case domain.UserFieldInteger:
		_, ok = wholeNumber(raw)
	case domain.UserFieldBoolean:
		ok = isBoolean(raw)
	default:
		_, ok = exactString(raw)
	}
	return ok
}

// wholeNumber reads an integer in the allowed range, from the digits and never
// through a float, which would round.
func wholeNumber(raw json.RawMessage) (int64, bool) {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, integerRe.Match(raw) && err == nil && n >= -maxFieldInteger && n <= maxFieldInteger
}

func isBoolean(raw json.RawMessage) bool { return string(raw) == "true" || string(raw) == "false" }

// exactString decodes a JSON string. Bytes that are not UTF-8 and escaped
// halves of a surrogate pair are refused: the JSON package would replace them,
// and the user would get another value than they sent.
func exactString(raw json.RawMessage) (string, bool) {
	var text *string
	if !utf8.Valid(raw) || json.Unmarshal(raw, &text) != nil || text == nil {
		return "", false
	}
	// raw is a valid JSON string from here on.
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++ // the character after the backslash
		if raw[i] != 'u' {
			continue
		}
		r := escapedRune(raw[i+1:])
		i += 4
		if !utf16.IsSurrogate(r) {
			continue
		}
		if raw[i+1] != '\\' || raw[i+2] != 'u' || utf16.DecodeRune(r, escapedRune(raw[i+3:])) == unicode.ReplacementChar {
			return "", false
		}
		i += 6
	}
	return *text, true
}

// escapedRune reads the four digits of a \u escape.
func escapedRune(digits []byte) rune {
	n, _ := strconv.ParseUint(string(digits[:4]), 16, 32)
	return rune(n)
}

// exactJSON is json.Marshal without its HTML escaping, which would rewrite the
// <, > and & of a value.
func exactJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
