package chabi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// redacted is what every printed form of a Secret says, also of an empty one.
const redacted = "[redacted]"

// Secret is a text that must not end up in a log: a token, a code. [Secret.Reveal] gives
// it. The zero value is an empty one.
//
// fmt with any verb, and log/slog with a Secret as the value, show a fixed text. Inside
// another value, also in an unexported field, fmt shows that text or an address.
//
// Two things do show it:
//   - json.Marshal, and so json.Unmarshal reads it back: a token store needs that;
//   - slog's JSON handler, for a struct, slice or map that holds a Secret. It writes those
//     with json.Marshal, and does not ask what is inside for a LogValue. Log the fields
//     that are of use, or give the type of your own a LogValue method.
//
// A printer that follows every pointer by reflection, as some debugging packages do, is
// not stopped either.
//
// Secrets cannot be compared with ==. Compare what Reveal gives.
type Secret struct {
	_ [0]func() // no ==, which would compare the pointers
	// value is behind a pointer because fmt does not always call Format: not for %w and
	// %p, and not in an unexported field. There it prints the fields, and a pointer in a
	// struct as an address.
	value *string
}

// NewSecret makes a Secret of a text, for a token that comes from elsewhere.
func NewSecret(text string) Secret {
	if text == "" {
		return Secret{}
	}
	return Secret{value: &text}
}

// Reveal gives the text.
func (s Secret) Reveal() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// String implements fmt.Stringer without the text.
func (s Secret) String() string { return redacted }

// GoString implements fmt.GoStringer without the text.
func (s Secret) GoString() string { return redacted }

// Format implements fmt.Formatter without the text, whatever the verb.
func (s Secret) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer without the text.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON writes the text itself, as a JSON string.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.Reveal()) }

// UnmarshalJSON reads what MarshalJSON writes. null is an empty Secret.
func (s *Secret) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) != nil { // its error can quote the data
		return errors.New("chabi: a secret must be a JSON string")
	}
	*s = NewSecret(text)
	return nil
}
