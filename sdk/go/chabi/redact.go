package chabi

import (
	"fmt"
	"log/slog"
	"reflect"
	"strings"
)

// shown is a field that may be printed. A type that holds a secret lists its fields here
// one by one, so a field that is added later stays hidden until someone decides otherwise.
type shown struct {
	name  string
	value any
}

// formatText writes text with the verb and flags of the call.
func formatText(s fmt.State, verb rune, text string) {
	fmt.Fprintf(s, fmt.FormatString(s, verb), text)
}

// formatShown is the Format method of a type that holds a secret: the type's name and the
// fields that are set, whatever the verb.
func formatShown(s fmt.State, verb rune, name string, fields []shown) {
	var b strings.Builder
	b.WriteString("chabi." + name + "{")
	for _, f := range fields {
		if !isZero(f.value) {
			fmt.Fprintf(&b, "%s:%v ", f.name, f.value)
		}
	}
	b.WriteString("(secrets not shown)}")
	formatText(s, verb, b.String())
}

// logShown is the LogValue method of the same types: a group of the fields that are set.
func logShown(fields []shown) slog.Value {
	attrs := make([]slog.Attr, 0, len(fields))
	for _, f := range fields {
		if !isZero(f.value) {
			attrs = append(attrs, slog.Any(f.name, f.value))
		}
	}
	return slog.GroupValue(attrs...)
}

func isZero(v any) bool { return v == nil || reflect.ValueOf(v).IsZero() }
