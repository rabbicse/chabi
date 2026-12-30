package graphqlapi

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/graph-gophers/graphql-go/ast"
)

// The engine's messages repeat parts of the request: literals, variables,
// names the caller made up and pieces of a document that does not parse. A
// request can hold a password, a reset token or a client secret, so none of
// those messages is sent as it is. queryMessage writes a new one from fixed
// text and from names in our schema, and has a general one for whatever it
// does not recognise, so that a new message of the engine cannot leak.

const generalRefusal = "The request could not be run. Check the document and its variables."

// kind says which names of the schema may fill a place in a message.
type kind int

const (
	typeName      kind = iota // a named type
	typeRef                   // a type with its list and non-null marks
	fieldName                 // a field of an object or an input object
	qualified                 // Type.field
	argName                   // an argument of a field or a directive
	directiveName             // @name
	owner                     // Field "x" or Directive "@x"
	token                     // what a parser expects; the pattern lists them
)

type schemaNames struct {
	types, fields, qualified, args, enumValues, directives map[string]bool
}

func namesOf(s *ast.Schema) schemaNames {
	n := schemaNames{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
	addArgs := func(args ast.ArgumentsDefinition) {
		for _, a := range args {
			n.args[a.Name.Name] = true
		}
	}
	addFields := func(typ string, fields ast.FieldsDefinition) {
		for _, f := range fields {
			n.fields[f.Name], n.qualified[typ+"."+f.Name] = true, true
			addArgs(f.Arguments)
		}
	}
	for name, t := range s.Types {
		n.types[name] = true
		switch t := t.(type) {
		case *ast.ObjectTypeDefinition:
			addFields(name, t.Fields)
		case *ast.InterfaceTypeDefinition:
			addFields(name, t.Fields)
		case *ast.InputObject:
			for _, f := range t.Values {
				n.fields[f.Name.Name], n.qualified[name+"."+f.Name.Name] = true, true
			}
		case *ast.EnumTypeDefinition:
			for _, v := range t.EnumValuesDefinition {
				n.enumValues[v.EnumValue] = true
			}
		}
	}
	for name, d := range s.Directives {
		n.directives[name] = true
		addArgs(d.Arguments)
	}
	return n
}

func (n schemaNames) has(k kind, s string) bool {
	switch k {
	case typeName:
		return n.types[s]
	case typeRef:
		return n.types[strings.Trim(s, "[]!")]
	case fieldName:
		return n.fields[s]
	case qualified:
		return n.qualified[s]
	case argName:
		// A value that fails is named as an argument or as an input field.
		return n.args[s] || n.fields[s]
	case directiveName:
		name, ok := strings.CutPrefix(s, "@")
		return ok && n.directives[name]
	case owner:
		if name, ok := strings.CutPrefix(s, `Field "`); ok {
			return n.fields[strings.TrimSuffix(name, `"`)]
		}
		name, ok := strings.CutPrefix(s, `Directive "`)
		return ok && n.has(directiveName, strings.TrimSuffix(name, `"`))
	case token:
		return true
	}
	return false
}

// rule rewrites one kind of message. The pattern is anchored where the engine
// writes fixed text, and each of its groups is a place for a name, which is
// used only if the schema has it.
type rule struct {
	pattern *regexp.Regexp
	format  string
	kinds   []kind
	// suggests is set for messages that may end in "Did you mean ...?".
	suggests bool
}

func on(pattern, format string, kinds ...kind) rule {
	return rule{pattern: regexp.MustCompile(`(?s)` + pattern), format: format, kinds: kinds}
}

func (r rule) suggesting() rule { r.suggests = true; return r }

var (
	suggestion = regexp.MustCompile(`\.( Did you mean (?:the enum value )?((?:"[_A-Za-z0-9]+"(?:, (?:or )?| or )?)+)\?)$`)
	quotedName = regexp.MustCompile(`"([_A-Za-z0-9]+)"`)
)

var rules = []rule{
	// Syntax. The library's and its scanner's fixed texts; the rest of a
	// message about an unexpected word is the word.
	on(`^syntax error: unexpected .*, expecting (Ident|Int|String|"[^\w\s"]"|"fragment")$`, `syntax error: unexpected input, expecting %s`, token),
	on(`^syntax error: (?:invalid number.*|invalid numeric literal|numeric literal out of range|expected number)$`, `syntax error: invalid number`),
	on(`^syntax error: (?:literal not terminated|comment not terminated)$`, `syntax error: a string or comment is not closed`),
	on(`^syntax error: invalid char escape$`, `syntax error: invalid escape in a string`),
	on(`^syntax error: invalid value$`, `syntax error: invalid value`),
	on(`^syntax error: variable not allowed$`, `syntax error: a variable is not allowed here`),
	on(`^syntax error: maximum nesting depth exceeded$`, `syntax error: maximum nesting depth exceeded`),
	on(`^syntax error: `, `syntax error`),

	// Limits.
	on(`^query length [0-9]+ exceeds the maximum allowed query length`, fmt.Sprintf("The document exceeds the maximum allowed query length of %d bytes.", MaxQueryBytes)),
	on(`^Field ".*" has depth [0-9]+ that exceeds max depth`, fmt.Sprintf("The document exceeds max depth %d.", MaxDepth)),
	on(`^query expands to too many selections`, fmt.Sprintf("query expands to too many selections (limit %d)", MaxSelections)),
	on(`^Overlapping field validation aborted`, `The document has too many fields to compare with each other.`),
	on(`^Too many validation errors`, `Too many validation errors, error limit reached. Validation aborted.`),

	// Fields and arguments.
	on(`^Cannot query field ".*" on type "([^"]*)"\.(?:$| Did you mean )`, `Unknown field on type "%s".`, typeName).suggesting(),
	on(`^Unknown argument ".*" on field "([^"]*)"\.(?:$| Did you mean )`, `Unknown argument on field "%s".`, qualified).suggesting(),
	on(`^Unknown argument ".*" on directive "([^"]*)"\.(?:$| Did you mean )`, `Unknown argument on directive "%s".`, directiveName).suggesting(),
	on(`^((?:Field|Directive) "[^"]*") argument "([^"]*)" of type "([^"]*)" is required, but it was not provided\.$`,
		`%s argument "%s" of type "%s" is required, but it was not provided.`, owner, argName, typeRef),
	on(`^Field "([^"]*)" of type "([^"]*)" must have a selection of subfields\.`, `Field "%s" of type "%s" must have a selection of subfields.`, fieldName, typeRef),
	on(`^Field "([^"]*)" must not have a selection since type "([^"]*)" has no subfields\.$`, `Field "%s" must not have a selection since type "%s" has no subfields.`, fieldName, typeRef),
	on(`^Fields ".*" conflict because `, `Two fields have the same response name and cannot be merged. Give them different aliases.`),

	// Values written in the document.
	on(`^(Int|Float|String|Boolean|ID) cannot represent `, `%s cannot represent the value given.`, typeName),
	on(`^Value ".*" does not exist in "([^"]*)" enum\.`, `The value does not exist in "%s" enum.`, typeName).suggesting(),
	on(`^Enum "([^"]*)" cannot represent non-enum value: `, `Enum "%s" cannot represent the value given.`, typeName).suggesting(),
	on(`^Expected value of type "([^"]*)", found null\.$`, `Expected a value of type "%s", found null.`, typeRef),
	on(`^Expected value of type "([^"]*)", found `, `Expected a value of type "%s".`, typeRef),
	on(`^Expected type "([^"]*)", found `, `Expected a value of type "%s".`, typeRef),
	on(`^Field ".*" is not defined by type "([^"]*)"\.(?:$| Did you mean )`, `A field is not defined by type "%s".`, typeName).suggesting(),
	on(`^Field "([^"]*)" of required type "([^"]*)" was not provided\.$`, `Field "%s" of required type "%s" was not provided.`, qualified, typeRef),
	on(`^OneOf Input Object "([^"]*)" must specify exactly one key\.$`, `OneOf Input Object "%s" must specify exactly one key.`, typeName),
	on(`^Field "([^"]*)" must be non-null\.$`, `Field "%s" must be non-null.`, qualified),

	// Values that only fail when they are read, such as a list where a single
	// value belongs.
	on(`^(?:"[^"]*" of type "[^"]*": )*"([^"]*)" of type "([^"]*)": could not unmarshal `, `The value of "%s" cannot be used as type "%s".`, argName, typeRef),
	on(`^could not unmarshal `, `A value cannot be used as the type expected.`),

	// Variables. The value follows "found", on the same line: a value with a
	// line break of its own matches only the general variable message.
	on(`^Variable "[_A-Za-z0-9]*" has invalid [^\n]*\nOneOf Input Object "([^"\n]*)" must specify exactly one key\.$`,
		`A variable has an invalid value. OneOf Input Object "%s" must specify exactly one key.`, typeName),
	on(`^Variable "[_A-Za-z0-9]*" has invalid [^\n]*\nExpected type "([^"\n]*)", found [^\n]*\.$`, `A variable has an invalid value. Expected type "%s".`, typeRef),
	on(`^Variable ".*" has invalid value.*\nField ".*" is not defined by type "([^"]*)"\.(?:$| Did you mean )`,
		`A variable has a field that is not defined by type "%s".`, typeName).suggesting(),
	on(`^Variable ".*" has invalid `, `A variable has an invalid value.`),
	on(`^Variable ".*" of type "([^"]*)" used in position expecting type "([^"]*)"\.$`,
		`A variable of type "%s" is used in a position expecting type "%s".`, typeRef, typeRef),
	on(`^Variable ".*" is of type "([^"]*)" but must be non-nullable to be used for OneOf Input Object "([^"]*)"\.$`,
		`A variable of type "%s" must be non-nullable to be used for OneOf Input Object "%s".`, typeRef, typeName),
	on(`^Variable ".*" is not defined`, `A variable is used but not defined.`),
	on(`^Variable ".*" is never used`, `A variable is defined but never used.`),
	on(`^Variable ".*" cannot be non-input type "([^"]*)"\.$`, `A variable cannot be of the non-input type "%s".`, typeRef),
	on(`^Unknown type ".*"\.$`, `Unknown type.`),

	// Fragments and directives.
	on(`^Unknown fragment ".*"\.`, `Unknown fragment.`),
	on(`^Fragment ".*" is never used\.$`, `A fragment is defined but never used.`),
	on(`^Cannot spread fragment ".*" within itself`, `A fragment cannot be spread within itself.`),
	on(`^Fragment (?:".*" )?cannot condition on non composite type `, `A fragment cannot have a condition on a type that has no fields.`),
	on(`^Fragment (?:".*" )?cannot be spread here `, `A fragment cannot be spread here: its type does not match.`),
	on(`^Unknown directive ".*"\.$`, `Unknown directive.`),
	on(`^Directive "([^"]*)" may not be used on `, `Directive "%s" may not be used here.`, directiveName),
	on(`^The directive "([^"]*)" can only be used once at this location\.$`, `The directive "%s" can only be used once at this location.`, directiveName),
	on(`^The directive ".*" can only be used once at this location\.$`, `A directive can only be used once at this location.`),

	// Names used twice, and operations.
	on(`^There can be only one operation named `, `There can be only one operation of each name.`),
	on(`^There can be only one fragment named `, `There can be only one fragment of each name.`),
	on(`^There can be only one variable named `, `There can be only one variable of each name.`),
	on(`^There can be only one argument named `, `There can be only one argument of each name.`),
	on(`^There can be only one input field named `, `There can be only one input field of each name.`),
	on(`^This anonymous operation must be the only defined operation\.$`, `This anonymous operation must be the only defined operation.`),
	on(`^no operation with name `, `No operation has the name given in operationName.`),
	on(`^more than one operation in query document and no operation name given$`, `There is more than one operation in the document and no operationName was given.`),
	on(`^(?:no operations in query document|executable document must contain at least one operation)$`, `The document has no operation.`),
	on(`^(?:graphql-ws protocol header is missing|no mutations are offered by the schema)$`, `This kind of operation is not offered.`),
}

// queryMessage is what a client is told instead of the engine's message.
// Suggestions of names are kept only with introspection on.
func queryMessage(msg string, names schemaNames, introspection bool) string {
rules:
	for _, r := range rules {
		m := r.pattern.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		args := make([]any, len(r.kinds))
		for i, k := range r.kinds {
			if !names.has(k, m[i+1]) {
				continue rules
			}
			args[i] = m[i+1]
		}
		out := fmt.Sprintf(r.format, args...)
		if r.suggests && introspection {
			out += names.suggested(msg)
		}
		return out
	}
	return generalRefusal
}

// suggested is the engine's "Did you mean ...?" at the end of msg, if every
// name in it is one of the schema.
func (n schemaNames) suggested(msg string) string {
	m := suggestion.FindStringSubmatch(msg)
	if m == nil {
		return ""
	}
	for _, q := range quotedName.FindAllStringSubmatch(m[2], -1) {
		if !n.fields[q[1]] && !n.args[q[1]] && !n.enumValues[q[1]] {
			return ""
		}
	}
	return m[1]
}
