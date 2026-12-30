package httpapi_test

import (
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/api"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// TestOpenAPIMatchesRoutes keeps the published API description honest: every
// route the server registers must be documented, and nothing may be
// documented that the server does not serve.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	documented := map[string]bool{}
	path := ""
	inPaths := false
	for _, line := range strings.Split(string(api.OpenAPI), "\n") {
		switch {
		case line == "paths:":
			inPaths = true
		case inPaths && line != "" && !strings.HasPrefix(line, " "):
			inPaths = false
		case inPaths && strings.HasPrefix(line, "  /"):
			path = strings.TrimSuffix(strings.TrimSpace(line), ":")
		case inPaths && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     "):
			method := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(line), ":"))
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
				documented[method+" "+path] = true
			}
		}
	}
	if len(documented) < 40 {
		t.Fatalf("only %d operations parsed from the spec; the parser or the spec is broken", len(documented))
	}

	env := testutil.NewEnv(t, memory.New(), nil)
	served := map[string]bool{}
	for _, r := range httpapi.New(env.Svc, httpapi.Config{MetricsEnabled: true}, testutil.Logger()).Routes() {
		served[r] = true
	}
	var problems []string
	for r := range served {
		if !documented[r] {
			problems = append(problems, "served but not documented: "+r)
		}
	}
	for r := range documented {
		if !served[r] {
			problems = append(problems, "documented but not served: "+r)
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("api/openapi.yaml is out of sync with the router:\n%s", strings.Join(problems, "\n"))
	}
}

// specBlock is what follows the line start of the document, up to the next line
// that starts with the indentation end.
func specBlock(t *testing.T, start, end string) string {
	t.Helper()
	_, rest, ok := strings.Cut(string(api.OpenAPI), "\n"+start+"\n")
	if !ok {
		t.Fatalf("no line %q", start)
	}
	var out strings.Builder
	for _, line := range strings.Split(rest, "\n") {
		if strings.HasPrefix(line, end) && !strings.HasPrefix(line, end+" ") {
			break
		}
		out.WriteString(line + "\n")
	}
	return out.String()
}

// TestOpenAPIDescribesIdentityProviders checks that the document has every
// member of a provider, in the answers and in the request.
func TestOpenAPIDescribesIdentityProviders(t *testing.T) {
	block := func(start, end string) string { t.Helper(); return specBlock(t, start, end) }
	schema, op := block("    IdentityProvider:", "    "), block("      operationId: setIdentityProvider", "      responses")
	_, required, _ := strings.Cut(schema, "required: [")
	required, _, _ = strings.Cut(required, "]")
	view := reflect.TypeFor[service.IdentityProviderView]()
	for i := range view.NumField() {
		name := view.Field(i).Tag.Get("json")
		if !strings.Contains(schema, "\n        "+name+":") || !slices.Contains(strings.Fields(strings.ReplaceAll(required, ",", " ")), name) {
			t.Errorf("the IdentityProvider schema does not have %s, or does not require it", name)
		}
		switch name {
		case "provider", "client_secret_set", "created_at", "updated_at": // not in the request
		default:
			if !strings.Contains(op, "\n                "+name+":") {
				t.Errorf("the request of setIdentityProvider does not have %s", name)
			}
		}
	}
	for _, name := range []string{"ExternalIdentity", "IdentityProvider"} {
		if strings.Contains(block("    "+name+":", "    "), "enum: [google, github]") {
			t.Errorf("%s: a provider can have another name than google and github", name)
		}
	}
	if strings.Contains(block("    Provider:", "    "), "enum:") {
		t.Error("the provider parameter takes other names than google and github")
	}
	if !strings.Contains(string(api.OpenAPI), "`provider_discovery_failed`") {
		t.Error("provider_discovery_failed is not described")
	}
}

// TestOpenAPIDescribesGroups checks the members of a group and of a role in the
// effective permissions against the types that are sent, and that the three
// limits are listed where they are answered.
func TestOpenAPIDescribesGroups(t *testing.T) {
	has := func(name, block, indent string, typ reflect.Type) {
		t.Helper()
		for i := range typ.NumField() {
			if member := typ.Field(i).Tag.Get("json"); !strings.Contains(block, "\n"+indent+member+":") {
				t.Errorf("%s does not have %s", name, member)
			}
		}
	}
	_, group, _ := strings.Cut(specBlock(t, "  schemas:", "  "), "\n    Group:\n") // there is a response Group too
	group, _, _ = strings.Cut(group, "\n    GroupRef:\n")
	has("Group", group, "        ", reflect.TypeFor[domain.Group]())
	has("GroupRef", specBlock(t, "    GroupRef:", "    "), "        ", reflect.TypeFor[domain.GroupRef]())
	effective := specBlock(t, "    EffectivePermission:", "    ")
	has("a role of EffectivePermission", effective, "              ", reflect.TypeFor[domain.RoleRef]())
	if !strings.Contains(effective, "#/components/schemas/GroupRef") {
		t.Error("the groups of a role are not GroupRefs")
	}
	conflict := specBlock(t, "    GroupConflict:", "    ")
	for op, err := range map[string]*domain.Error{
		"createGroup": domain.ErrGroupLimitReached, "assignGroupRole": domain.ErrGroupRoleLimitReached, "addGroupMember": domain.ErrUserGroupLimitReached,
	} {
		if !strings.Contains(conflict, "`"+err.Code+"`") {
			t.Errorf("GroupConflict does not list %s", err.Code)
		}
		if !strings.Contains(specBlock(t, "      operationId: "+op, "    "), `"409": { $ref: "#/components/responses/GroupConflict" }`) {
			t.Errorf("%s does not answer GroupConflict", op)
		}
	}
}

// TestOpenAPIDescribesUserFields checks the members of a field, of the input and
// of what a sign-up form gets against the types in use, and that the two codes
// are listed where they are answered.
func TestOpenAPIDescribesUserFields(t *testing.T) {
	_, schemas, _ := strings.Cut(string(api.OpenAPI), "\n  schemas:\n") // there is a response UserField too
	schema := func(name string) string {
		_, block, _ := strings.Cut(schemas, "\n    "+name+":\n")
		if end := regexp.MustCompile(`(?m)^ {4}\S`).FindStringIndex(block); end != nil {
			block = block[:end[0]]
		}
		return block
	}
	create := specBlock(t, "      operationId: createUserField", "      responses")
	for name, typ := range map[string]reflect.Type{
		"UserField": reflect.TypeFor[domain.UserField](), "UserFieldInput": reflect.TypeFor[service.UserFieldInput](),
		"SignUpField": reflect.TypeFor[service.SignUpField](),
	} {
		var want, got []string
		for i := range typ.NumField() {
			member, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if name == "UserFieldInput" && (member == "name" || member == "type") { // of a create only
				if !strings.Contains(create, "\n                    "+member+":") {
					t.Errorf("createUserField does not have %s", member)
				}
				continue
			}
			want = append(want, member)
		}
		for _, m := range regexp.MustCompile(`(?m)^ {8}(\w+):`).FindAllStringSubmatch(schema(name), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s has %v, want %v", name, got, want)
		}
	}
	conflict := specBlock(t, "    UserFieldConflict:", "    ")
	for op, err := range map[string]*domain.Error{"createUserField": domain.ErrUserFieldLimitReached, "updateUserField": domain.ErrUserFieldInToken} {
		if !strings.Contains(conflict, "`"+err.Code+"`") {
			t.Errorf("UserFieldConflict does not list %s", err.Code)
		}
		if !strings.Contains(specBlock(t, "      operationId: "+op, "    "), `"409": { $ref: "#/components/responses/UserFieldConflict" }`) {
			t.Errorf("%s does not answer UserFieldConflict", op)
		}
	}
}
