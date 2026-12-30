package httpapi_test

import (
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/api"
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

// TestOpenAPIDescribesIdentityProviders checks that the document has every
// member of a provider, in the answers and in the request.
func TestOpenAPIDescribesIdentityProviders(t *testing.T) {
	// block is what follows the line start, up to the next line that starts with end.
	block := func(start, end string) string {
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
