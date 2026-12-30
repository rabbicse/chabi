package chabi

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests read the source of the module and Chabi's API description, not what they do.

const jwtPackage = "github.com/rabbicse/chabi/src/jwt"

// sourceFiles are the parsed files of this package that an application compiles, by name.
func sourceFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	names := must(filepath.Glob("*.go"))(t)
	files := map[string]*ast.File{}
	for _, name := range names {
		if !strings.HasSuffix(name, "_test.go") {
			files[name] = must(parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution))(t)
		}
	}
	if len(files) < 15 {
		t.Fatalf("only %d source files were found", len(files))
	}
	return files
}

func importsOf(t *testing.T, file *ast.File) (paths []string) {
	t.Helper()
	for _, spec := range file.Imports {
		paths = append(paths, must(strconv.Unquote(spec.Path.Value))(t))
	}
	return paths
}

// documentedOperations reads "GET /path" and so on from the text of openapi.yaml, as
// TestOpenAPIMatchesRoutes in src/internal/httpapi does.
func documentedOperations(t *testing.T, document string) []string {
	t.Helper()
	var operations []string
	path, inPaths := "", false
	for line := range strings.Lines(document) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "paths:":
			inPaths = true
		case inPaths && line != "" && !strings.HasPrefix(line, " "):
			inPaths = false
		case inPaths && strings.HasPrefix(line, "  /"):
			path = strings.TrimSuffix(strings.TrimSpace(line), ":")
		case inPaths && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     "):
			switch method := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(line), ":")); method {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
				operations = append(operations, method+" "+path)
			}
		}
	}
	if len(operations) < 40 {
		t.Fatalf("only %d operations were read from openapi.yaml", len(operations))
	}
	return operations
}

// codesOf are the constants Code… of codes.go with their values.
func codesOf(t *testing.T, file *ast.File) map[string]string {
	t.Helper()
	codes := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok {
			for i, name := range spec.Names {
				value, ok := spec.Values[i].(*ast.BasicLit)
				if !ok || !strings.HasPrefix(name.Name, "Code") {
					t.Errorf("codes.go: %s is not a code written as a text", name.Name)
					continue
				}
				codes[name.Name] = must(strconv.Unquote(value.Value))(t)
			}
		}
		return true
	})
	return codes
}

func TestTheSDKMatchesTheOpenAPIDocument(t *testing.T) {
	document := string(must(os.ReadFile("../../../src/api/openapi.yaml"))(t))
	documented := documentedOperations(t, document)
	files := sourceFiles(t)

	for _, r := range append(slices.Clone(routes), route{"GET", "/.well-known/jwks.json"}) {
		if operation := r.method + " " + r.path; !slices.Contains(documented, operation) {
			t.Errorf("the SDK calls %s, which openapi.yaml does not have", operation)
		}
	}
	// A path that is written anywhere else, and the one of the keys.
	written := map[string]bool{}
	for name, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			literal, ok := n.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			path := must(strconv.Unquote(literal.Value))(t)
			if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/.well-known/") {
				written[path] = true
				if !slices.ContainsFunc(documented, func(operation string) bool { return strings.HasSuffix(operation, " "+path) }) {
					t.Errorf("%s has the path %s, which openapi.yaml does not have", name, path)
				}
			}
			return true
		})
	}
	paths := map[string]bool{}
	for _, r := range routes {
		paths[r.path] = true
	}
	if len(written) != len(paths)+1 {
		t.Errorf("the source has %d paths of Chabi; routes and the one of the keys are %d", len(written), len(paths)+1)
	}

	// internal_error is not named in the document, and the others are not Chabi's.
	notThere := []string{
		CodeInternalError,
		CodeUnavailable, CodeInvalidResponse, CodeUnexpected, CodeSignedOut, CodeMissingToken, CodeTokenExpired, CodeIdentityUnavailable,
	}
	codes := codesOf(t, files["codes.go"])
	if len(codes) < 30 {
		t.Fatalf("only %d codes were read from codes.go", len(codes))
	}
	for name, code := range codes {
		if !slices.Contains(notThere, code) && !regexp.MustCompile(`\b`+regexp.QuoteMeta(code)+`\b`).MatchString(document) {
			t.Errorf("%s is %q, which openapi.yaml does not have", name, code)
		}
	}
}

// What a token has to pass is in one file. The rest is the standard library.
func TestOnlyJWSImportsTheJWTPackage(t *testing.T) {
	importers := 0
	for name, file := range sourceFiles(t) {
		for _, path := range importsOf(t, file) {
			first, _, _ := strings.Cut(path, "/")
			switch {
			case path == jwtPackage && name == "jws.go":
				importers++
			case path == jwtPackage:
				t.Errorf("%s imports %s; only jws.go may", name, path)
			case strings.Contains(first, "."):
				t.Errorf("%s imports %s, which is not of the standard library", name, path)
			}
		}
	}
	if importers != 1 {
		t.Error("jws.go does not import the JWT package")
	}
}

// The package keeps nothing on its own, reads nothing of the machine and writes no log. A store
// is the application's to give.
func TestTheSourceHasNoStorageAPI(t *testing.T) {
	// Of these packages, only what is named here is used. slog is there for LogValue methods.
	allowed := map[string][]string{
		"slog":    {"Any", "Attr", "GroupValue", "LogValuer", "StringValue", "Value"},
		"syscall": {"ECONNREFUSED", "ECONNRESET", "Errno"},
	}
	for name, file := range sourceFiles(t) {
		for _, spec := range file.Imports {
			path := must(strconv.Unquote(spec.Path.Value))(t)
			switch path {
			case "io/fs", "io/ioutil", "log", "log/syslog", "database/sql", "embed", "unsafe":
				t.Errorf("%s imports %s", name, path)
			}
			if path == "os" || strings.HasPrefix(path, "os/") {
				t.Errorf("%s imports %s", name, path)
			}
			if spec.Name != nil { // the checks below go by the package's own name
				t.Errorf("%s imports %s under another name", name, path)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				of, ok := n.X.(*ast.Ident)
				if !ok {
					return true
				}
				names, limited := allowed[of.Name]
				if of.Name == "fmt" && strings.HasPrefix(n.Sel.Name, "Print") || limited && !slices.Contains(names, n.Sel.Name) {
					t.Errorf("%s uses %s.%s", name, of.Name, n.Sel.Name)
				}
			case *ast.CallExpr:
				if f, ok := n.Fun.(*ast.Ident); ok && (f.Name == "print" || f.Name == "println") {
					t.Errorf("%s calls %s", name, f.Name)
				}
			}
			return true
		})
	}
}

// src v0.0.0 does not exist, so nobody can fetch this module before it is published. Without a
// dependency from elsewhere there is nothing for a go.sum to hold.
func TestTheModuleCannotBeFetchedByAccident(t *testing.T) {
	var lines []string
	for line := range strings.Lines(string(must(os.ReadFile("../go.mod"))(t))) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "//") {
			lines = append(lines, line)
		}
	}
	want := []string{
		"module github.com/rabbicse/chabi/sdk/go",
		"go 1.27.0",
		"require github.com/rabbicse/chabi/src v0.0.0",
		"replace github.com/rabbicse/chabi/src => ../../src",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("go.mod is %q, want %q", lines, want)
	}
	if _, err := os.Stat("../go.sum"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("there is a go.sum (%v)", err)
	}
}
