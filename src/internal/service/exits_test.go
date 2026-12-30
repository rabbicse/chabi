package service_test

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// audience is who reads the user record that a function gives out.
type audience string

const (
	toUser  audience = "user"  // a UserView: only what the user may see
	toAdmin audience = "admin" // an AdminUserView: every declared field
	// internal: raw records for other code of the server, none of which is
	// written out. Every such entry says which code that is.
	internal audience = "internal"
)

// userExits lists every exported function and method that gives out a user.
var userExits = map[string]audience{
	"Service.Register":               toUser, // the placeholder for a taken address too
	"Service.Login":                  toUser,
	"Service.LoginMFA":               toUser,
	"Service.LoginSecondStep":        toUser,
	"Service.FinishPasskeyLogin":     toUser,
	"Service.OPAQUELoginFinish":      toUser,
	"Service.OPAQUESignUpFinish":     toUser,
	"Service.FinishExternalLogin":    toUser,
	"Service.LegacyRegister":         toUser, // the REST answer has the ID and the username only
	"Service.GetProfile":             toUser,
	"Service.UpdateProfile":          toUser,
	"Service.UserInfo":               toUser,
	"Service.AcceptInvitation":       toUser,
	"Service.OPAQUEInvitationFinish": toUser,

	"Service.AdminCreateUser":  toAdmin,
	"Service.GetUser":          toAdmin,
	"Service.ListUsers":        toAdmin,
	"Service.UpdateUser":       toAdmin,
	"Service.UnlockUser":       toAdmin,
	"Service.ListGroupMembers": toAdmin,

	// The store itself, whose methods return raw users: the readiness check of
	// internal/httpapi/api.go calls Ping on it, and nothing else uses it.
	"Service.Store": internal,
	// It is given the store, whose writes the service hands raw users to.
	"New": internal,
}

// opaqueExits lists the functions that give out a value whose content the types
// do not tell (any, or raw JSON), and why no user is in it.
var opaqueExits = map[string]string{
	"Service.UserInfo":         "the values of the fields that the application lists, chosen by tokenFields",
	"New":                      "it is given a logger and a store: log records hold any value, and the store takes the raw values of a user",
	"Service.Store":            "the raw field values of an invitation; the store itself is internal, see userExits",
	"Service.CreateInvitation": invitationExit,
	"Service.GetInvitation":    invitationExit,
	"Service.ListInvitations":  invitationExit,
	"Service.ResendInvitation": invitationExit,
}

const invitationExit = "the values that an administrator chose for an invited person, by name, for an administrator; no user has them yet"

// packageFuncs are the exported functions of the package, and otherTypes its
// exported types with exported methods other than Service. Reflection cannot
// list them, so TestEveryUserExitIsListed compares both with the source.
var (
	packageFuncs = map[string]any{
		"DeviceName": service.DeviceName, "ETag": service.ETag, "GrantError": service.GrantError, "New": service.New,
		"NewAuditLine": service.NewAuditLine, "NewDPoP": service.NewDPoP, "ParseETags": service.ParseETags,
		"ProfileETag": service.ProfileETag, "ValidateAuthorizeRequest": service.ValidateAuthorizeRequest,
		"WebhookETag": service.WebhookETag,
	}
	otherTypes = map[string]reflect.Type{
		"AuditExport": reflect.TypeFor[*service.AuditExport](), "DPoP": reflect.TypeFor[*service.DPoP](),
		"Principal": reflect.TypeFor[*service.Principal](),
	}
)

// userWalk looks for user records in the types that a function gives out.
type userWalk struct {
	seen   map[reflect.Type]bool
	found  map[audience]bool // internal stands for a raw domain.User
	opaque bool
}

// out walks a type whose values leave.
func (w *userWalk) out(t reflect.Type) {
	if w.seen[t] {
		return
	}
	w.seen[t] = true
	switch t {
	case reflect.TypeFor[domain.User]():
		w.found[internal] = true
		return
	case reflect.TypeFor[service.UserView]():
		w.found[toUser] = true
		return
	case reflect.TypeFor[service.AdminUserView]():
		w.found[toAdmin] = true
		return
	case reflect.TypeFor[service.Service]():
		return // its methods are looked at one by one
	case reflect.TypeFor[json.RawMessage]():
		w.opaque = true
		return
	case reflect.TypeFor[service.UserInfo]():
		w.found[toUser] = true // and its fields, below
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
		w.out(t.Elem())
	case reflect.Map:
		w.out(t.Key())
		w.out(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			w.out(t.Field(i).Type)
		}
	case reflect.Func:
		w.call(t) // the reader can call it
	case reflect.Interface:
		w.opaque = w.opaque || t.NumMethod() == 0
		for i := range t.NumMethod() {
			w.call(t.Method(i).Type)
		}
	}
}

// call walks what a function gives to its caller: its results, and the
// parameters of the callbacks that it is given.
func (w *userWalk) call(t reflect.Type) {
	for i := range t.NumOut() {
		w.out(t.Out(i))
	}
	for i := range t.NumIn() {
		w.callbacks(t.In(i), map[reflect.Type]bool{})
	}
}

// callbacks finds the functions in a parameter: what they are called with
// leaves too. That includes the methods of an interface.
func (w *userWalk) callbacks(t reflect.Type, seen map[reflect.Type]bool) {
	if seen[t] || t == reflect.TypeFor[service.Service]() || t == reflect.TypeFor[context.Context]() {
		return
	}
	seen[t] = true
	given := func(f reflect.Type) {
		for i := range f.NumIn() {
			w.out(f.In(i))
		}
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan, reflect.Map:
		w.callbacks(t.Elem(), seen)
	case reflect.Struct:
		for i := range t.NumField() {
			w.callbacks(t.Field(i).Type, seen)
		}
	case reflect.Func:
		given(t)
	case reflect.Interface:
		for i := range t.NumMethod() {
			given(t.Method(i).Type)
		}
	}
}

// givenOut is the walk of one function. A method expression has its receiver as
// the first parameter, which skip leaves out.
func givenOut(t reflect.Type, skip int) *userWalk {
	w := &userWalk{seen: map[reflect.Type]bool{}, found: map[audience]bool{}}
	for i := range t.NumOut() {
		w.out(t.Out(i))
	}
	for i := skip; i < t.NumIn(); i++ {
		w.callbacks(t.In(i), map[reflect.Type]bool{})
	}
	return w
}

func TestEveryUserExitIsListed(t *testing.T) {
	exits := map[string]*userWalk{}
	for name, f := range packageFuncs {
		exits[name] = givenOut(reflect.TypeOf(f), 0)
	}
	types := map[string]reflect.Type{"Service": reflect.TypeFor[*service.Service]()}
	for name, typ := range otherTypes {
		types[name] = typ
	}
	for name, typ := range types {
		for i := range typ.NumMethod() {
			m := typ.Method(i)
			exits[name+"."+m.Name] = givenOut(m.Type, 1)
		}
	}

	for name, w := range exits {
		want, listed := userExits[name]
		switch {
		case len(w.found) == 0:
			if listed {
				t.Errorf("userExits has %s, which gives out no user", name)
			}
		case !listed:
			t.Errorf("%s gives out a user (%v) and is not in userExits: say who reads it", name, w.found)
		case len(w.found) != 1 || !w.found[want]:
			t.Errorf("%s is listed for %q, but its types are for %v", name, want, w.found)
		}
		if reason, listed := opaqueExits[name]; w.opaque != listed || (listed && reason == "") {
			t.Errorf("%s: gives out any or raw JSON: %v; listed in opaqueExits: %v with the reason %q", name, w.opaque, listed, reason)
		}
	}
	for name := range userExits {
		if exits[name] == nil {
			t.Errorf("userExits has %s, which does not exist", name)
		}
	}
	for name := range opaqueExits {
		if exits[name] == nil {
			t.Errorf("opaqueExits has %s, which does not exist", name)
		}
	}
	checkSourceLists(t)
}

// checkSourceLists compares packageFuncs and otherTypes with the source.
func checkSourceLists(t *testing.T) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	must(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		must(t, err)
		for _, d := range file.Decls {
			f, ok := d.(*ast.FuncDecl)
			if !ok || !f.Name.IsExported() {
				continue
			}
			if f.Recv == nil {
				if packageFuncs[f.Name.Name] == nil {
					t.Errorf("%s: the exported function %s is not in packageFuncs", name, f.Name.Name)
				}
				continue
			}
			recv := f.Recv.List[0].Type
			if p, ok := recv.(*ast.StarExpr); ok {
				recv = p.X
			}
			if id, ok := recv.(*ast.Ident); ok && id.IsExported() && id.Name != "Service" && otherTypes[id.Name] == nil {
				t.Errorf("%s: the exported type %s with the method %s is not in otherTypes", name, id.Name, f.Name.Name)
			}
		}
	}
}

// TestViewsAreMadeInOnePlace: only views.go makes a view of a user, so that no
// other code turns what an administrator sees into the user's own view. The
// types have different fields, so one does not convert to the other either.
func TestViewsAreMadeInOnePlace(t *testing.T) {
	user, admin := reflect.TypeFor[service.UserView](), reflect.TypeFor[service.AdminUserView]()
	if user.ConvertibleTo(admin) || admin.ConvertibleTo(user) {
		t.Error("a view for one reader converts to the view for the other")
	}
	files := 0
	must(t, filepath.WalkDir(filepath.Join("..", ".."), func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && (d.Name() == "ssotest" || d.Name() == "storetest") {
			return filepath.SkipDir // test code: the User of a world or of an acceptance is no view
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			path == filepath.Join("..", "..", "internal", "service", "views.go") {
			return err
		}
		files++
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, pos := range viewsMade(file) {
			t.Errorf("%s makes a view of a user: only views.go does", fset.Position(pos))
		}
		return nil
	}))
	if files < 100 {
		t.Fatalf("only %d files were read", files)
	}
}

// viewsMade finds the code that makes a view of a user or changes whose view
// one is: composite literals (also those that leave out their type inside a
// list or a map), conversions, new, variables and fields of the view types
// themselves, types declared from them, and assignments to the User of anything.
// A pointer to a view is no new view, and neither is a list of pointers. Not
// found: an assignment to the Fields of a view, which looks like one to the
// Fields of any other type.
func viewsMade(file *ast.File) (at []token.Pos) {
	found := func(n ast.Node, made bool) {
		if made {
			at = append(at, n.Pos())
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if n.Type != nil {
				found(n, isView(n.Type))
				for _, inner := range untyped(n, n.Type) {
					found(inner, true)
				}
			}
		case *ast.CallExpr:
			e := ast.Unparen(n.Fun)
			if p, ok := e.(*ast.StarExpr); ok { // (*UserView)(x)
				e = p.X
			}
			if id, ok := e.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
				e = n.Args[0]
			}
			found(n, isView(e))
		case *ast.ValueSpec:
			found(n, isView(n.Type))
		case *ast.Field:
			found(n, isView(n.Type))
		case *ast.TypeSpec:
			found(n, isView(pointee(n.Type)))
		case *ast.AssignStmt:
			for _, to := range n.Lhs {
				sel, ok := pointee(to).(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "Fields" { // v.User.Fields = u.Fields
					sel, ok = ast.Unparen(sel.X).(*ast.SelectorExpr)
				}
				found(to, ok && sel.Sel.Name == "User")
			}
		}
		return true
	})
	return at
}

// isView reports whether e names a view type.
func isView(e ast.Expr) bool {
	e = ast.Unparen(e)
	if s, ok := e.(*ast.SelectorExpr); ok {
		e = s.Sel
	}
	id, ok := e.(*ast.Ident)
	return ok && slices.Contains([]string{"UserView", "AdminUserView"}, id.Name)
}

// pointee is e without its stars.
func pointee(e ast.Expr) ast.Expr {
	for {
		p, ok := ast.Unparen(e).(*ast.StarExpr)
		if !ok {
			return ast.Unparen(e)
		}
		e = p.X
	}
}

// untyped finds the views in lit, of type typ, that are written without their
// type: the elements of a list and the keys and values of a map.
func untyped(lit *ast.CompositeLit, typ ast.Expr) (made []ast.Node) {
	var key, elem ast.Expr
	switch t := pointee(typ).(type) {
	case *ast.ArrayType:
		elem = t.Elt
	case *ast.MapType:
		key, elem = t.Key, t.Value
	default:
		return nil
	}
	look := func(e, typ ast.Expr) {
		if inner, ok := e.(*ast.CompositeLit); ok && inner.Type == nil && typ != nil {
			if isView(pointee(typ)) {
				made = append(made, inner)
			}
			made = append(made, untyped(inner, typ)...)
		}
	}
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			look(kv.Key, key)
			e = kv.Value
		}
		look(e, elem)
	}
	return made
}

// TestViewsMade: the check above finds each way to make a view.
func TestViewsMade(t *testing.T) {
	for src, want := range map[string]int{
		`var v = &service.UserView{User: a.User}`:                        1,
		`var v = UserView(a)`:                                            1,
		`var v = (*service.AdminUserView)(p)`:                            1,
		`var v = new(service.UserView)`:                                  1,
		`var v service.UserView`:                                         1,
		`type p struct{ service.UserView }`:                              1,
		`type p struct{ *service.UserView }`:                             0,
		`func f(v *service.UserView) { use(v.Fields) }`:                  0,
		`var v = []*service.UserView{{User: a.User}, {}}`:                2,
		`var v = []service.UserView{3: {}}`:                              1,
		`var v = []*service.UserView{&service.UserView{}}`:               1,
		`var v = map[string]*service.AdminUserView{"a": {User: a.User}}`: 1,
		`var v = map[service.UserView]int{{}: 1}`:                        1,
		`var v = map[string][]*service.UserView{"a": {{User: a.User}}}`:  1,
		`var v = []*service.UserView{a, b}`:                              0,
		`var v = []page{{User: a.User}}`:                                 0,
		`type own service.UserView`:                                      1,
		`type own = service.UserView`:                                    1,
		`type own *service.UserView`:                                     1,
		`func f() { v.User = u }`:                                        1,
		`func f() { n, a.v.User = 1, u }`:                                1,
		`func f() { *v.User = *u }`:                                      1,
		`func f() { v.User.Fields = u.Fields }`:                          1,
		`func f() { u := v.User; opts.User.Name = "x"; u.Fields = nil }`: 0,
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+src, 0)
		must(t, err)
		if got := len(viewsMade(file)); got != want {
			t.Errorf("%s: %d found, want %d", src, got, want)
		}
	}
}

// TestUserWalk: the walk finds a user however deep it is.
func TestUserWalk(t *testing.T) {
	type embeds struct{ *domain.User }
	type holds struct {
		n  int
		by map[string][]embeds
	}
	type visitor interface{ Visit(*domain.User) error }
	type options struct{ each func(holds) }
	for _, c := range []struct {
		f      any
		found  []audience
		opaque bool
	}{
		{func() *domain.User { return nil }, []audience{internal}, false},
		{func() (h holds) { return }, []audience{internal}, false},
		{func() func() *holds { return nil }, []audience{internal}, false},
		{func() func(func(*domain.User) bool) { return nil }, []audience{internal}, false},
		{func(func(*domain.User) error) {}, []audience{internal}, false},
		{func(visitor) {}, []audience{internal}, false},
		{func(*options) {}, []audience{internal}, false},
		{func(*domain.User) {}, nil, false}, // given to the function, not by it
		{func() []*service.UserView { return nil }, []audience{toUser}, false},
		{func() (p service.Profile) { return }, []audience{toUser}, false},
		{func(func(*service.AdminUserView)) {}, []audience{toAdmin}, false},
		{func() (*service.UserView, *service.AdminUserView) { return nil, nil }, []audience{toUser, toAdmin}, false},
		{func() (r domain.Role) { return }, nil, false},
		{func() map[string]any { return nil }, nil, true},
		{func() map[string]json.RawMessage { return nil }, nil, true},
	} {
		w := givenOut(reflect.TypeOf(c.f), 0)
		ok := len(w.found) == len(c.found) && w.opaque == c.opaque
		for _, a := range c.found {
			ok = ok && w.found[a]
		}
		if !ok {
			t.Errorf("%T: found %v, opaque %v; want %v, %v", c.f, w.found, w.opaque, c.found, c.opaque)
		}
	}
}
