package service_test

import (
	"reflect"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// audience is who reads the user record that a method returns.
type audience string

const (
	toUser  audience = "user"  // the user: only what they may see
	toAdmin audience = "admin" // an administrator of the tenant: every declared field
	// internal: a transport reads the raw record and writes none of it out.
	// Every such entry says which code that is.
	internal audience = "internal"
)

// userExits lists every exported method of the service whose result holds a user.
var userExits = map[string]audience{
	"Register":            toUser, // the placeholder for a taken address too
	"Login":               toUser,
	"LoginMFA":            toUser,
	"LoginSecondStep":     toUser,
	"FinishPasskeyLogin":  toUser,
	"OPAQUELoginFinish":   toUser,
	"OPAQUESignUpFinish":  toUser,
	"FinishExternalLogin": toUser,
	"LegacyRegister":      toUser, // the REST answer has the ID and the username only
	"GetProfile":          toUser,
	"UpdateProfile":       toUser,
	"UserInfo":            toUser,

	"AdminCreateUser":  toAdmin,
	"GetUser":          toAdmin,
	"ListUsers":        toAdmin,
	"UpdateUser":       toAdmin,
	"UnlockUser":       toAdmin,
	"ListGroupMembers": toAdmin,

	// The store itself, whose methods return raw users: the readiness check of
	// internal/httpapi/api.go calls Ping on it, and nothing else uses it.
	"Store": internal,
}

// userWalk looks for user records in the types a method can return. It cannot
// see into an interface without methods (any).
type userWalk struct {
	seen          map[reflect.Type]bool
	raw, anywhere bool // a domain.User outside a UserView; any user record
}

func (w *userWalk) walk(t reflect.Type) {
	if w.seen[t] {
		return
	}
	w.seen[t] = true
	switch t {
	case reflect.TypeFor[domain.User]():
		w.raw, w.anywhere = true, true
		return
	case reflect.TypeFor[service.UserView](), reflect.TypeFor[service.UserInfo]():
		w.anywhere = true
		return
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
		w.walk(t.Elem())
	case reflect.Map:
		w.walk(t.Key())
		w.walk(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			w.walk(t.Field(i).Type)
		}
	case reflect.Func:
		for i := range t.NumIn() { // an iterator hands its values to yield
			w.walk(t.In(i))
		}
		for i := range t.NumOut() {
			w.walk(t.Out(i))
		}
	case reflect.Interface:
		for i := range t.NumMethod() {
			m := t.Method(i).Type
			for j := range m.NumOut() {
				w.walk(m.Out(j))
			}
		}
	}
}

func usersIn(results ...reflect.Type) *userWalk {
	w := &userWalk{seen: map[reflect.Type]bool{}}
	for _, t := range results {
		w.walk(t)
	}
	return w
}

func TestEveryUserExitIsListed(t *testing.T) {
	svc := reflect.TypeFor[*service.Service]()
	found := map[string]bool{}
	for i := range svc.NumMethod() {
		m := svc.Method(i)
		results := make([]reflect.Type, m.Type.NumOut())
		for j := range results {
			results[j] = m.Type.Out(j)
		}
		w := usersIn(results...)
		if !w.anywhere {
			continue
		}
		found[m.Name] = true
		a, listed := userExits[m.Name]
		if !listed {
			t.Errorf("%s returns a user and is not in userExits: say who reads it", m.Name)
		}
		if w.raw && a != internal {
			t.Errorf("%s returns a domain.User: return a UserView for its reader", m.Name)
		}
	}
	for name := range userExits {
		if !found[name] {
			t.Errorf("userExits has %s, which is not a method that returns a user", name)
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
	for _, c := range []struct {
		t             reflect.Type
		raw, anywhere bool
	}{
		{reflect.TypeFor[*domain.User](), true, true},
		{reflect.TypeFor[holds](), true, true},
		{reflect.TypeFor[func() *holds](), true, true},
		{reflect.TypeFor[func(yield func(*domain.User) bool)](), true, true},
		{reflect.TypeFor[[]*service.UserView](), false, true},
		{reflect.TypeFor[service.Profile](), false, true},
		{reflect.TypeFor[domain.Role](), false, false},
	} {
		if w := usersIn(c.t); w.raw != c.raw || w.anywhere != c.anywhere {
			t.Errorf("%s: raw %v, anywhere %v; want %v, %v", c.t, w.raw, w.anywhere, c.raw, c.anywhere)
		}
	}
}
