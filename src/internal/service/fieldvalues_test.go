package service_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// raws are values as a transport hands them over, by name.
type raws = map[string]json.RawMessage

// sent makes raws of name, value, name, value and so on.
func sent(pairs ...string) raws {
	out := raws{}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = json.RawMessage(pairs[i+1])
	}
	return out
}

func quoted(s string) string { return `"` + s + `"` }

func (w *world) self(u *domain.User) *service.Principal {
	return &service.Principal{TenantID: w.tenant.ID, UserID: u.ID}
}

func (w *world) adminSets(u *domain.User, in raws) error {
	_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Fields: in}, meta)
	return err
}

func (w *world) userSets(u *domain.User, in raws) error {
	_, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Fields: in}, meta)
	return err
}

// wantStored compares the user's values in the store, by the ID of the field.
func (w *world) wantStored(what, userID string, want map[string]string) {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, userID)
	must(w.t, err)
	got := map[string]string{}
	for id, raw := range u.Fields {
		got[id] = string(raw)
	}
	if !maps.Equal(got, want) {
		w.t.Fatalf("%s: stored %v, want %v", what, got, want)
	}
}

// wantFieldError wants a validation error on fields.<name> that says message.
func wantFieldError(t *testing.T, err error, name, message string) {
	t.Helper()
	wantOnlyField(t, err, "fields."+name)
	var de *domain.Error
	if errors.As(err, &de); de.Details["fields."+name] != message {
		t.Fatalf("got %v, want %q", de.Details, message)
	}
}

func visible(in *service.UserFieldInput) { in.VisibleToUser = ptr(true) }

func requiredField(in *service.UserFieldInput) {
	userEditable(in)
	in.RequiredAtSignUp = ptr(true)
}

func longText(in *service.UserFieldInput) { in.MaxLength = ptr(500) }

func TestFieldIntegersAreExact(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	badge := w.field("badge", domain.UserFieldInteger, nil)
	for raw, stored := range map[string]string{"9007199254740991": "", "-9007199254740991": "", "0": "", "-0": "0", "1204": ""} {
		if stored == "" {
			stored = raw
		}
		must(t, w.adminSets(u, sent("badge", raw)))
		w.wantStored(raw, u.ID, map[string]string{badge.ID: stored})
	}
	must(t, w.adminSets(u, sent("badge", "7")))
	for _, raw := range []string{"9007199254740992", "9007199254740993", "-9007199254740992", "99999999999999999999999", "1.0", "1e3",
		"01", "+1", "-", "", " 1", "1\n", `"5"`, "true", "[1]", "{}"} {
		wantOnlyField(t, w.adminSets(u, sent("badge", raw)), "fields.badge")
	}
	w.wantStored("after the refusals", u.ID, map[string]string{badge.ID: "7"})
}

func TestFieldStringsAndBooleans(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	fields := map[string]*domain.UserField{
		"bio":    w.field("bio", domain.UserFieldString, longText),
		"code":   w.field("code", domain.UserFieldString, func(in *service.UserFieldInput) { in.MaxLength = ptr(3) }),
		"team":   w.field("team", domain.UserFieldString, func(in *service.UserFieldInput) { in.Options = &[]string{"red", "Blue"} }),
		"active": w.field("active", domain.UserFieldBoolean, nil),
	}
	const refused = ""
	for _, c := range []struct{ name, raw, stored string }{
		{"bio", quoted(strings.Repeat("😀", 500)), quoted(strings.Repeat("😀", 500))},
		{"bio", quoted(strings.Repeat("😀", 501)), refused},
		{"bio", quoted(strings.Repeat("a", 501)), refused},
		{"code", `"ééé"`, `"ééé"`},
		{"code", `"éééé"`, refused},
		{"code", `"\u00e9\u00e9\u00e9"`, `"ééé"`},
		{"bio", `""`, `""`},
		{"bio", `"  as sent "`, `"  as sent "`},
		{"bio", `"a\tb\nc"`, `"a\tb\nc"`},
		{"bio", `"a\u0009b"`, `"a\tb"`},
		{"bio", `"a\u0000b"`, refused},
		{"bio", `"a\u001bb"`, refused},
		{"bio", `"a\rb"`, refused},
		{"bio", `"a\u007fb"`, refused},
		{"bio", `"a\u0090b"`, refused},
		{"bio", `"<b>&"`, `"<b>&"`},
		{"bio", `"\u003cb\u003e\u0026"`, `"<b>&"`},
		{"bio", `"a \"quote\" \\ \/"`, `"a \"quote\" \\ /"`},

		// Bytes that are not UTF-8, and halves of a surrogate pair, which are no
		// text either. The JSON package would replace both without a word.
		{"bio", "\"a\xffb\"", refused},
		{"bio", "\"\xed\xa0\x80\"", refused},
		{"bio", `"\ud83d\ude00"`, `"😀"`},
		{"bio", `"\ud83d"`, refused},
		{"bio", `"\ude00"`, refused},
		{"bio", `"\ud83dab"`, refused},
		{"bio", `"\ud83d\u0041"`, refused},
		{"bio", `"\ud83d\ud83d\ude00"`, refused},
		{"bio", `"\\ud83d"`, `"\\ud83d"`},
		{"bio", `"\ufffd"`, "\"\ufffd\""},

		{"bio", `5`, refused},
		{"bio", `true`, refused},
		{"bio", `["a"]`, refused},
		{"bio", `{"a":"b"}`, refused},
		{"bio", `"cut`, refused},
		{"bio", `"a" "b"`, refused},
		{"bio", ``, refused},

		{"team", `"red"`, `"red"`},
		{"team", `"Red"`, refused},
		{"team", `"blue"`, refused},
		{"team", `"red "`, refused},
		{"team", `""`, refused},

		{"active", `true`, `true`},
		{"active", `false`, `false`},
		{"active", `"true"`, refused},
		{"active", `1`, refused},
		{"active", `True`, refused},
		{"active", ``, refused},
	} {
		w.setFields(u.ID, nil)
		err := w.adminSets(u, sent(c.name, c.raw))
		if c.stored == refused {
			if err == nil {
				t.Errorf("%s: %q was accepted", c.name, c.raw)
				continue
			}
			wantOnlyField(t, err, "fields."+c.name)
			w.wantStored(c.raw, u.ID, map[string]string{})
			continue
		}
		if err != nil {
			t.Errorf("%s: %q: %v", c.name, c.raw, err)
			continue
		}
		w.wantStored(c.raw, u.ID, map[string]string{fields[c.name].ID: c.stored})
	}
}

// TestAdminFieldLooksUnknownToUsers: nothing a user sends tells them that a
// field which only administrators edit exists.
func TestAdminFieldLooksUnknownToUsers(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.field("badge", domain.UserFieldInteger, visible)
	w.field("rating", domain.UserFieldInteger, nil)
	answer := func(name, raw string) *domain.Error {
		t.Helper()
		err := w.userSets(u, sent(name, raw))
		wantFieldError(t, err, name, "is not a field you can set")
		var de *domain.Error
		errors.As(err, &de)
		same := *de
		same.Details = map[string]string{}
		for k, v := range de.Details {
			same.Details[strings.ReplaceAll(k, name, "<name>")] = strings.ReplaceAll(v, name, "<name>")
		}
		return &same
	}
	want := answer("nothing", "5")
	for _, name := range []string{"badge", "rating", "nothing"} {
		for _, raw := range []string{"5", `"x"`, "null", "1.5"} {
			if got := answer(name, raw); !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %s: got %+v, want %+v", name, raw, got, want)
			}
		}
	}
	// An administrator sets both, and gets the same answer for a wrong name.
	must(t, w.adminSets(u, sent("badge", "5", "rating", "6")))
	wantFieldError(t, w.adminSets(u, sent("nothing", "5")), "nothing", "is not a field you can set")
}

func TestFieldErrorsAreDeterministic(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.field("z_bad", domain.UserFieldInteger, nil)
	for range 50 {
		wantOnlyField(t, w.adminSets(u, sent("m_unknown", "1", "z_bad", `"x"`)), "fields.m_unknown")
	}
	for _, name := range []string{strings.Repeat("x", 10_000), strings.Repeat("x", 41), "", "Badge", "a.b", "a\n", "<b>"} {
		err := w.adminSets(u, sent(name, "1"))
		wantOnlyField(t, err, "fields")
		var de *domain.Error
		errors.As(err, &de)
		if name != "" && strings.Contains(fmt.Sprintf("%+v", *de), name) {
			t.Fatalf("the answer repeats the name %.20q", name)
		}
	}
}

// filler is total bytes of values, over five fields <prefix>0 to <prefix>4.
func filler(prefix string, total int) raws {
	out := raws{}
	for i := range 5 {
		n := min(total, 502)
		total -= n
		// "<" is six bytes when it is escaped, and one byte here.
		out[fmt.Sprint(prefix, i)] = json.RawMessage(quoted(strings.Repeat("<", n-2)))
	}
	return out
}

func (w *world) declareFillers(prefix string, mod func(*service.UserFieldInput)) {
	w.t.Helper()
	for i := range 5 {
		w.field(fmt.Sprint(prefix, i), domain.UserFieldString, func(in *service.UserFieldInput) { longText(in); mod(in) })
	}
}

func hidden(*service.UserFieldInput) {}

// everyOtherVisible makes the first field visible, the second one hidden and so
// on: all of them are fields that only administrators edit.
func everyOtherVisible() func(*service.UserFieldInput) {
	n := 0
	return func(in *service.UserFieldInput) {
		in.VisibleToUser = ptr(n%2 == 0)
		n++
	}
}

// changeField updates the declaration with this name.
func (w *world) changeField(name string, in service.UserFieldInput) {
	w.t.Helper()
	list, err := w.Svc.ListUserFields(ctx, w.tenant.ID)
	must(w.t, err)
	i := slices.IndexFunc(list, func(f *domain.UserField) bool { return f.Name == name })
	_, err = w.Svc.UpdateUserField(ctx, w.tenant.ID, list[i].ID, in, meta)
	must(w.t, err)
}

// wantTooLarge wants the refusal of the values that who sets.
func wantTooLarge(t *testing.T, err error, who string) {
	t.Helper()
	wantOnlyField(t, err, "fields")
	want := "the values that " + who + " must be at most 2048 bytes of JSON in all"
	var de *domain.Error
	if errors.As(err, &de); de.Details["fields"] != want {
		t.Fatalf("got %q, want %q", de.Details["fields"], want)
	}
}

const (
	theUserSets = "the user sets"
	adminsSet   = "administrators set"
)

func TestFieldSizeHalves(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.declareFillers("v", userEditable)
	w.declareFillers("h", everyOtherVisible())
	// Visible or hidden, the values that administrators set share one half. It is
	// tried with the other one full.
	for _, half := range []struct{ prefix, who string }{{"v", theUserSets}, {"h", adminsSet}} {
		wantTooLarge(t, w.adminSets(u, filler(half.prefix, 2049)), half.who)
		must(t, w.adminSets(u, filler(half.prefix, 2048)))
		wantTooLarge(t, w.adminSets(u, filler(half.prefix, 2049)), half.who)
	}
	create := func(email string, in raws) error {
		_, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: &email, Password: ptr(password), Fields: in}, meta)
		return err
	}
	wantTooLarge(t, create("bob@example.com", filler("h", 2049)), adminsSet)
	must(t, create("bob@example.com", filler("h", 2048)))

	// A user over the limit: a field that administrators edited is now theirs.
	w.changeField("h1", service.UserFieldInput{Edit: ptr(domain.UserFieldEditUser)})
	for _, set := range []func(*domain.User, raws) error{w.adminSets, w.userSets} {
		wantTooLarge(t, set(u, sent("v4", quoted(strings.Repeat("x", 39)))), theUserSets) // one more than before
		must(t, set(u, sent("v4", quoted(strings.Repeat("x", 38)))))                      // as long as before
	}
	must(t, w.userSets(u, sent("v4", quoted("short"))))
	must(t, w.adminSets(u, sent("v0", "null")))
	_, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("Ada L")}, meta)
	must(t, err)
}

// TestUsersOwnValuesDoNotStopAnAdministrator: a user who fills up their own
// values cannot keep an administrator from writing a field that they see.
func TestUsersOwnValuesDoNotStopAnAdministrator(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.declareFillers("v", userEditable)
	verified, plan := w.field("verified", domain.UserFieldBoolean, visible), w.field("plan", domain.UserFieldString, visible)
	must(t, w.userSets(u, filler("v", 2048)))
	must(t, w.adminSets(u, sent("verified", "true", "plan", `"pro"`)))
	must(t, w.adminSets(u, sent("verified", "false")))
	must(t, w.adminSets(u, sent("plan", `"free"`)))
	got := w.storedUser(u.ID).Fields
	if string(got[verified.ID]) != "false" || string(got[plan.ID]) != `"free"` {
		t.Fatalf("stored %s and %s", got[verified.ID], got[plan.ID])
	}
}

// TestAdministratorsValuesDoNotStopAUser: also not when they are over the limit,
// after a field with long values was taken from the users.
func TestAdministratorsValuesDoNotStopAUser(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.declareFillers("v", userEditable)
	w.declareFillers("h", everyOtherVisible())
	w.field("more", domain.UserFieldString, func(in *service.UserFieldInput) { userEditable(in); longText(in) })
	must(t, w.userSets(u, filler("v", 2048)))
	must(t, w.adminSets(u, filler("h", 2048)))
	w.changeField("v0", service.UserFieldInput{Edit: ptr(domain.UserFieldEditAdmin)})

	// The 502 bytes of v0 are free again in the user's half.
	must(t, w.userSets(u, sent("more", quoted(strings.Repeat("x", 500)))))
	wantTooLarge(t, w.userSets(u, sent("v4", quoted(strings.Repeat("x", 39)))), theUserSets)
	must(t, w.userSets(u, sent("more", "null")))
	// The other half is over the limit: it can change, but not grow.
	wantTooLarge(t, w.adminSets(u, sent("h4", quoted(strings.Repeat("x", 39)))), adminsSet)
	must(t, w.adminSets(u, sent("h4", quoted(strings.Repeat("x", 38)))))
}

// TestHiddenValuesDoNotChangeWhatAUserMayStore: a user cannot find out how long
// the values are that they do not see, or that there are any: the largest value
// that they can store and the refusal of a larger one are the same.
func TestHiddenValuesDoNotChangeWhatAUserMayStore(t *testing.T) {
	for what, mod := range map[string]func(*service.UserFieldInput){"hidden": hidden, "hidden and visible": everyOtherVisible()} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t, nil)
			u := w.register("ada@example.com")
			w.declareFillers("v", userEditable)
			w.declareFillers("h", mod)
			largest := func() (n int) {
				for total := 2030; total <= 2070; total++ {
					w.setFields(u.ID, w.administratorsOnly(u.ID))
					if err := w.userSets(u, filler("v", total)); err == nil {
						n = total
					} else {
						wantTooLarge(t, err, theUserSets)
					}
				}
				return n
			}
			without := largest()
			w.setFields(u.ID, nil)
			must(t, w.adminSets(u, filler("h", 2048)))
			if with := largest(); without != 2048 || with != without {
				t.Fatalf("the largest value is %d without and %d with hidden values, want 2048", without, with)
			}
		})
	}
}

// administratorsOnly are the stored values of the fields that users cannot edit.
func (w *world) administratorsOnly(userID string) raws {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, userID)
	must(w.t, err)
	list, err := w.Svc.ListUserFields(ctx, w.tenant.ID)
	must(w.t, err)
	out := raws{}
	for _, f := range list {
		if v, ok := u.Fields[f.ID]; ok && f.Edit != domain.UserFieldEditUser {
			out[f.ID] = v
		}
	}
	return out
}

func TestUpdateFieldsSetClearKeep(t *testing.T) {
	for who, set := range map[string]func(*world, *domain.User, raws) (raws, error){
		"administrator": func(w *world, u *domain.User, in raws) (raws, error) {
			v, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Fields: in}, meta)
			if err != nil {
				return nil, err
			}
			return v.Fields, nil
		},
		"user": func(w *world, u *domain.User, in raws) (raws, error) {
			v, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("Ada"), Fields: in}, meta)
			if err != nil {
				return nil, err
			}
			return v.Fields, nil
		},
	} {
		t.Run(who, func(t *testing.T) {
			w := newWorld(t, nil)
			u := w.register("ada@example.com")
			a, b, c := w.field("a", "string", userEditable), w.field("b", "integer", userEditable), w.field("c", "boolean", requiredField)
			step := func(in raws, want map[string]string) {
				t.Helper()
				got, err := set(w, u, in)
				must(t, err)
				wantValues(t, fmt.Sprintf("%s", in), got, want)
			}
			step(sent("a", `"x"`, "b", "2"), map[string]string{"a": `"x"`, "b": "2"})
			// c is new, b is cleared, a is left out.
			step(sent("c", "true", "b", "null"), map[string]string{"a": `"x"`, "c": "true"})
			w.wantStored("in the store", u.ID, map[string]string{a.ID: `"x"`, c.ID: "true"})
			step(raws{}, map[string]string{"a": `"x"`, "c": "true"})
			step(nil, map[string]string{"a": `"x"`, "c": "true"})
			step(sent("b", "null"), map[string]string{"a": `"x"`, "c": "true"}) // there is none
			// Required is for the sign-up only.
			step(sent("c", "null", "a", "null"), map[string]string{})
			w.wantStored("all cleared", u.ID, map[string]string{})
			step(sent("b", "3"), map[string]string{"b": "3"})
			w.wantStored("set again", u.ID, map[string]string{b.ID: "3"})
		})
	}
}

func TestUserCannotSetAdminField(t *testing.T) {
	w := newOPAQUEWorld(t)
	nick := w.field("nick", "string", userEditable)
	w.field("badge", "integer", visible)
	w.field("rating", "integer", nil)
	u, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password,
		Fields: sent("nick", `"lady"`)}, meta)
	must(t, err)
	wantValues(t, "Register", u.Fields, map[string]string{"nick": `"lady"`})
	same := w.untouched()
	for _, name := range []string{"badge", "rating"} {
		in := sent("nick", `"other"`, name, "5")
		_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "bob@example.com", Password: password, Fields: in}, meta)
		wantFieldError(t, err, name, "is not a field you can set")
		_, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "bob@example.com", Fields: in}, reg1, meta)
		wantFieldError(t, err, name, "is not a field you can set")
		_, err = w.Svc.UpdateProfile(ctx, w.self(u.User), service.ProfileInput{Name: ptr("Changed"), Fields: in}, meta)
		wantFieldError(t, err, name, "is not a field you can set")
		same(name)
		w.wantStored(name, u.ID, map[string]string{nick.ID: `"lady"`})
		if got := w.user(u.ID); got.Name != "" {
			t.Fatalf("a refused update renamed the user to %q", got.Name)
		}
	}
}

func TestRequiredFieldAtSignUp(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.field("team", "string", requiredField)
	w.field("terms", "boolean", requiredField)
	same := w.untouched()
	for what, c := range map[string]struct {
		in   raws
		name string
	}{
		"nothing":        {nil, "team"},
		"missing":        {sent("terms", "true"), "team"},
		"null":           {sent("terms", "true", "team", "null"), "team"},
		"empty":          {sent("terms", "true", "team", `""`), "team"},
		"blank":          {sent("terms", "true", "team", `" \t\n\u00a0"`), "team"},
		"boolean absent": {sent("team", `"red"`), "terms"},
	} {
		_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password, Fields: c.in}, meta)
		wantFieldError(t, err, c.name, "is required")
		_, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Fields: c.in}, reg1, meta)
		wantFieldError(t, err, c.name, "is required")
		same(what)
	}
	full := sent("team", `"red"`, "terms", "false")
	_, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Fields: full}, reg1, meta)
	must(t, err)
	_, err = w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password, Fields: full}, meta)
	must(t, err)

	// Nobody else is asked.
	a, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr("bob@example.com"), Password: ptr(password)}, meta)
	must(t, err)
	must(t, w.legacySignUp("grace", "grace@example.com"))
	w.login("bob@example.com")
	pr, err := w.Svc.UpdateProfile(ctx, w.self(a.User), service.ProfileInput{Name: ptr("Bob"), Fields: sent("team", "null")}, meta)
	must(t, err)
	wantValues(t, "UpdateProfile", pr.Fields, map[string]string{})

	s := newSocialSignInWorld(t)
	s.configure(s.tenant.ID, "google", true)
	s.field("team", "string", requiredField)
	_, v, err := s.signInWith(s.app, googleAda)
	must(t, err)
	wantValues(t, "FinishExternalLogin", v.Fields, map[string]string{})
}

// TestTakenAddressAnswersWithTheSameFields: the values in the answer, and the
// refusal of bad ones, do not tell whether the address has an account.
func TestTakenAddressAnswersWithTheSameFields(t *testing.T) {
	for how, signUp := range map[string]func(*opaqueWorld, string, raws) (*service.UserView, error){
		"password": func(w *opaqueWorld, email string, in raws) (*service.UserView, error) {
			return w.Svc.Register(ctx, w.app, service.RegisterInput{Email: email, Password: password, Name: "Eve", Fields: in}, meta)
		},
		"OPAQUE": func(w *opaqueWorld, email string, in raws) (*service.UserView, error) {
			r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: "Eve", Fields: in}, reg1, meta)
			if err != nil {
				return nil, err
			}
			return w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
		},
	} {
		t.Run(how, func(t *testing.T) {
			w := newOPAQUEWorld(t, func(o *service.Options) { o.RequireEmailVerification = true })
			owner := w.register("ada@example.com")
			team, rating := w.field("team", "string", requiredField), w.field("rating", "string", nil)
			w.field("size", "integer", userEditable)
			w.setFields(owner.ID, raws{team.ID: json.RawMessage(`"owner-team"`), rating.ID: json.RawMessage(`"owner-low"`)})

			in := sent("team", `"<eve>"`, "size", "-0")
			answers := map[string]string{}
			for _, email := range []string{"new@example.com", "ada@example.com"} {
				v, err := signUp(w, email, in)
				must(t, err)
				wantValues(t, email, v.Fields, map[string]string{"team": `"<eve>"`, "size": "0"})
				b, err := json.Marshal(v)
				must(t, err)
				if strings.Contains(string(b), "owner-") {
					t.Fatalf("the answer shows the owner's values: %s", b)
				}
				answers[email] = strings.NewReplacer(v.ID, "<id>", email, "<email>").Replace(string(b))
			}
			// Only updated_at can differ, by the millisecond that storing the
			// record adds, as it did before.
			if how == "password" && answers["new@example.com"] != answers["ada@example.com"] {
				t.Fatalf("the answers differ: %v", answers)
			}
			for _, bad := range []raws{nil, sent("team", "5"), sent("team", `"x"`, "rating", `"x"`), sent("team", `"x"`, "size", "1.0")} {
				_, fresh := signUp(w, "other@example.com", bad)
				_, taken := signUp(w, "ada@example.com", bad)
				if fresh == nil || !reflect.DeepEqual(fresh, taken) {
					t.Fatalf("%s: a new address gets %v, a taken one %v", bad, fresh, taken)
				}
			}
			w.wantStored("the owner", owner.ID, map[string]string{team.ID: `"owner-team"`, rating.ID: `"owner-low"`})
		})
	}
}

func TestOPAQUESignUpKeepsFields(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.declareFillers("v", userEditable)
	in := filler("v", 2048)
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com", Name: "Ada", Fields: in}, reg1, meta)
	must(t, err)
	if len(r.RegistrationID) > 4096 {
		t.Fatalf("the registration_id has %d characters: the values are escaped in it", len(r.RegistrationID))
	}
	u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	want := map[string]string{}
	for name, raw := range in {
		want[name] = string(raw)
	}
	wantValues(t, "OPAQUESignUpFinish", u.Fields, want)
	got, err := w.Svc.GetProfile(ctx, w.self(u.User))
	must(t, err)
	wantValues(t, "GetProfile", got.Fields, want)
}

func TestOPAQUESignUpDropsAFieldDeletedMeanwhile(t *testing.T) {
	remove := func(w *opaqueWorld, f *domain.UserField) error {
		return w.Svc.DeleteUserField(ctx, w.tenant.ID, f.ID, meta)
	}
	for what, change := range map[string]func(*opaqueWorld, *domain.UserField) error{
		"deleted": remove,
		"declared again": func(w *opaqueWorld, f *domain.UserField) error {
			if err := remove(w, f); err != nil {
				return err
			}
			_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput(f.Name, f.Type, userEditable), meta)
			return err
		},
		"for administrators": func(w *opaqueWorld, f *domain.UserField) error {
			_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, f.ID,
				service.UserFieldInput{Edit: ptr("admin"), RequiredAtSignUp: ptr(false)}, meta)
			return err
		},
	} {
		t.Run(what, func(t *testing.T) {
			w := newOPAQUEWorld(t)
			team, nick := w.field("team", "string", requiredField), w.field("nick", "string", userEditable)
			r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "ada@example.com",
				Fields: sent("team", `"red"`, "nick", `"lady"`)}, reg1, meta)
			must(t, err)
			must(t, change(w, team))
			u, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
			must(t, err)
			wantValues(t, "OPAQUESignUpFinish", u.Fields, map[string]string{"nick": `"lady"`})
			w.wantStored("the new user", u.ID, map[string]string{nick.ID: `"lady"`})
			w.wantEvent("user.registered", u.ID, map[string]string{"client_id": w.app.ClientID, "fields": "nick"})
		})
	}
}

func TestNarrowerDeclarationKeepsStoredValues(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	team := w.field("team", "string", func(in *service.UserFieldInput) { userEditable(in); in.Options = &[]string{"red", "blue"} })
	nick := w.field("nick", "string", userEditable)
	must(t, w.userSets(u, sent("team", `"red"`, "nick", `"countess"`)))
	for f, in := range map[*domain.UserField]service.UserFieldInput{team: {Options: &[]string{"blue"}}, nick: {MaxLength: ptr(3)}} {
		_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, f.ID, in, meta)
		must(t, err)
	}
	pr, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("Ada L")}, meta)
	must(t, err)
	wantValues(t, "UpdateProfile", pr.Fields, map[string]string{"team": `"red"`, "nick": `"countess"`})
	w.wantStored("after a new name", u.ID, map[string]string{team.ID: `"red"`, nick.ID: `"countess"`})
	// What is sent is checked as the fields are now.
	wantOnlyField(t, w.userSets(u, sent("team", `"red"`)), "fields.team")
	wantOnlyField(t, w.userSets(u, sent("nick", `"countess"`)), "fields.nick")
	must(t, w.userSets(u, sent("team", `"blue"`)))
}

func TestConcurrentFieldUpdatesBothSurvive(t *testing.T) {
	w, s, _ := newStaleWorld(t)
	u := w.register("ada@example.com")
	a, b := w.field("a", "string", userEditable), w.field("b", "string", userEditable)
	// The second update comes between the first one's read and its write.
	s.reset(func() { must(t, w.adminSets(u, sent("b", `"2"`))) }, false)
	pr, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Fields: sent("a", `"1"`)}, meta)
	must(t, err)
	wantValues(t, "UpdateProfile", pr.Fields, map[string]string{"a": `"1"`, "b": `"2"`})
	w.wantStored("both", u.ID, map[string]string{a.ID: `"1"`, b.ID: `"2"`})

	// The same with a field that did not exist when the first one began: its
	// value must not be taken for one whose field is gone.
	var c *domain.UserField
	s.reset(func() {
		c = w.field("c", "string", nil)
		must(t, w.adminSets(u, sent("c", `"3"`)))
	}, false)
	must(t, w.userSets(u, sent("a", "null")))
	w.wantStored("with a new field", u.ID, map[string]string{b.ID: `"2"`, c.ID: `"3"`})
}

func TestFieldsWithIfMatch(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.field("nick", "string", userEditable)
	w.field("rating", "string", nil)
	profileTag := func() string {
		pr, err := w.Svc.GetProfile(ctx, w.self(u))
		must(t, err)
		return service.ProfileETag(pr)
	}
	in := service.ProfileInput{Fields: sent("nick", `"lady"`)}
	stale := profileTag()
	must(t, w.adminSets(u, sent("rating", `"low"`))) // the user does not see it, but the record is another
	_, err := w.Svc.UpdateProfile(ctx, w.self(u), in, ifMatch(stale))
	wantPrecondition(t, err)
	pr, err := w.Svc.UpdateProfile(ctx, w.self(u), in, ifMatch(profileTag()))
	must(t, err)
	wantValues(t, "UpdateProfile", pr.Fields, map[string]string{"nick": `"lady"`})
	if service.ProfileETag(pr) != profileTag() {
		t.Fatal("the tag of the answer is not the tag of the next read")
	}

	a, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	next, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Fields: sent("rating", `"high"`)}, ifMatch(service.ETag(a)))
	must(t, err)
	wantValues(t, "UpdateUser", next.Fields, map[string]string{"nick": `"lady"`, "rating": `"high"`})
	_, err = w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Fields: sent("rating", `"low"`)}, ifMatch(service.ETag(a)))
	wantPrecondition(t, err)
}

func TestRecreatedFieldStartsEmpty(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	old := w.field("team", "string", userEditable)
	must(t, w.userSets(u, sent("team", `"old"`)))
	must(t, w.Svc.DeleteUserField(ctx, w.tenant.ID, old.ID, meta))
	team := w.field("team", "string", userEditable)
	pr, err := w.Svc.GetProfile(ctx, w.self(u))
	must(t, err)
	wantValues(t, "GetProfile", pr.Fields, map[string]string{})
	a, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	wantValues(t, "GetUser", a.Fields, map[string]string{})
	w.wantStored("before a write", u.ID, map[string]string{old.ID: `"old"`})
	// Any write drops it, also one that sends no fields.
	_, err = w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("Ada L")}, meta)
	must(t, err)
	w.wantStored("after a write", u.ID, map[string]string{})
	must(t, w.userSets(u, sent("team", `"new"`)))
	w.wantStored("with a new value", u.ID, map[string]string{team.ID: `"new"`})
}

// TestDeletedValueGoesWithAnUpdate pins what docs/user-fields.md tells an operator
// who has to remove the values of a deleted field: an administrator's update that
// changes nothing does it, and a sign-in or a new password does not.
func TestDeletedValueGoesWithAnUpdate(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	f := w.field("team", "string", userEditable)
	must(t, w.userSets(u, sent("team", `"old"`)))
	must(t, w.Svc.DeleteUserField(ctx, w.tenant.ID, f.ID, meta))
	w.login(u.Email)
	must(t, w.Svc.ChangePassword(ctx, w.self(u), password, "another long password", meta))
	w.wantStored("after a sign-in and a new password", u.ID, map[string]string{f.ID: `"old"`})
	_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{}, meta)
	must(t, err)
	w.wantStored("after an update that changes nothing", u.ID, map[string]string{})
}

func TestProfileUpdateNeedsSomething(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	w.field("nick", "string", userEditable)
	for _, in := range []service.ProfileInput{{}, {Fields: raws{}}} {
		_, err := w.Svc.UpdateProfile(ctx, w.self(u), in, meta)
		wantOnlyField(t, err, "name")
	}
	pr, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Fields: sent("nick", `"lady"`)}, meta)
	must(t, err)
	if pr.Name != "Ada" {
		t.Fatalf("the fields alone changed the name to %q", pr.Name)
	}
	pr, err = w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("")}, meta)
	must(t, err)
	wantValues(t, "an empty name", pr.Fields, map[string]string{"nick": `"lady"`})
	if pr.Name != "" {
		t.Fatalf("the name is %q, want none", pr.Name)
	}
}

func TestFieldAuditNamesOnly(t *testing.T) {
	const canary = "canary-7331"
	w := newOPAQUEWorld(t)
	w.field("nick", "string", userEditable)
	w.field("city", "string", userEditable)
	w.field("rating", "string", nil)
	w.field("badge", "integer", nil)
	last := func(typ, target string) map[string]string {
		t.Helper()
		for _, e := range w.auditEvents(w.tenant.ID, typ) { // newest first
			if e.TargetID == target {
				return e.Metadata
			}
		}
		t.Fatalf("no %s for %s", typ, target)
		return nil
	}
	want := func(typ, target, names string) {
		t.Helper()
		if got, ok := last(typ, target)["fields"]; got != names || ok != (names != "") {
			t.Fatalf("%s names %q, want %q", typ, got, names)
		}
	}
	value := quoted(canary)

	v, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: "ada@example.com", Password: password,
		Fields: sent("nick", value, "city", value)}, meta)
	must(t, err)
	want("user.registered", v.ID, "city nick")
	want("user.registered", w.register("bob@example.com").ID, "")
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: "eve@example.com", Fields: sent("nick", value)}, reg1, meta)
	must(t, err)
	eve, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
	must(t, err)
	want("user.registered", eve.ID, "nick")
	a, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr("grace@example.com"), Password: ptr(password),
		Fields: sent("rating", value, "city", value, "nick", "null")}, meta)
	must(t, err)
	want("user.created", a.ID, "city rating")

	for _, c := range []struct {
		in    raws
		names string
	}{
		{sent("rating", quoted(canary+"2"), "nick", value, "city", value), "nick rating"}, // city is the same
		{sent("rating", quoted(canary+"2")), ""},
		{sent("city", "null"), "city"},
		{sent("city", "null"), ""},
		{nil, ""},
	} {
		w.Clock.Advance(1e9)
		must(t, w.adminSets(a.User, c.in))
		want("user.updated", a.ID, c.names)
	}
	w.Clock.Advance(1e9)
	must(t, w.userSets(v.User, sent("nick", `"x"`)))
	want("user.updated", v.ID, "nick")

	for _, bad := range []raws{sent("nick", quoted(canary+"\\u0000")), sent("badge", value), sent("nick", quoted(canary)+"x"),
		sent("nick", quoted(canary+strings.Repeat("x", 300)))} {
		err := w.adminSets(a.User, bad)
		var de *domain.Error
		if !errors.As(err, &de) || strings.Contains(fmt.Sprintf("%+v", *de), canary) {
			t.Fatalf("got %+v, want a refusal without the value", err)
		}
	}
	for _, e := range w.trail(w.tenant.ID) {
		if strings.Contains(fmt.Sprintf("%+v", *e), canary) {
			t.Errorf("%s holds a value: %v", e.Type, e.Metadata)
		}
	}
}

// TestFieldWritesReadDeclarationsOnceAndFirst: the fields are read once, and
// before the write, so that a failed read never answers for a stored change.
func TestFieldWritesReadDeclarationsOnceAndFirst(t *testing.T) {
	st := &fieldStore{Store: memory.New()}
	w := newOPAQUEWorldOn(t, st)
	u := w.register("ada@example.com")
	w.field("nick", "string", userEditable)
	in := sent("nick", `"lady"`)
	must(t, w.userSets(u, in))
	n := 0
	email := func() string { n++; return fmt.Sprintf("user-%d@example.com", n) }
	registration := func() *service.OPAQUERegistration {
		t.Helper()
		r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email(), Fields: in}, reg1, meta)
		must(t, err)
		return r
	}
	r := registration()
	profile, err := w.Svc.GetProfile(ctx, w.self(u))
	must(t, err)
	for _, c := range []struct {
		name  string
		write func() error
	}{
		{"Register", func() error {
			_, err := w.Svc.Register(ctx, w.app, service.RegisterInput{Email: email(), Password: password, Fields: in}, meta)
			return err
		}},
		{"AdminCreateUser", func() error {
			_, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr(email()), Password: ptr(password), Fields: in}, meta)
			return err
		}},
		{"OPAQUESignUpFinish", func() error {
			_, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
			return err
		}},
		{"UpdateProfile", func() error {
			_, err := w.Svc.UpdateProfile(ctx, w.self(u), service.ProfileInput{Name: ptr("New"), Fields: in}, ifMatch(service.ProfileETag(profile)))
			return err
		}},
		{"UpdateUser", func() error {
			_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Name: ptr("Newer")}, meta)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			users, name, events := w.userCount(), w.user(u.ID).Name, len(w.trail(w.tenant.ID))
			st.err = errors.New("no database")
			err := c.write()
			wantErr(t, err, st.err)
			st.err, st.reads = nil, 0
			if w.userCount() != users || w.user(u.ID).Name != name || len(w.trail(w.tenant.ID)) != events {
				t.Fatal("the refused write changed something")
			}
			must(t, c.write())
			if st.reads != 1 {
				t.Fatalf("%d reads of the declarations, want 1", st.reads)
			}
		})
	}
	// Without values there is nothing to read them for.
	bob := w.register("bob@example.com")
	st.reads = 0
	_, err = w.Svc.UpdateProfile(ctx, w.self(bob), service.ProfileInput{Name: ptr("Bob")}, meta)
	must(t, err)
	_, err = w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr(email()), Password: ptr(password)}, meta)
	must(t, err)
	if st.reads != 0 {
		t.Fatalf("%d reads for users without values, want 0", st.reads)
	}
}

func TestFieldsUnderAnIdempotencyKey(t *testing.T) {
	spy := &reserveSpy{Store: memory.New()}
	w := newWorldOn(t, spy, nil)
	w.field("badge", "integer", nil)
	create := func(key string, fields raws) (*service.AdminUserView, bool, error) {
		m, r := replayed(key)
		v, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr("eve@example.com"), Password: ptr(password), Fields: fields}, m)
		return v, *r, err
	}
	first, _, err := create("k", sent("badge", "5"))
	must(t, err)
	again, was, err := create("k", sent("badge", "5"))
	must(t, err)
	if !was || again.ID != first.ID {
		t.Fatalf("the same create made %s, replayed %v; want %s", again.ID, was, first.ID)
	}
	wantValues(t, "the replay", again.Fields, map[string]string{"badge": "5"})
	_, _, err = create("k", sent("badge", "6"))
	wantCode(t, err, domain.KindUnprocessable, "idempotency_key_reused")

	// A key from before this member existed still matches: without fields the
	// input has the JSON that it had then.
	old := `{"Email":null,"Password":null,"Name":"Eve","Status":null,"EmailVerified":null}`
	for _, fields := range []raws{nil, {}} {
		b, err := json.Marshal(service.UserInput{Name: ptr("Eve"), Fields: fields})
		must(t, err)
		if string(b) != old {
			t.Fatalf("the input is hashed as %s, want %s", b, old)
		}
	}
	// A value that is not JSON is refused as without a key.
	for _, raw := range []string{"", "tru"} {
		_, _, err = create("k2", sent("badge", raw))
		wantFieldError(t, err, "badge", "must have a valid value")
	}
}

// TestSignUpReportsTheFirstError: in the order name, email, password, fields.
func TestSignUpReportsTheFirstError(t *testing.T) {
	w := newOPAQUEWorld(t)
	w.field("team", "string", requiredField)
	in := service.RegisterInput{Name: "bad\x00name", Email: "nobody", Password: "short"}
	for _, step := range []struct {
		key string
		fix func()
	}{
		{"name", func() { in.Name = "Ada" }},
		{"email", func() { in.Email = "ada@example.com" }},
		{"password", func() { in.Password = password }},
		{"fields.team", func() { in.Fields = sent("team", `"red"`) }},
	} {
		_, err := w.Svc.Register(ctx, w.app, in, meta)
		wantOnlyField(t, err, step.key)
		if step.key != "password" {
			_, err = w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: in.Email, Name: in.Name, Fields: in.Fields}, reg1, meta)
			wantOnlyField(t, err, step.key)
		}
		step.fix()
	}
	_, err := w.Svc.Register(ctx, w.app, in, meta)
	must(t, err)
}
