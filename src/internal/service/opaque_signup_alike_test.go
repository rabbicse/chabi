package service_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// usedRegistration is the whole answer to a registration_id that was used.
const usedRegistration = "registration_id is invalid or expired; start again"

// verifiedAndTicking requires email verification, and moves the clock on by 7
// ms each time the service reads it, as a real clock moves between two calls.
func verifiedAndTicking(o *service.Options) {
	o.RequireEmailVerification = true
	base, reads := o.Clock, new(atomic.Int64)
	o.Clock = func() time.Time { return base().Add(time.Duration(reads.Add(1)) * 7 * time.Millisecond) }
}

func (w *opaqueWorld) signUpStart(email string) *service.OPAQUERegistration {
	w.t.Helper()
	r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email, Name: " Ada "}, reg1, meta)
	must(w.t, err)
	return r
}

func (w *opaqueWorld) signUpFinish(r *service.OPAQUERegistration) (*service.UserView, error) {
	return w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, upload(r), meta)
}

// wantUsed requires the answer to a registration_id that was used, to the letter.
func wantUsed(t *testing.T, what string, u *service.UserView, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || u != nil || de.Kind != domain.KindInvalid || de.Code != "invalid_input" ||
		de.Message != usedRegistration || len(de.Details) != 0 {
		t.Fatalf("%s: got %+v, %v; want only invalid_input, %q", what, u, err, usedRegistration)
	}
}

// With email verification required, the finish of a sign-up answers the same
// for a new address and for one that has an account, whatever the state of the
// account, the first time and every time after.
func TestOPAQUESignUpAnswersAlike(t *testing.T) {
	w := newOPAQUEWorld(t, verifiedAndTicking)
	const email = "ada@example.com"
	var ownerID, want string
	var used []*service.OPAQUERegistration
	for _, c := range []struct {
		name  string
		mails int // to the address, for the first finish
		setup func()
	}{
		{"a new address", 1, func() {}},
		{"a taken address, not verified", 1, func() {}},
		{"a taken address, verified", 1, func() { must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta)) }},
		{"a taken address, disabled", 0, func() {
			_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, ownerID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(t, err)
		}},
	} {
		c.setup()
		// Whatever the caller typed, the address and the name come back in one form.
		r := w.signUpStart(" ADA@Example.com ")
		mails := len(w.Mail.Messages)
		u, err := w.signUpFinish(r)
		must(t, err)
		if !u.CreatedAt.Equal(u.UpdatedAt) {
			t.Errorf("%s: updated_at is %v after created_at, want the same time", c.name, u.UpdatedAt.Sub(u.CreatedAt))
		}
		if ownerID == "" {
			ownerID = u.ID
			// Only the answer says so: the user keeps the time of the last write.
			if stored := w.user(u.ID); !stored.UpdatedAt.After(stored.CreatedAt) || !stored.CreatedAt.Equal(u.CreatedAt) {
				t.Errorf("the stored user has created_at %v and updated_at %v", stored.CreatedAt, stored.UpdatedAt)
			}
		} else if u.ID == ownerID {
			t.Errorf("%s: the answer has the ID of the account", c.name)
		}
		shown, user := *u, *u.User
		user.ID, user.CreatedAt, user.UpdatedAt = "", time.Time{}, time.Time{}
		shown.User = &user
		raw, err := json.Marshal(shown)
		must(t, err)
		if want == "" {
			want = string(raw)
		}
		if string(raw) != want {
			t.Errorf("%s: got %s, want %s as for a new address", c.name, raw, want)
		}
		if n := len(w.Mail.Messages) - mails; n != c.mails {
			t.Errorf("%s: %d emails, want %d", c.name, n, c.mails)
		}
		if msg, _ := w.Mail.Last(email); c.mails > 0 && msg != w.Mail.Messages[len(w.Mail.Messages)-1] {
			t.Errorf("%s: the email went to another address", c.name)
		}

		// The second finish, and the third, do nothing.
		mails = len(w.Mail.Messages)
		_, audited, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 1})
		must(t, err)
		for _, nth := range []string{"second", "third"} {
			u, err := w.signUpFinish(r)
			wantUsed(t, c.name+", "+nth+" finish", u, err)
		}
		if n := len(w.Mail.Messages) - mails; n != 0 {
			t.Errorf("%s: finishing again sent %d emails", c.name, n)
		}
		if _, n, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 1}); err != nil || n != audited {
			t.Errorf("%s: finishing again was audited: %d events, was %d (%v)", c.name, n, audited, err)
		}
		used = append(used, r)
	}
	if _, n, err := w.Store.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, store.Page{Limit: 1}); err != nil || n != 1 {
		t.Errorf("%d users, want 1 (%v)", n, err)
	}

	// Once the tenant closes sign-up, that is all any of them says.
	w.closeSignUp()
	for _, r := range used {
		u, err := w.signUpFinish(r)
		wantErr(t, err, domain.ErrSignUpClosed)
		if u != nil {
			t.Error("a refusal returned a user")
		}
	}
}

// Of many finishes at once with one registration_id, one is accepted, for a
// new address and a taken one; the others get the answer to a used one.
func TestOPAQUESignUpFinishesOnceAtOnce(t *testing.T) {
	w := newOPAQUEWorld(t, verifiedAndTicking)
	for _, name := range []string{"a new address", "a taken address"} {
		t.Run(name, func(t *testing.T) {
			r, mails := w.signUpStart("ada@example.com"), len(w.Mail.Messages)
			var (
				users [16]*service.UserView
				errs  [16]error
				wg    sync.WaitGroup
				start = make(chan struct{})
			)
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					users[i], errs[i] = w.signUpFinish(r)
				}()
			}
			close(start)
			wg.Wait()
			won := 0
			for i, err := range errs {
				if err == nil {
					won++
					continue
				}
				wantUsed(t, "a finish that came second", users[i], err)
			}
			if n := len(w.Mail.Messages) - mails; won != 1 || n != 1 {
				t.Fatalf("%d finishes were accepted and %d emails sent, want 1 and 1", won, n)
			}
		})
	}
}

// A registration_id is used up after everything the request alone decides, and
// before the address is looked up or the user created.
func TestOPAQUESignUpSpendsTheRegistration(t *testing.T) {
	w := newOPAQUEWorld(t)
	other, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	started := w.Clock.Now()
	r := w.signUpStart("ada@example.com")

	// Refused for the request alone: not used up.
	for _, bad := range [][]byte{nil, []byte("garbage")} {
		_, err := w.Svc.OPAQUESignUpFinish(ctx, w.app, r.RegistrationID, bad, meta)
		wantErr(t, err, errBadInput)
	}
	_, err = w.Svc.OPAQUESignUpFinish(ctx, other.Application, r.RegistrationID, upload(r), meta)
	wantErr(t, err, errBadInput)
	w.closeSignUp()
	_, err = w.signUpFinish(r)
	wantErr(t, err, domain.ErrSignUpClosed)
	w.setPolicy(w.tenant.ID, service.TenantPolicyInput{SignUp: ptr(domain.SignUpOpen)})
	if len(w.st.uses) != 0 {
		t.Fatalf("a refused request used the registration up: %v", w.st.uses)
	}

	// A store that fails is not a used registration, and nothing comes after.
	boom := errors.New("store is down")
	w.st.useErr = boom
	w.st.take()
	_, err = w.signUpFinish(r)
	if err != boom {
		t.Fatalf("got %v, want the store's error", err)
	}
	if calls := w.st.take(); len(calls) != 1 || calls[0] != "UseDPoPProof" {
		t.Fatalf("store calls %v, want only the use of the registration", calls)
	}
	w.st.useErr, w.st.uses = nil, nil

	u, err := w.signUpFinish(r)
	must(t, err)
	if len(w.st.uses) != 1 {
		t.Fatalf("the registration was used up %d times, want once", len(w.st.uses))
	}
	use := w.st.uses[0]
	if end := started.Add(service.OPAQUERegistrationTTL); use.expires.Before(end) {
		t.Errorf("the use expires at %v, before the registration does (%v)", use.expires, end)
	}
	rec := w.record(u.ID)
	if len(use.id) != 64 || strings.Trim(use.id, "0123456789abcdef") != "" || strings.Contains(use.id, rec.ID) {
		t.Errorf("the stored ID %q is not a hash", use.id)
	}
	// Two registrations are never one use.
	_, err = w.signUpFinish(w.signUpStart("grace@example.com"))
	must(t, err)
	if len(w.st.uses) != 2 || w.st.uses[1].id == use.id {
		t.Fatalf("another registration has the use %v", w.st.uses)
	}

	// Neither cleanup nor deleting the user makes it work again.
	must(t, w.Store.DeleteUser(ctx, w.tenant.ID, u.ID))
	w.Clock.Advance(service.OPAQUERegistrationTTL - time.Second)
	_, err = w.Svc.PurgeExpired(ctx)
	must(t, err)
	again, err := w.signUpFinish(r)
	wantUsed(t, "after the user was deleted", again, err)
}

// The other spelling of a registration_id (base64 decoders skip line breaks)
// is the same registration.
func TestOPAQUESignUpUsedInAnotherSpelling(t *testing.T) {
	w := newOPAQUEWorld(t, verifiedAndTicking)
	w.signUp("ada@example.com")
	r := w.signUpStart("ada@example.com")
	_, err := w.signUpFinish(r)
	must(t, err)
	r.RegistrationID = r.RegistrationID[:10] + "\n" + r.RegistrationID[10:]
	u, err := w.signUpFinish(r)
	wantUsed(t, "with a line break in it", u, err)
}

// The ID of a used registration cannot be that of a DPoP proof: a proof's
// starts with a key thumbprint, 43 characters of base64url, and a line break.
// Instances of different versions must agree on it, so it does not change.
func TestOPAQUERegistrationUseIsNotAProof(t *testing.T) {
	w := newOPAQUEWorld(t)
	u, rec := w.signUp("ada@example.com")
	if len(w.st.uses) != 1 {
		t.Fatalf("%d uses, want 1", len(w.st.uses))
	}
	if want := security.HashToken("opaque-registration-used\n" + rec.ID); w.st.uses[0].id != want {
		t.Fatalf("the use of %s's registration has ID %s, want %s", u.ID, w.st.uses[0].id, want)
	}
}

// created_at in the answer to a sign-up is read as far into the request for a
// taken address as for a new one, with a password and with OPAQUE: after the
// same number of readings of a clock that moves at each of them. What is stored
// later has later times.
func TestSignUpReadsCreatedAtAtTheSamePoint(t *testing.T) {
	const email, step = "ada@example.com", 7 * time.Millisecond
	for _, way := range []string{"password", "OPAQUE"} {
		t.Run(way, func(t *testing.T) {
			var reads atomic.Int64
			w := newOPAQUEWorld(t, func(o *service.Options) {
				o.RequireEmailVerification = true
				base := o.Clock
				o.Clock = func() time.Time { return base().Add(time.Duration(reads.Add(1)) * step) }
			})
			// signUp also returns how many readings into the last request created_at was read.
			signUp := func() (*service.UserView, int64) {
				t.Helper()
				finish := func() (*service.UserView, error) {
					return w.Svc.Register(ctx, w.app, service.RegisterInput{Email: email, Password: password, Name: "Ada"}, meta)
				}
				if way == "OPAQUE" {
					r := w.signUpStart(email)
					finish = func() (*service.UserView, error) { return w.signUpFinish(r) }
				}
				before := reads.Load()
				u, err := finish()
				must(t, err)
				if !u.UpdatedAt.Equal(u.CreatedAt) {
					t.Errorf("updated_at %v is not created_at %v", u.UpdatedAt, u.CreatedAt)
				}
				return u, int64(u.CreatedAt.Sub(w.Clock.Now())/step) - before
			}
			// later requires that the last audit event and email token are newer than u.
			later := func(what string, u *service.UserView) {
				t.Helper()
				events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 1})
				must(t, err)
				tok, err := w.Store.GetVerificationToken(ctx, security.HashToken(w.lastToken("chv_")), domain.PurposeEmailVerification, u.CreatedAt)
				must(t, err)
				if len(events) != 1 || !events[0].CreatedAt.After(u.CreatedAt) || !tok.CreatedAt.After(u.CreatedAt) {
					t.Errorf("%s: the audit event (%+v) or the token (%v) is not later than created_at %v", what, events, tok.CreatedAt, u.CreatedAt)
				}
			}

			owner, want := signUp()
			later("a new address", owner)
			u, got := signUp()
			later("a taken address, not verified", u)
			if got != want {
				t.Errorf("a taken address, not verified: created_at is reading %d of the request, want %d as for a new address", got, want)
			}
			must(t, w.Svc.ConfirmEmail(ctx, w.lastToken("chv_"), meta))
			if _, got := signUp(); got != want {
				t.Errorf("a taken address, verified: created_at is reading %d of the request, want %d as for a new address", got, want)
			}
		})
	}
}

// What happens to the fields between the start and the finish does not tell a
// new address from a taken one either: the finish refuses none of them, drops the
// values that the user may not set any more, and answers a used registration_id
// as ever. The declarations are read before the registration_id is used up, and
// so before the address is looked up: a read that fails costs nothing.
func TestOPAQUESignUpAnswersAlikeWithFields(t *testing.T) {
	update := func(in service.UserFieldInput) func(*opaqueWorld, *domain.UserField) error {
		return func(w *opaqueWorld, f *domain.UserField) error {
			_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, f.ID, in, meta)
			return err
		}
	}
	both, nickOnly := map[string]string{"team": `"red"`, "nick": `"lady"`}, map[string]string{"nick": `"lady"`}
	for what, c := range map[string]struct {
		change func(*opaqueWorld, *domain.UserField) error
		want   map[string]string
	}{
		"nothing": {func(*opaqueWorld, *domain.UserField) error { return nil }, both},
		"deleted": {func(w *opaqueWorld, f *domain.UserField) error {
			return w.Svc.DeleteUserField(ctx, w.tenant.ID, f.ID, meta)
		}, nickOnly},
		"for administrators, visible": {update(service.UserFieldInput{Edit: ptr(domain.UserFieldEditAdmin), VisibleToUser: ptr(true)}), nickOnly},
		"for administrators, hidden":  {update(service.UserFieldInput{Edit: ptr(domain.UserFieldEditAdmin), VisibleToUser: ptr(false)}), nickOnly},
		"other options":               {update(service.UserFieldInput{Options: &[]string{"blue"}}), both},
		"another field is required": {func(w *opaqueWorld, _ *domain.UserField) error {
			_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("must", domain.UserFieldString, requiredField), meta)
			return err
		}, both},
	} {
		t.Run(what, func(t *testing.T) {
			st := &fieldStore{Store: memory.New()}
			w := newOPAQUEWorldOn(t, st, func(o *service.Options) { o.RequireEmailVerification = true })
			w.register("ada@example.com")
			team := w.field("team", domain.UserFieldString, userEditable)
			w.field("nick", domain.UserFieldString, userEditable)
			started := map[string]*service.OPAQUERegistration{}
			emails := []string{"new@example.com", "ada@example.com"}
			for _, email := range emails {
				r, err := w.Svc.OPAQUESignUpStart(ctx, w.app, service.OPAQUESignUpInput{Email: email,
					Fields: sent("team", `"red"`, "nick", `"lady"`)}, reg1, meta)
				must(t, err)
				started[email] = r
			}
			must(t, c.change(w, team))
			answers := map[string]string{}
			for _, email := range emails {
				boom := errors.New("no database")
				st.err = boom
				w.st.take()
				if u, err := w.signUpFinish(started[email]); err != boom || u != nil {
					t.Fatalf("%s: a failed read of the fields answers %v, %v", email, u, err)
				}
				if calls := w.st.take(); len(w.st.uses) != 0 || len(calls) != 0 {
					t.Fatalf("%s: the failed read came after %v and %d uses", email, calls, len(w.st.uses))
				}
				st.err = nil

				u, err := w.signUpFinish(started[email])
				must(t, err)
				wantValues(t, email, u.Fields, c.want)
				raw, err := json.Marshal(u)
				must(t, err)
				answers[email] = strings.NewReplacer(u.ID, "<id>", email, "<email>").Replace(string(raw))
				again, err := w.signUpFinish(started[email])
				wantUsed(t, email, again, err)
				w.st.uses = nil
			}
			if answers[emails[0]] != answers[emails[1]] {
				t.Fatalf("the answers differ: %v", answers)
			}
		})
	}
}
