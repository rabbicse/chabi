package service_test

import (
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// The single sign-on suite (internal/service/ssotest) on the memory store.
// Every other backend runs the same suite from its own package. Single
// sign-on is not ready to use and has not been independently reviewed.
func TestSSORules(t *testing.T) {
	ssotest.Run(t, func(*testing.T) store.Store { return memory.New() })
}

// Nothing that an application holds opens anything through single sign-on:
// not its access token, refresh token or code sent as an sso_token, and not
// its own client credentials in place of the sign-in app's.
func TestSSOAppCredentialsOpenNothing(t *testing.T) {
	w := ssotest.NewWorld(t, memory.New(), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	tok := w.Redeem(a.Code)
	unused, err := w.Use(a.SSOToken)
	must(t, err)

	t.Run("as an sso_token", func(t *testing.T) {
		before := w.SessionsOf(w.User.ID)
		for name, value := range map[string]string{"access token": tok.AccessToken, "refresh token": tok.RefreshToken, "code": unused.Code} {
			if value == "" {
				t.Fatalf("the world has no %s", name)
			}
			b, err := w.Use(value)
			if b != nil {
				t.Fatalf("an application's %s was accepted as an sso_token", name)
			}
			wantSSOCode(t, err, "login_required")
		}
		if w.SessionsOf(w.User.ID) != before {
			t.Fatal("an application's token opened a session")
		}
	})

	// A wrong password, so that a password check would leave an audit event.
	wrong := service.SSOInput{SSOToken: a.SSOToken, SignIn: service.SignInInput{Email: w.User.Email, Password: "not the password"}}
	t.Run("as the sign-in app", func(t *testing.T) {
		before := w.SessionsOf(w.User.ID)
		for _, c := range []struct {
			name string
			app  *domain.Application
			want string
		}{
			{"public", w.Target, "invalid_client"},
			{"confidential", w.Other, "sso_not_allowed"},
		} {
			for _, in := range []service.SSOInput{{SSOToken: a.SSOToken}, wrong} {
				b, err := w.Svc.SSOAuthorize(ctx, c.app, w.Req(), in, "", meta)
				if b != nil {
					t.Fatalf("a %s application was accepted as the sign-in app", c.name)
				}
				wantSSOCode(t, err, c.want)
			}
		}
		if n := w.Events("user.login.failed"); n != 0 {
			t.Fatalf("%d passwords were checked for an application that is not the sign-in app", n)
		}
		if w.SessionsOf(w.User.ID) != before {
			t.Fatal("an application's credentials opened a session")
		}
	})

	t.Run("shared logout", func(t *testing.T) {
		wantSSOCode(t, w.Svc.SSOLogout(ctx, w.Other, a.SSOToken, "", meta), "sso_not_allowed")
		wantSSOCode(t, w.Svc.SSOLogout(ctx, w.Target, a.SSOToken, "", meta), "invalid_client")
		if w.Ended(x) {
			t.Fatal("an application that is not the sign-in app ended the shared sign-in")
		}
		if !w.StillOpen(tok) {
			t.Fatal("an application that is not the sign-in app closed a session")
		}
		if n := w.Events("sso.ended"); n != 0 {
			t.Fatalf("%d shared sign-ins were ended", n)
		}
	})
}
