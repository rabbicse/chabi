package service_test

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// Where the application expects a prompt error: redirect_to in the details of
// login_required, account_selection_required and consent_required. Single
// sign-on is not ready to use and has not been independently reviewed.

// promptIssuer is the issuer that testutil.NewEnv gives the service.
const promptIssuer = "https://id.test"

// wantPromptError fails unless err is want, unchanged but for a redirect_to
// that is req's redirect URI with exactly the error, the issuer and, if req
// has one, the state.
func wantPromptError(t *testing.T, err error, want *domain.Error, req service.AuthorizeRequest) {
	t.Helper()
	var de *domain.Error
	if !errors.Is(err, want) || !errors.As(err, &de) {
		t.Fatalf("got %s, want %s", ssotest.Code(err), want.Code)
	}
	if de.Kind != want.Kind || de.Message != want.Message {
		t.Fatalf("%s: the kind or the message changed", want.Code)
	}
	to := de.Details["redirect_to"]
	if to == "" || len(de.Details) != 1 {
		t.Fatalf("%s: %d details, want exactly redirect_to", want.Code, len(de.Details))
	}
	if strings.Contains(to, "chso_") {
		t.Fatalf("%s: redirect_to contains an sso_token", want.Code)
	}
	u, perr := url.Parse(to)
	must(t, perr)
	query := url.Values{"error": {want.Code}, "iss": {promptIssuer}}
	if req.State != "" {
		query.Set("state", req.State)
	}
	if got := u.Query(); !reflect.DeepEqual(got, query) {
		names := make([]string, 0, len(got))
		for name := range got {
			names = append(names, name)
		}
		t.Fatalf("%s: redirect_to has the parameters %v; want exactly error, iss and the request's own state, if any", want.Code, names)
	}
	u.RawQuery = ""
	if u.String() != req.RedirectURI {
		t.Fatalf("%s: redirect_to goes to %s, want the request's redirect URI %s", want.Code, u, req.RedirectURI)
	}
}

// wantNoErrorRedirect fails unless err has this code and no redirect_to.
func wantNoErrorRedirect(t *testing.T, err error, code string) *domain.Error {
	t.Helper()
	wantSSOCode(t, err, code)
	var de *domain.Error
	errors.As(err, &de)
	if _, ok := de.Details["redirect_to"]; ok {
		t.Fatalf("%s carries redirect_to", code)
	}
	return de
}

// wantSharedErrorsUntouched fails if a request wrote into the error values
// that every request shares.
func wantSharedErrorsUntouched(t *testing.T) {
	t.Helper()
	for _, e := range []*domain.Error{domain.ErrLoginRequired, domain.ErrAccountSelectionRequired, domain.ErrConsentRequired} {
		if e.Details != nil {
			t.Fatalf("a request changed the shared value of %s", e.Code)
		}
	}
}

// The three prompt errors say where the application expects them: at the
// redirect URI of the request that failed, with its state and nothing secret.
func TestSSOPromptErrorsCarryARedirect(t *testing.T) {
	const second = "https://b.example.com/silent"
	w := ssotest.NewWorld(t, memory.New(), nil)
	_, err := w.Svc.UpdateApplication(ctx, w.Tenant.ID, w.Target.ID,
		service.ApplicationInput{RedirectURIs: &[]string{ssotest.Redirect, second}}, meta)
	must(t, err)
	token := w.Start(w.User).SSOToken
	ended := w.Start(w.User).SSOToken
	must(t, w.Logout(ended))
	w.Clock.Advance(time.Minute)

	wrong := w.Again(w.User, token)
	wrong.SignIn.Password = "not the password"
	cases := []struct {
		name   string
		prompt string
		maxAge *int64
		in     service.SSOInput
		want   *domain.Error
	}{
		{"none, no token", "none", nil, service.SSOInput{}, domain.ErrLoginRequired},
		{"none, credentials", "none", nil, w.Again(w.User, ""), domain.ErrLoginRequired},
		{"none, wrong password and a token", "none", nil, wrong, domain.ErrLoginRequired},
		{"login, token", "login", nil, tokenOnly(token), domain.ErrLoginRequired},
		{"select_account, token", "select_account", nil, tokenOnly(token), domain.ErrAccountSelectionRequired},
		{"consent, token", "consent", nil, tokenOnly(token), domain.ErrConsentRequired},
		{"max_age=0, token", "", ptr(int64(0)), tokenOnly(token), domain.ErrLoginRequired},
		{"max_age passed, token", "none", ptr(int64(59)), tokenOnly(token), domain.ErrLoginRequired},
		{"unknown token", "", nil, tokenOnly("chso_unknown"), domain.ErrLoginRequired},
		{"ended token", "none", nil, tokenOnly(ended), domain.ErrLoginRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessions, logins := w.SessionsOf(w.User.ID), w.Events("user.login.failed")
			send := func(redirect, state string) (service.AuthorizeRequest, error) {
				req := w.Req()
				req.RedirectURI, req.State, req.Prompt, req.MaxAge = redirect, state, c.prompt, c.maxAge
				a, err := w.SSO(req, c.in)
				if a != nil {
					t.Fatal("a refused request returned an answer")
				}
				return req, err
			}
			req1, err1 := send(ssotest.Redirect, "first state & code=x#é")
			wantPromptError(t, err1, c.want, req1)
			// The next request gets its own address, and the first keeps its.
			req2, err2 := send(second, "second")
			wantPromptError(t, err2, c.want, req2)
			wantPromptError(t, err1, c.want, req1)
			req3, err3 := send(ssotest.Redirect, "")
			wantPromptError(t, err3, c.want, req3)
			wantSharedErrorsUntouched(t)

			if w.SessionsOf(w.User.ID) != sessions {
				t.Fatal("a refused request opened a session")
			}
			if w.Events("user.login.failed") != logins {
				t.Fatal("a password was checked")
			}
		})
	}
	// None of them touched the shared sign-in.
	if _, err := w.Use(token); err != nil {
		t.Fatalf("the shared sign-in no longer works: %s", ssotest.Code(err))
	}

	// login_required can also come late, from a check of the shared sign-in
	// while the request runs.
	late := []struct {
		name string
		step ssotest.Step
		in   func(w *ssotest.World, token string) service.SSOInput
	}{
		{"logout during a use", ssotest.AfterCreateSession, func(_ *ssotest.World, token string) service.SSOInput { return tokenOnly(token) }},
		{"logout during a renewal", ssotest.BeforeRenew, func(w *ssotest.World, token string) service.SSOInput { return w.Again(w.User, token) }},
		{"logout after a renewal", ssotest.AfterCreateSession, func(w *ssotest.World, token string) service.SSOInput { return w.Again(w.User, token) }},
	}
	for _, c := range late {
		t.Run(c.name, func(t *testing.T) {
			w := ssotest.NewWorld(t, memory.New(), nil)
			token := w.Start(w.User).SSOToken
			x := w.Shared(token)
			w.Steps.At(c.step, func() { w.EndByID(x) })
			req := w.Req()
			req.State = "late"
			a, err := w.SSO(req, c.in(w, token))
			if a != nil {
				t.Fatal("a refused request returned an answer")
			}
			wantPromptError(t, err, domain.ErrLoginRequired, req)
			wantSharedErrorsUntouched(t)
			if !w.Ended(x) {
				t.Fatal("the shared sign-in is not ended")
			}
		})
	}
}

// Nothing says where to send the browser until the target application and its
// redirect URI have been accepted: otherwise the sign-in app would redirect
// to an address that anyone could put in a request. After that, only the
// three prompt errors do.
func TestSSONoErrorRedirectBeforeTheRedirectIsAccepted(t *testing.T) {
	early := []struct {
		name   string
		change func(t *testing.T, w *ssotest.World, req *service.AuthorizeRequest) (caller *domain.Application, origin string)
		want   string
	}{
		{"an Origin", func(_ *testing.T, w *ssotest.World, _ *service.AuthorizeRequest) (*domain.Application, string) {
			return w.SignIn, "https://b.example.com"
		}, "origin_not_allowed"},
		{"not the sign-in app", func(_ *testing.T, w *ssotest.World, _ *service.AuthorizeRequest) (*domain.Application, string) {
			return w.Other, ""
		}, "sso_not_allowed"},
		{"unknown client_id", func(_ *testing.T, w *ssotest.World, req *service.AuthorizeRequest) (*domain.Application, string) {
			req.ClientID = "nope"
			return w.SignIn, ""
		}, "invalid_client"},
		{"another tenant's application", func(t *testing.T, w *ssotest.World, req *service.AuthorizeRequest) (*domain.Application, string) {
			tn, err := w.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("other"), Name: ptr("other")}, meta)
			must(t, err)
			app, _, err := w.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("b"),
				Type: ptr(domain.AppPublic), RedirectURIs: &[]string{ssotest.Redirect}}, meta)
			must(t, err)
			must(t, w.Svc.SetApplicationSSO(ctx, tn.ID, app.ID, true, meta))
			req.ClientID = app.ClientID
			return w.SignIn, ""
		}, "invalid_client"},
		{"unregistered redirect URI", func(_ *testing.T, w *ssotest.World, req *service.AuthorizeRequest) (*domain.Application, string) {
			req.RedirectURI = "https://evil.example.com/cb"
			return w.SignIn, ""
		}, "invalid_redirect_uri"},
		{"target without single sign-on", func(t *testing.T, w *ssotest.World, _ *service.AuthorizeRequest) (*domain.Application, string) {
			must(t, w.Svc.SetApplicationSSO(ctx, w.Tenant.ID, w.Target.ID, false, meta))
			return w.SignIn, ""
		}, "sso_not_allowed"},
		{"plain PKCE", func(_ *testing.T, w *ssotest.World, req *service.AuthorizeRequest) (*domain.Application, string) {
			req.CodeChallengeMethod = "plain"
			return w.SignIn, ""
		}, "invalid_request"},
	}
	for _, c := range early {
		t.Run(c.name, func(t *testing.T) {
			w := ssotest.NewWorld(t, memory.New(), nil)
			req := w.Req()
			caller, origin := c.change(t, w, &req)
			// There is no token either, so every one of these would be a
			// prompt error if the request were not checked first.
			for _, prompt := range []string{"", "none", "login", "select_account", "consent"} {
				req.Prompt = prompt
				_, err := w.Svc.SSOAuthorize(ctx, caller, req, service.SSOInput{}, origin, meta)
				wantNoErrorRedirect(t, err, c.want)
			}
		})
	}

	t.Run("prompt=none with another value", func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), nil)
		req := w.Req()
		req.Prompt = "none login"
		_, err := w.SSO(req, service.SSOInput{})
		wantNoErrorRedirect(t, err, "invalid_request")
	})
	t.Run("wrong password", func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), nil)
		in := w.Again(w.User, "")
		in.SignIn.Password = "not the password"
		_, err := w.SSO(w.Req(), in)
		wantNoErrorRedirect(t, err, "invalid_credentials")
	})
	t.Run("target turned off during a use", func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), nil)
		token := w.Start(w.User).SSOToken
		w.Steps.At(ssotest.AfterCreateSession, func() {
			must(t, w.Svc.SetApplicationSSO(ctx, w.Tenant.ID, w.Target.ID, false, meta))
		})
		_, err := w.Use(token)
		wantNoErrorRedirect(t, err, "sso_not_allowed")
	})
	t.Run("MFA challenge", func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), withMFA)
		p, err := w.Svc.Authenticate(ctx, w.Redeem(w.Start(w.User).Code).AccessToken)
		must(t, err)
		setup, err := w.Svc.BeginTOTP(ctx, p, ssotest.Password, meta)
		must(t, err)
		_, err = w.Svc.ConfirmTOTP(ctx, p, security.TOTPCode(setupSecret(t, setup), security.TOTPStep(w.Clock.Now())), meta)
		must(t, err)
		_, err = w.SSO(w.Req(), w.Again(w.User, ""))
		de := wantNoErrorRedirect(t, err, "mfa_required")
		if de.Details["mfa_token"] == "" || de.Details["expires_in"] == "" || len(de.Details) != 2 {
			t.Fatalf("mfa_required has %d details, want exactly mfa_token and expires_in", len(de.Details))
		}
	})
}

// detailStore answers a use of a shared sign-in with err.
type detailStore struct {
	store.Store
	err error
}

func (s *detailStore) TouchSSOSession(context.Context, string, string, string, time.Time) error {
	return s.err
}

// redirect_to is added to the details that a prompt error already has, in a
// copy: the first error keeps its own details. None of the three errors has
// details today, so the store gives one here.
func TestSSOPromptErrorKeepsItsDetails(t *testing.T) {
	first := &domain.Error{Kind: domain.ErrLoginRequired.Kind, Code: domain.ErrLoginRequired.Code,
		Message: domain.ErrLoginRequired.Message, Details: map[string]string{"hint": "kept"}}
	w := ssotest.NewWorld(t, &detailStore{Store: memory.New(), err: first}, nil)
	_, err := w.Use(w.Start(w.User).SSOToken)
	wantSSOCode(t, err, "login_required")
	var de *domain.Error
	errors.As(err, &de)
	if de.Details["hint"] != "kept" || de.Details["redirect_to"] == "" || len(de.Details) != 2 {
		t.Errorf("%d details, want the error's own and redirect_to", len(de.Details))
	}
	if len(first.Details) != 1 || first.Details["hint"] != "kept" {
		t.Error("the first error's details changed")
	}
}
