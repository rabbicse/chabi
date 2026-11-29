// Package journey holds black-box API journeys. They use only the network
// APIs of a running CHABI, never its internal packages.
//
// The three journeys (REST, GraphQL, gRPC) walk the same story, so the story
// is written once, in run. Each API implements driver and makes every one of
// its calls through its own API, with no fallback to another one.
package journey

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"google.golang.org/grpc"
)

// Target is a running CHABI.
type Target struct {
	HTTPURL, GRPCAddr, AdminKey string
	HTTP                        *http.Client
	// GRPCDialOptions are added after the gRPC journey's own defaults (plain
	// text, no proxy), so a caller can set how the connection is made.
	// GRPCAddr is passed to grpc.NewClient as it is, so it may name a
	// resolver, such as "passthrough:///host:port".
	GRPCDialOptions []grpc.DialOption
}

func (t Target) httpClient() *http.Client {
	if t.HTTP != nil {
		return t.HTTP
	}
	return &http.Client{Transport: &http.Transport{Proxy: nil}}
}

// The error codes the journeys expect, as documented in docs/api.md. Every
// API reports the same codes; only the status that carries them differs.
const (
	codeForbidden           = "forbidden"
	codeInvalidRefreshToken = "invalid_refresh_token"
	codeRefreshTokenReused  = "refresh_token_reused"
)

const adminRole = "chabi-admin"

type application struct{ clientID, secret string }

type tokens struct{ access, refresh string }

// StepError says which step of the journey failed. Step is one of the fixed
// step names in run. Err can hold text from the server, such as an error code
// or what net/http quotes of a malformed response, so a caller that shows a
// failure to a person should show only Step.
type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string { return e.Step + ": " + e.Err.Error() }

func (e *StepError) Unwrap() error { return e.Err }

// apiError is an error the API itself answered with: a status (an HTTP status
// or a gRPC code) and the documented error code. It never carries a message
// or body, which could echo what was sent.
type apiError struct{ status, code string }

func (e *apiError) Error() string { return "status " + e.status + ", code " + e.code }

// driver is one API's side of the journey. Admin calls use the root admin
// key the driver was built with. A call fails with an *apiError when the API
// refuses it, and with another error when it could not be completed.
type driver interface {
	createTenant(ctx context.Context, slug string) (tenantID string, err error)
	createApplication(ctx context.Context, tenantID, name string) (application, error)
	register(ctx context.Context, app application, email, password string) (userID string, err error)
	login(ctx context.Context, app application, email, password string) (tokens, error)
	profileEmail(ctx context.Context, access string) (string, error)
	listUsers(ctx context.Context, access, tenantID string) (emails []string, err error)
	roleID(ctx context.Context, tenantID, name string) (string, error)
	assignRole(ctx context.Context, tenantID, userID, roleID string) error
	unassignRole(ctx context.Context, tenantID, userID, roleID string) error
	refresh(ctx context.Context, app application, refreshToken string) (tokens, error)
	logout(ctx context.Context, access string) error
	// refusalStatus is the status this API documents for an error code.
	refusalStatus(code string) string
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("no randomness available")
	}
	return hex.EncodeToString(b), nil
}

// refused checks that err is the API's documented refusal for code. A network
// error, a timeout, or any other error does not count as a refusal.
func refused(d driver, err error, code string) error {
	if err == nil {
		return errors.New("was allowed, but must be refused")
	}
	var ae *apiError
	if !errors.As(err, &ae) {
		return fmt.Errorf("failed without an API refusal: %w", err)
	}
	if want := d.refusalStatus(code); ae.status != want || ae.code != code {
		return fmt.Errorf("refused with %w, want status %s, code %s", ae, want, code)
	}
	return nil
}

// run is the journey: provision a tenant, then sign a user in and watch the
// user's rights follow the role, the refresh tokens and the session.
func run(ctx context.Context, prefix string, d driver) error {
	suffix, err := randomHex(5)
	if err != nil {
		return err
	}
	password, err := randomHex(16)
	if err != nil {
		return err
	}
	slug := prefix + "-" + suffix
	email := suffix + "@example.test"
	password = "Pw-" + password

	step := func(name string, err error) error {
		if err != nil {
			return &StepError{Step: name, Err: err}
		}
		return nil
	}

	// 1. The admin provisions; the user registers and signs in.
	tenantID, err := d.createTenant(ctx, slug)
	if err := step("admin creates tenant", err); err != nil {
		return err
	}
	app, err := d.createApplication(ctx, tenantID, "journey-app")
	if err := step("admin creates confidential application", err); err != nil {
		return err
	}
	userID, err := d.register(ctx, app, email, password)
	if err := step("user registers", err); err != nil {
		return err
	}
	tk, err := d.login(ctx, app, email, password)
	if err := step("user signs in", err); err != nil {
		return err
	}
	got, err := d.profileEmail(ctx, tk.access)
	if err := step("user reads own profile", err); err != nil {
		return err
	}
	if got != email {
		return &StepError{Step: "user reads own profile", Err: errors.New("the profile shows another email address")}
	}

	// 2. A plain user may not list the tenant's users.
	_, err = d.listUsers(ctx, tk.access, tenantID)
	if err := step("user lists users before the role", refused(d, err, codeForbidden)); err != nil {
		return err
	}

	// 3. With the built-in admin role, a refreshed token may.
	adminID, err := d.roleID(ctx, tenantID, adminRole)
	if err := step("admin finds the built-in role", err); err != nil {
		return err
	}
	if err := step("admin assigns the role", d.assignRole(ctx, tenantID, userID, adminID)); err != nil {
		return err
	}
	if tk, err = d.refresh(ctx, app, tk.refresh); err != nil {
		return step("user refreshes after the role is assigned", err)
	}
	emails, err := d.listUsers(ctx, tk.access, tenantID)
	if err := step("user lists users with the role", err); err != nil {
		return err
	}
	if !slices.Contains(emails, email) {
		return &StepError{Step: "user lists users with the role", Err: errors.New("the list does not contain the user")}
	}

	// 4. Without the role, the next refreshed token may not.
	if err := step("admin removes the role", d.unassignRole(ctx, tenantID, userID, adminID)); err != nil {
		return err
	}
	if tk, err = d.refresh(ctx, app, tk.refresh); err != nil {
		return step("user refreshes after the role is removed", err)
	}
	_, err = d.listUsers(ctx, tk.access, tenantID)
	if err := step("user lists users after the role", refused(d, err, codeForbidden)); err != nil {
		return err
	}

	// 5. Signing out ends the session, so its refresh token stops working.
	if err := step("user signs out", d.logout(ctx, tk.access)); err != nil {
		return err
	}
	_, err = d.refresh(ctx, app, tk.refresh)
	if err := step("user refreshes after signing out", refused(d, err, codeInvalidRefreshToken)); err != nil {
		return err
	}

	// 6. A refresh token works once; using it again revokes the session.
	first, err := d.login(ctx, app, email, password)
	if err := step("user signs in again", err); err != nil {
		return err
	}
	second, err := d.refresh(ctx, app, first.refresh)
	if err := step("user refreshes once", err); err != nil {
		return err
	}
	_, err = d.refresh(ctx, app, first.refresh)
	if err := step("user reuses the old refresh token", refused(d, err, codeRefreshTokenReused)); err != nil {
		return err
	}
	_, err = d.refresh(ctx, app, second.refresh)
	return step("user uses the newer refresh token of the revoked session", refused(d, err, codeInvalidRefreshToken))
}
