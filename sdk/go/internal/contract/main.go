// A notes API protected by Chabi, on net/http and the SDK alone (new, not independently
// reviewed, not published yet). It implements the contract of examples/README.md, so that
// examples/verify.py checks the SDK as it checks the examples.
//
//	./examples/setup.sh && set -a && . examples/.env && set +a
//	cd sdk/go && go run ./internal/contract
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/rabbicse/chabi/sdk/go/chabi"
)

func main() {
	url, clientID := cmp.Or(os.Getenv("CHABI_URL"), "http://localhost:8080"), os.Getenv("CHABI_CLIENT_ID")
	issuer, secret := cmp.Or(os.Getenv("CHABI_ISSUER"), url), chabi.NewSecret(os.Getenv("CHABI_CLIENT_SECRET"))
	// One of each for the whole process: the verifier keeps Chabi's keys.
	client, err := chabi.NewConfidentialClient(chabi.ClientConfig{BaseURL: url, Issuer: issuer, ClientID: clientID}, secret)
	verifier, err2 := chabi.NewVerifier(chabi.VerifierConfig{Issuer: issuer, Audience: []string{clientID}, JWKSURL: url + "/.well-known/jwks.json"})
	if err := errors.Join(err, err2); err != nil {
		log.Fatal(err, " (run examples/setup.sh and load examples/.env)")
	}
	address := "127.0.0.1:" + cmp.Or(os.Getenv("PORT"), "9033")
	log.Printf("notes API on http://%s (Chabi at %s)", address, url)
	log.Fatal(http.ListenAndServe(address, newAPI(client, verifier, clientID)))
}

// input is what the requests have in their bodies. A Secret is not shown when it is printed.
type input struct {
	Email, Name, Text string
	Password          chabi.Secret
	RefreshToken      chabi.Secret `json:"refresh_token"`
}
type object = map[string]any

func newAPI(client *chabi.ConfidentialClient, v *chabi.Verifier, clientID string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /public", handle(func(context.Context, *http.Request, input) (int, any, error) {
		return 200, object{"message": "anyone can read this"}, nil
	}))

	// These four forward to Chabi, and answer what it answered.
	mux.Handle("POST /register", handle(func(ctx context.Context, _ *http.Request, in input) (int, any, error) {
		user, err := client.Register(ctx, chabi.Registration{Email: in.Email, Password: in.Password, Name: in.Name})
		if err != nil {
			return 0, nil, err
		}
		return 201, user.Raw, nil
	}, "email", "password"))
	// With MFA the error is an ErrMFARequired, whose token goes to LoginMFA. The contract has no such step.
	mux.Handle("POST /login", handle(func(ctx context.Context, _ *http.Request, in input) (int, any, error) {
		return raw(client.Login(ctx, chabi.Credentials{Email: in.Email, Password: in.Password}))
	}, "email", "password"))
	mux.Handle("POST /refresh", handle(func(ctx context.Context, _ *http.Request, in input) (int, any, error) {
		return raw(client.Refresh(ctx, in.RefreshToken))
	}, "refresh_token"))
	mux.Handle("POST /logout", handle(func(ctx context.Context, _ *http.Request, in input) (int, any, error) {
		return 204, nil, client.Logout(ctx, in.RefreshToken)
	}, "refresh_token"))

	// Offline: the answer comes from the token itself.
	mux.Handle("GET /me", v.Middleware(handle(func(ctx context.Context, _ *http.Request, _ input) (int, any, error) {
		c, _ := chabi.ClaimsFrom(ctx)
		return 200, object{"sub": c.Subject, "email": c.Email, "roles": c.Roles, "permissions": c.Permissions}, nil
	})))
	// One call to Chabi per request, which sees a sign-out and a change of roles at once.
	mux.Handle("GET /me/live", handle(func(ctx context.Context, r *http.Request, _ input) (int, any, error) {
		token, ok := chabi.BearerToken(r.Header.Get("Authorization"))
		// With two headers it is not clear whose request it is. The middleware refuses that too.
		if !ok || len(r.Header.Values("Authorization")) != 1 {
			return 0, nil, &chabi.Error{Status: 401, Code: chabi.CodeMissingToken, Message: "one bearer token is required"}
		}
		live, err := client.Introspect(ctx, chabi.NewSecret(token))
		// Chabi answers for every application of the tenant, so Active alone is not enough.
		if err == nil && (!live.Active || live.ClientID != clientID) {
			err = &chabi.Error{Status: 401, Code: chabi.CodeInvalidToken, Message: "the token is not active for this application"}
		}
		if err != nil {
			return 0, nil, err
		}
		return 200, object{"sub": live.Subject, "email": live.Email, "roles": live.Roles, "permissions": live.Permissions}, nil
	}))

	var mu sync.Mutex
	notes := []object{{"text": "Welcome to Chabi", "author": "system"}}
	add := func(more ...object) []object {
		mu.Lock()
		defer mu.Unlock()
		notes = append(notes, more...)
		return slices.Clone(notes)
	}
	mux.Handle("GET /notes", v.Middleware(v.RequirePermissions("notes:read")(handle(func(context.Context, *http.Request, input) (int, any, error) {
		return 200, object{"notes": add()}, nil
	}))))
	mux.Handle("POST /notes", v.Middleware(v.RequirePermissions("notes:write")(handle(func(ctx context.Context, _ *http.Request, in input) (int, any, error) {
		c, _ := chabi.ClaimsFrom(ctx)
		note := object{"text": in.Text, "author": c.Email}
		add(note)
		return 201, note, nil
	}, "text"))))
	mux.Handle("GET /reports", v.Middleware(v.RequireAnyRole("editor")(handle(func(context.Context, *http.Request, input) (int, any, error) {
		return 200, object{"total_notes": len(add())}, nil
	}))))
	return mux
}

// raw answers with the tokens as Chabi sent them. The caller of this API is who they are for.
func raw(tokens *chabi.Tokens, err error) (int, any, error) {
	if err != nil {
		return 0, nil, err
	}
	return 200, json.RawMessage(tokens.Raw.Reveal()), nil
}

// handle reads the body of a POST, which has to have the required members, and says for whom
// the calls to Chabi are made. Behind a proxy of your own, take the address that it reports.
func handle(do func(context.Context, *http.Request, input) (int, any, error), required ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in input
		if r.Method == "POST" && json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in) != nil {
			chabi.WriteError(w, &chabi.Error{Status: 400, Code: chabi.CodeInvalidJSON, Message: "the body must be a JSON object"})
			return
		}
		values := object{"email": in.Email, "password": in.Password.Reveal(), "refresh_token": in.RefreshToken.Reveal(), "text": in.Text}
		if i := slices.IndexFunc(required, func(name string) bool { return values[name] == "" }); i >= 0 {
			chabi.WriteError(w, &chabi.Error{Status: 400, Code: chabi.CodeValidationFailed, Message: required[i] + " is required"})
			return
		}
		from, _ := netip.ParseAddrPort(r.RemoteAddr)
		ctx := chabi.WithForwarded(r.Context(), chabi.Forwarded{IP: from.Addr().WithZone(""), UserAgent: r.UserAgent()})
		status, body, err := do(ctx, r, in)
		if err != nil {
			chabi.WriteError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(body) // net/http sends no body with a 204
	})
}
