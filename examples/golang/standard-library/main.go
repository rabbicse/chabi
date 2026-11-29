// A notes API protected by Chabi, using only the Go standard library and
// Chabi's guard package.
//
// The application plays two roles:
//
//   - Backend for a frontend: /register, /login, /refresh and /logout forward
//     to Chabi with the application's client secret attached.
//   - Resource server: /me, /notes and /reports verify the access token
//     locally against Chabi's JWKS and check permissions and roles.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/rabbicse/chabi/src/guard"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func main() {
	chabiURL := env("CHABI_URL", "http://localhost:8080")
	clientID, clientSecret := os.Getenv("CHABI_CLIENT_ID"), os.Getenv("CHABI_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		log.Fatal("CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required (run examples/setup.sh)")
	}
	chabi := newChabiClient(chabiURL, clientID, clientSecret)

	// The guard verifies signature, expiry, issuer and audience. Audience is
	// our own client_id: tokens issued to other applications are refused.
	g, err := guard.New(guard.Config{
		Issuer:   env("CHABI_ISSUER", chabiURL),
		Audience: clientID,
		JWKSURL:  chabiURL + "/.well-known/jwks.json",
	})
	if err != nil {
		log.Fatal(err)
	}

	// forward relays a JSON request to Chabi and unwraps the envelope.
	forward := func(path string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
				guard.Deny(w, http.StatusBadRequest, "invalid_json", "request body must be JSON")
				return
			}
			status, res, err := chabi.post(r.Context(), path, body)
			if err != nil {
				log.Print(err)
				guard.Deny(w, http.StatusBadGateway, "identity_unavailable", "the identity service is unavailable")
				return
			}
			switch {
			case status >= 400:
				writeJSON(w, status, map[string]json.RawMessage{"error": res.Error})
			case len(res.Data) == 0:
				w.WriteHeader(status)
			default:
				writeJSON(w, status, res.Data)
			}
		}
	}

	var (
		mu    sync.Mutex
		notes = []map[string]string{{"text": "Welcome to Chabi", "author": "system"}}
	)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /public", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "anyone can read this"})
	})

	mux.HandleFunc("POST /register", forward("/api/v1/auth/register"))
	mux.HandleFunc("POST /login", forward("/api/v1/auth/login"))
	mux.HandleFunc("POST /refresh", forward("/api/v1/auth/refresh"))
	mux.HandleFunc("POST /logout", forward("/api/v1/auth/logout"))

	// Authentication only: any valid token.
	mux.Handle("GET /me", g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := guard.ClaimsFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"sub": c.Subject, "email": c.Email, "roles": c.Roles, "permissions": c.Permissions})
	})))

	// Remote introspection: one network call per request, but it sees
	// logouts and role changes immediately.
	mux.HandleFunc("GET /me/live", func(w http.ResponseWriter, r *http.Request) {
		token, ok := guard.BearerToken(r.Header.Get("Authorization"))
		if !ok {
			guard.Deny(w, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
			return
		}
		in, err := chabi.introspect(r.Context(), token)
		if err != nil {
			log.Print(err)
			guard.Deny(w, http.StatusBadGateway, "identity_unavailable", "the identity service is unavailable")
			return
		}
		if !in.Active {
			guard.Deny(w, http.StatusUnauthorized, "invalid_token", "the access token is no longer active")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sub": in.Subject, "email": in.Email, "roles": in.Roles, "permissions": in.Permissions})
	})

	// Permission-based authorization.
	mux.Handle("GET /notes", g.Middleware(guard.RequirePermission("notes:read")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
	}))))
	mux.Handle("POST /notes", g.Middleware(guard.RequirePermission("notes:write")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil || in.Text == "" {
			guard.Deny(w, http.StatusBadRequest, "validation_failed", "text is required")
			return
		}
		c, _ := guard.ClaimsFromContext(r.Context())
		note := map[string]string{"text": in.Text, "author": c.Email}
		mu.Lock()
		notes = append(notes, note)
		mu.Unlock()
		writeJSON(w, http.StatusCreated, note)
	}))))

	// Role-based authorization.
	mux.Handle("GET /reports", g.Middleware(guard.RequireRole("editor")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]int{"total_notes": len(notes)})
	}))))

	addr := ":" + env("PORT", "9001")
	log.Printf("notes API listening on %s (Chabi at %s)", addr, chabiURL)
	log.Fatal(http.ListenAndServe(addr, mux))
}
