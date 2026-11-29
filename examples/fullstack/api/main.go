// The resource server of the full-stack example: a small notes API.
//
// It never sees a password or a refresh token and holds no client secret.
// Every request carries a Keyora access token, forwarded by the Next.js
// server; the guard package verifies it locally against Keyora's JWKS
// (signature, expiry, issuer, audience, token_use) and the handlers check
// permissions and roles from its claims.
//
// Browsers never call this API directly: it is reachable only by the web
// server (bind it to a private network in production), so it sets no CORS
// headers at all.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rabbicse/keyora/src/guard"
)

const maxNoteLength = 500

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	// Settings come from the environment, or from .env in the working directory
	// (copy .env.example; configure.sh writes it). The environment wins.
	if err := loadDotEnv(".env"); err != nil {
		log.Fatalf("reading .env: %v", err)
	}
	keyoraURL := env("KEYORA_URL", "http://localhost:8080")
	clientID := os.Getenv("KEYORA_CLIENT_ID")
	if clientID == "" {
		log.Fatal("KEYORA_CLIENT_ID is required: run examples/fullstack/configure.sh, or copy .env.example to .env and fill it in")
	}
	// Audience is the web application's client_id: a token Keyora issued to
	// any other application is refused, even from the same tenant.
	g, err := guard.New(guard.Config{
		Issuer:   env("KEYORA_ISSUER", keyoraURL),
		Audience: clientID,
		JWKSURL:  keyoraURL + "/.well-known/jwks.json",
	})
	if err != nil {
		log.Fatal(err)
	}

	addr := env("API_ADDR", "127.0.0.1:9020")
	srv := &http.Server{
		Addr:              addr,
		Handler:           securityHeaders(routes(g, newNoteStore())),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	log.Printf("notes API listening on %s (Keyora at %s)", addr, keyoraURL)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func routes(g *guard.Guard, notes *noteStore) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Permission checks: what a role grants, not which role it is.
	mux.Handle("GET /api/notes", g.Middleware(guard.RequirePermission("notes:read")(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"notes": notes.list()})
		}))))

	mux.Handle("POST /api/notes", g.Middleware(guard.RequirePermission("notes:write")(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Text string `json:"text"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&in); err != nil {
				guard.Deny(w, http.StatusBadRequest, "invalid_json", "the body must be a JSON object with a text field")
				return
			}
			text := strings.TrimSpace(in.Text)
			if text == "" || utf8.RuneCountInString(text) > maxNoteLength || strings.ContainsFunc(text, isControl) {
				guard.Deny(w, http.StatusBadRequest, "validation_failed", "text must be 1 to 500 characters without control characters")
				return
			}
			c, _ := guard.ClaimsFromContext(r.Context())
			writeJSON(w, http.StatusCreated, notes.add(text, c.Subject, c.Email))
		}))))

	// Ownership plus a role: authors delete their own notes, editors any note.
	mux.Handle("DELETE /api/notes/{id}", g.Middleware(guard.RequirePermission("notes:write")(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			c, _ := guard.ClaimsFromContext(r.Context())
			n, ok := notes.get(r.PathValue("id"))
			if !ok {
				guard.Deny(w, http.StatusNotFound, "not_found", "no such note")
				return
			}
			if n.AuthorID != c.Subject && !slices.Contains(c.Roles, "editor") {
				guard.Deny(w, http.StatusForbidden, "forbidden", "only the author or an editor can delete this note")
				return
			}
			notes.remove(n.ID)
			w.WriteHeader(http.StatusNoContent)
		}))))

	// Role check: the reports belong to editors.
	mux.Handle("GET /api/reports", g.Middleware(guard.RequireRole("editor")(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, notes.report())
		}))))

	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		guard.Deny(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	return mux
}

func isControl(r rune) bool { return r < 0x20 && r != '\n' || r == 0x7f }

// securityHeaders marks every response as private, uncacheable JSON that must
// not be sniffed as anything else or framed.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
