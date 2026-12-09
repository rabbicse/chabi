// The backend of the vite-go full-stack example: a backend-for-frontend (BFF)
// for the React + Vite app it serves, and a small notes resource server.
//
// The browser talks only to this origin. It holds one sealed, httpOnly
// session cookie; the access and refresh tokens and the application's client
// secret never leave this process. Mobile apps call /api with their own
// access token. Chabi is reached over REST, GraphQL or gRPC
// (CHABI_TRANSPORT) through the chabi.Client interface.
//
// examples/fullstack/CONTRACT.md is the specification; section numbers in
// the comments refer to it.
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"example.com/chabi-fullstack-vite-go/chabi"
)

func main() {
	// Settings come from the environment, or from .env in the working
	// directory (configure.sh writes it; .env.example lists them). The
	// environment wins.
	if err := loadDotEnv(".env"); err != nil {
		log.Fatalf("reading .env: %v", err)
	}
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("configuration: %v\n(run ./configure.sh, or copy .env.example to .env and fill it in)", err)
	}
	client, err := newClient(cfg)
	if err != nil {
		log.Fatal(err)
	}
	a, err := newApp(cfg, client, newNoteStore(time.Now), time.Now)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           a.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	log.Printf("vite-go backend on http://%s for %s, Chabi over %s (%s)", cfg.ListenAddr, cfg.AppOrigin, client.Name(), cfg)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// newClient picks the Chabi client for CHABI_TRANSPORT.
func newClient(cfg Config) (chabi.Client, error) {
	switch cfg.Transport {
	case "rest":
		return chabi.NewREST(cfg.ChabiURL, cfg.ClientID, cfg.ClientSecret), nil
	default:
		return nil, fmt.Errorf("CHABI_TRANSPORT %s is not built into this backend yet; use rest", cfg.Transport)
	}
}
