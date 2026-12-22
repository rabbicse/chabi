// The go-htmx full-stack example: one Go program that renders its pages on
// the server (html/template, with htmx as an optional improvement), is the
// backend-for-frontend (BFF) behind them, and serves a small notes API.
//
// The browser talks only to this origin. It holds one sealed, httpOnly
// session cookie; the access and refresh tokens and the application's client
// secret never leave this process. The page handlers call the same /bff
// handlers a JavaScript front end would, in process. Mobile apps call /api
// with their own access token. Chabi is reached over REST, GraphQL or gRPC
// (CHABI_TRANSPORT) through the chabi.Client interface.
//
// examples/fullstack/CONTRACT.md is the specification; section numbers in
// the comments refer to it.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"example.com/chabi-fullstack-go-htmx/chabi"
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
	// Stop on Ctrl-C or SIGTERM: finish open requests, stop the sweep.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Remembered refreshes hold refresh tokens; drop them once their window
	// has passed even when no further refresh comes in.
	go a.refresh.sweepEvery(ctx, rememberFor)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	log.Printf("go-htmx on http://%s for %s, Chabi over %s (%s)", cfg.ListenAddr, cfg.AppOrigin, client.Name(), cfg)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-stopped
}

// newClient picks the Chabi client for CHABI_TRANSPORT.
func newClient(cfg Config) (chabi.Client, error) {
	switch cfg.Transport {
	case "rest":
		return chabi.NewREST(cfg.ChabiURL, cfg.ClientID, cfg.ClientSecret), nil
	default:
		return nil, fmt.Errorf("CHABI_TRANSPORT %s is not built into this program yet; use rest", cfg.Transport)
	}
}
