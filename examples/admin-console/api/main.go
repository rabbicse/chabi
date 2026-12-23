// The backend of the admin console example: a backend-for-frontend (BFF)
// through which a tenant administrator (a user holding chabi:admin) manages
// their tenant from the browser. An example, not a released product.
//
// The browser talks only to this origin. It holds one sealed, httpOnly
// session cookie; the access and refresh tokens, the tenant and the console
// application's client secret never leave this process. The backend calls
// only Chabi's sign-in endpoints and an explicit allow-list of management
// API methods and paths under the signed-in tenant (manage.go); Chabi
// decides every call.
//
// The session machinery is copied from examples/fullstack/vite-go/api, whose
// specification is examples/fullstack/CONTRACT.md; section numbers in the
// comments refer to it.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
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
	client := chabi.NewREST(cfg.ChabiURL, cfg.ClientID, cfg.ClientSecret)
	a, err := newApp(cfg, client, time.Now)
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

	log.Printf("admin console backend on http://%s for %s (%s)", cfg.ListenAddr, cfg.AppOrigin, cfg)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-stopped
}
