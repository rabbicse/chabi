// Command signin is an example sign-in app for Chabi's single sign-on: a
// server with its own pages that keeps each browser's sso_token, encrypted,
// and calls POST /api/v1/sso/authorize and /api/v1/sso/logout.
//
// Not ready: single sign-on is still being built and has not been
// independently reviewed.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	cfg := config{
		Addr:         os.Getenv("SIGNIN_ADDR"),
		ChabiURL:     os.Getenv("CHABI_URL"),
		ClientID:     os.Getenv("SIGNIN_CLIENT_ID"),
		ClientSecret: os.Getenv("SIGNIN_CLIENT_SECRET"),
		TokenKey:     os.Getenv("SIGNIN_TOKEN_KEY"),
		Cookie:       os.Getenv("SIGNIN_COOKIE"),
		TLSCert:      os.Getenv("TLS_CERT"),
		TLSKey:       os.Getenv("TLS_KEY"),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, log.New(os.Stderr, "signin ", log.LstdFlags)); err != nil {
		fmt.Fprintln(os.Stderr, "signin:", err)
		os.Exit(1)
	}
}
