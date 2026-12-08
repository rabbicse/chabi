// Command webapp is an example web app for Chabi's single sign-on, run twice
// as App A and App B. It is a confidential OAuth client: it sends the browser
// to the sign-in app's /authorize, exchanges the code with Chabi from this
// server, checks the ID token and access token, and keeps every token on the
// server. The browser only gets a random session ID in a cookie.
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
		Name:         os.Getenv("APP_NAME"),
		Addr:         os.Getenv("APP_ADDR"),
		Origin:       os.Getenv("APP_ORIGIN"),
		ClientID:     os.Getenv("APP_CLIENT_ID"),
		ClientSecret: os.Getenv("APP_CLIENT_SECRET"),
		Cookie:       os.Getenv("APP_COOKIE"),
		SigninURL:    os.Getenv("SIGNIN_URL"),
		ChabiURL:     os.Getenv("CHABI_URL"),
		Issuer:       os.Getenv("CHABI_ISSUER"),
		OtherAppURL:  os.Getenv("OTHER_APP_URL"),
		TLSCert:      os.Getenv("TLS_CERT"),
		TLSKey:       os.Getenv("TLS_KEY"),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, log.New(os.Stderr, "webapp ", log.LstdFlags)); err != nil {
		fmt.Fprintln(os.Stderr, "webapp:", err)
		os.Exit(1)
	}
}
