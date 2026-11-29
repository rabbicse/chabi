// Command smoke checks a running CHABI from the outside. Exit codes: 0 when
// every check passes, 1 when a check fails, 2 for invalid input.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/rabbicse/chabi/src/tests/smoke"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := runContext(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(args []string, getenv func(string) string, out, errOut io.Writer) int {
	return runContext(context.Background(), args, getenv, out, errOut)
}

func runContext(ctx context.Context, args []string, getenv func(string) string, out, errOut io.Writer) int {
	var o smoke.Options
	fs := flag.NewFlagSet("smoke", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&o.HTTPURL, "url", "", "base URL of the server")
	fs.StringVar(&o.GRPCAddr, "grpc-addr", "", "gRPC host:port")
	fs.StringVar(&o.Version, "version", "", "version the server must report")
	fs.StringVar(&o.Issuer, "issuer", "", "issuer the server must report")
	fs.BoolVar(&o.GraphQL, "graphql", true, "check GraphQL")
	fs.BoolVar(&o.GRPC, "grpc", true, "check gRPC")
	fs.BoolVar(&o.AllowInsecure, "allow-insecure", false, "allow plain HTTP and plain-text gRPC to a remote host")
	fs.BoolVar(&o.Disposable, "disposable", false, "run the journeys against a throwaway server")
	fs.DurationVar(&o.Timeout, "timeout", 60*time.Second, "time limit for the whole run")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(errOut, "invalid input: unexpected arguments")
		return 2
	}
	if o.Disposable {
		fmt.Fprintln(errOut, "invalid input: disposable mode is not available")
		return 2
	}
	o.AdminKey = getenv("CHABI_SMOKE_ADMIN_KEY")
	if err := o.Validate(); err != nil {
		fmt.Fprintln(errOut, "invalid input:", err)
		return 2
	}
	if err := smoke.Run(ctx, o, out); err != nil {
		fmt.Fprintln(errOut, "smoke test failed:", err)
		return 1
	}
	return 0
}
