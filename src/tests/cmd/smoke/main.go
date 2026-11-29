// Command smoke checks a running CHABI from the outside. Exit codes: 0 when
// every check passes, 1 when a check fails, 2 for invalid input.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"time"

	"google.golang.org/grpc/grpclog"

	"github.com/rabbicse/chabi/src/tests/smoke"
)

func main() {
	silenceLibraryLogs()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := runContext(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// silenceLibraryLogs stops net/http (Go's standard logger) and grpc-go (its
// own logger, whose levels the environment can raise) from writing to the
// terminal. Both can log bytes a server sent, even before a request, and both
// loggers are process-wide, so only the command may change them. It runs
// before anything else, and ignores GRPC_GO_LOG_* by replacing the logger.
func silenceLibraryLogs() {
	log.SetOutput(io.Discard)
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard))
}

func run(args []string, getenv func(string) string, out, errOut io.Writer) int {
	return runContext(context.Background(), args, getenv, out, errOut)
}

func runContext(ctx context.Context, args []string, getenv func(string) string, out, errOut io.Writer) int {
	var o smoke.Options
	fs := flag.NewFlagSet("smoke", flag.ContinueOnError)
	// The parser echoes the rejected argument, which can be a URL or a key,
	// so its own output is dropped and only fixed text is printed.
	fs.SetOutput(io.Discard)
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
		if errors.Is(err, flag.ErrHelp) {
			usage(fs, out)
			return 0
		}
		fmt.Fprintln(errOut, "invalid input: invalid flags (see -h)")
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

// usage prints the flags with their fixed descriptions and defaults.
func usage(fs *flag.FlagSet, out io.Writer) {
	fmt.Fprintln(out, "usage: smoke -url URL -version V -issuer ISSUER [flags]")
	fmt.Fprintln(out, "the admin key, for disposable mode, comes only from CHABI_SMOKE_ADMIN_KEY")
	fs.VisitAll(func(f *flag.Flag) {
		fmt.Fprintf(out, "  -%s (default %q)\n    %s\n", f.Name, f.DefValue, f.Usage)
	})
}
