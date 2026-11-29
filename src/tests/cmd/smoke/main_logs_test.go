package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/grpclog"
)

// Markers that the child's server writes to Go's standard logger and to each
// gRPC log level, to stand for server text a library might log.
var logMarkers = []string{"MARKER-STD", "MARKER-GRPC-ERROR", "MARKER-GRPC-WARNING", "MARKER-GRPC-INFO"}

// TestMainSilencesLibraryLogs runs the real main in a child process. While it
// handles the smoke request, the child's server writes a marker to the
// standard logger and to every gRPC log level, and then fails the check. The
// libraries' loggers are process-wide, so only the command can silence them.
func TestMainSilencesLibraryLogs(t *testing.T) {
	// The gRPC logger reads its levels from the environment, so the test sets
	// or removes them explicitly for each case.
	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"default levels", nil},
		{"warning", []string{"GRPC_GO_LOG_SEVERITY_LEVEL=warning"}},
		{"info", []string{"GRPC_GO_LOG_SEVERITY_LEVEL=info", "GRPC_GO_LOG_VERBOSITY_LEVEL=99"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainChild$", "-test.count=1")
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "GRPC_GO_LOG_") && !strings.HasPrefix(kv, "SMOKE_MAIN_CHILD=") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			cmd.Env = append(append(cmd.Env, "SMOKE_MAIN_CHILD=1"), tc.env...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()

			if code := cmd.ProcessState.ExitCode(); code != 1 {
				t.Fatalf("exit code %d (%v), want 1\nstdout: %s\nstderr: %s", code, err, stdout.String(), stderr.String())
			}
			if !strings.Contains(stdout.String(), "HANDLER-RAN") {
				t.Fatalf("the child's server never handled the request, so the test proves nothing\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), "smoke test failed: readyz: status 503") {
				t.Errorf("stderr lacks the command's own failure message:\n%s", stderr.String())
			}
			for _, m := range logMarkers {
				if strings.Contains(stdout.String(), m) || strings.Contains(stderr.String(), m) {
					t.Errorf("%s reached the output\nstdout: %s\nstderr: %s", m, stdout.String(), stderr.String())
				}
			}
		})
	}
}

// TestMainChild is the child of TestMainSilencesLibraryLogs. It does nothing
// otherwise. main ends the process with os.Exit, so nothing deferred runs; a
// watchdog ends a child that hangs.
func TestMainChild(t *testing.T) {
	if os.Getenv("SMOKE_MAIN_CHILD") == "" {
		t.Skip("only runs as the child of TestMainSilencesLibraryLogs")
	}
	time.AfterFunc(30*time.Second, func() { os.Exit(3) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintln(os.Stdout, "HANDLER-RAN")
			log.Print(logMarkers[0])
			grpclog.Error(logMarkers[1])
			grpclog.Warning(logMarkers[2])
			grpclog.Info(logMarkers[3])
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
	}()
	os.Args = []string{"smoke", "-url", "http://" + ln.Addr().String(), "-version", "v1",
		"-issuer", "https://issuer.test", "-grpc=false", "-timeout", "10s"}
	main()
}
