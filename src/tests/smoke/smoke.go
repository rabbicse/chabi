package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/rabbicse/chabi/src/tests/journey"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// maxBody limits what is read from any one response.
const maxBody = 1 << 20

// Run checks the server and prints "ok <check>" for each check that passes. It
// stops at the first failure. One timeout covers the whole run. Errors name
// only the check and a fixed reason, a status code or a journey step, never
// text from the server or a URL.
//
// In read-only mode it sends no credential and changes nothing. With
// Disposable set, it then runs the journeys against the throwaway server with
// its admin key: REST, then GraphQL and gRPC if they are enabled. They start
// only after every read-only check has passed, and use the same timeout, HTTP
// client and gRPC connection rules.
func Run(ctx context.Context, o Options, out io.Writer) error {
	if err := o.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	client := NewHTTPClient()
	defer client.CloseIdleConnections()
	base := strings.TrimRight(o.HTTPURL, "/")

	checks := []struct {
		name string
		run  func() error
	}{
		{"readyz", func() error { return checkReady(ctx, client, base, o) }},
		{"discovery", func() error { return checkDiscovery(ctx, client, base, o) }},
		{"jwks", func() error { return checkJWKS(ctx, client, base) }},
		{"rest", func() error { return checkREST(ctx, client, base) }},
	}
	if o.GraphQL {
		checks = append(checks, struct {
			name string
			run  func() error
		}{"graphql", func() error { return checkGraphQL(ctx, client, base) }})
	}
	if o.GRPC {
		checks = append(checks, struct {
			name string
			run  func() error
		}{"grpc", func() error { return checkGRPC(ctx, o) }})
	}
	for _, c := range checks {
		if err := c.run(); err != nil {
			return err
		}
		fmt.Fprintln(out, "ok", c.name)
	}
	if !o.Disposable {
		return nil
	}
	target, err := journeyTarget(base, client, o)
	if err != nil {
		return err
	}
	journeys := []struct {
		name string
		run  func(context.Context, journey.Target) error
	}{{"journey:rest", journey.REST}}
	if o.GraphQL {
		journeys = append(journeys, struct {
			name string
			run  func(context.Context, journey.Target) error
		}{"journey:graphql", journey.GraphQL})
	}
	if o.GRPC {
		journeys = append(journeys, struct {
			name string
			run  func(context.Context, journey.Target) error
		}{"journey:grpc", journey.GRPC})
	}
	for _, j := range journeys {
		if err := runJourney(ctx, j.name, j.run, target); err != nil {
			return err
		}
		fmt.Fprintln(out, "ok", j.name)
	}
	return nil
}

// send makes one request and returns the status and the body, or an error that
// names the check.
func send(ctx context.Context, client *http.Client, check, method, url string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("%s: cannot build the request", check)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, failed(ctx, check, "unreachable")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return 0, nil, failed(ctx, check, "the response could not be read")
	}
	if len(data) > maxBody {
		return 0, nil, fmt.Errorf("%s: the response is too large", check)
	}
	return res.StatusCode, data, nil
}

func failed(ctx context.Context, check, reason string) error {
	if ctx.Err() != nil {
		reason = "timed out"
	}
	return fmt.Errorf("%s: %s", check, reason)
}

// getJSON fetches path, requires the wanted status and decodes the JSON body.
func getJSON(ctx context.Context, client *http.Client, check, url string, wantStatus int, dst any) error {
	code, body, err := send(ctx, client, check, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	return decodeStatus(check, code, wantStatus, body, dst)
}

func decodeStatus(check string, code, wantStatus int, body []byte, dst any) error {
	if code != wantStatus {
		return fmt.Errorf("%s: status %d", check, code)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%s: the response is not the expected JSON", check)
	}
	return nil
}

func checkReady(ctx context.Context, client *http.Client, base string, o Options) error {
	var r struct{ Status, Version string }
	if err := getJSON(ctx, client, "readyz", base+"/readyz", http.StatusOK, &r); err != nil {
		return err
	}
	if r.Status != "ok" {
		return errors.New("readyz: the server is not ok")
	}
	if r.Version != o.Version {
		return errors.New("readyz: unexpected version")
	}
	return nil
}

func checkDiscovery(ctx context.Context, client *http.Client, base string, o Options) error {
	var d struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, client, "discovery", base+"/.well-known/openid-configuration", http.StatusOK, &d); err != nil {
		return err
	}
	if d.Issuer != o.Issuer {
		return errors.New("discovery: unexpected issuer")
	}
	if d.JWKSURI != o.Issuer+"/.well-known/jwks.json" {
		return errors.New("discovery: unexpected jwks_uri")
	}
	return nil
}

// checkJWKS fetches from the HTTP URL, never from the jwks_uri the server
// reports: the issuer can differ from where the server is reached.
func checkJWKS(ctx context.Context, client *http.Client, base string) error {
	var set struct {
		Keys []struct{ Kty, Kid, N, E string } `json:"keys"`
	}
	if err := getJSON(ctx, client, "jwks", base+"/.well-known/jwks.json", http.StatusOK, &set); err != nil {
		return err
	}
	for _, k := range set.Keys {
		if k.Kty == "RSA" && k.Kid != "" && k.N != "" && k.E != "" {
			return nil
		}
	}
	return errors.New("jwks: no usable RSA key")
}

// checkREST proves the API is reachable: without credentials, the server
// must refuse with 401 in the error format of docs/api.md, with the error code
// unauthenticated, so that a gateway's own 401 does not pass.
func checkREST(ctx context.Context, client *http.Client, base string) error {
	var e struct {
		Error *struct{ Code, Message string } `json:"error"`
		Data  json.RawMessage                 `json:"data"`
	}
	if err := getJSON(ctx, client, "rest", base+"/api/v1/users/me", http.StatusUnauthorized, &e); err != nil {
		return err
	}
	if e.Error == nil || e.Error.Code == "" || e.Error.Message == "" || e.Data != nil {
		return errors.New("rest: unexpected error format")
	}
	if e.Error.Code != "unauthenticated" {
		return errors.New("rest: unexpected error code")
	}
	return nil
}

func checkGraphQL(ctx context.Context, client *http.Client, base string) error {
	code, body, err := send(ctx, client, "graphql", http.MethodPost, base+"/graphql", []byte(`{"query":"{ __typename }"}`))
	if err != nil {
		return err
	}
	var r struct {
		Data struct {
			Typename string `json:"__typename"`
		} `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := decodeStatus("graphql", code, http.StatusOK, body, &r); err != nil {
		return err
	}
	if len(r.Errors) > 0 {
		return errors.New("graphql: the response has errors")
	}
	if r.Data.Typename != "Query" {
		return errors.New("graphql: unexpected __typename")
	}
	return nil
}

func checkGRPC(ctx context.Context, o Options) error {
	conn, err := DialGRPC(o.GRPCAddr, o.AllowInsecure)
	if err != nil {
		return errors.New("grpc: cannot dial the address")
	}
	defer conn.Close()
	res, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		// Only the code: the status message is server text.
		return fmt.Errorf("grpc: health check failed with code %s", status.Code(err))
	}
	if res.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		return fmt.Errorf("grpc: status %s", res.GetStatus())
	}
	return nil
}

// journeyTarget is what the disposable journeys are given: the same trimmed
// base URL and HTTP client as the read-only checks, and the same gRPC target
// and options as DialGRPC. It carries the admin key.
func journeyTarget(base string, client *http.Client, o Options) (journey.Target, error) {
	t := journey.Target{HTTPURL: base, HTTP: client, AdminKey: o.AdminKey}
	if o.GRPC {
		target, opts, err := grpcTarget(o.GRPCAddr, o.AllowInsecure)
		if err != nil {
			return t, errors.New("grpc: cannot dial the address")
		}
		t.GRPCAddr, t.GRPCDialOptions = target, opts
	}
	return t, nil
}

// runJourney runs one journey and names only the step that failed. It never
// returns, wraps or prints the journey's error: its text can come from the
// server, which can repeat the admin key in an error code or in a malformed
// response.
func runJourney(ctx context.Context, name string, fn func(context.Context, journey.Target) error, t journey.Target) error {
	err := fn(ctx, t)
	if err == nil {
		return nil
	}
	reason := "failed"
	var step *journey.StepError
	if errors.As(err, &step) {
		reason = "failed at: " + step.Step
	}
	return failed(ctx, name, reason)
}
