package chabi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// chabiSays is one error as Chabi reports it, before any transport shapes it.
type chabiSays struct {
	code, message string
	details       map[string]string
	restStatus    int        // the HTTP status Chabi's REST API answers with
	grpcCode      codes.Code // the gRPC status code Chabi's gRPC API answers with
}

// failingTransports returns, per transport, a client whose fake Chabi answers
// every call with the error, in that transport's own shape (CONTRACT.md
// section 8.4).
func failingTransports(t *testing.T, e chabiSays) map[string]Client {
	t.Helper()
	// REST: {"error": {...}, "meta": {...}} with Chabi's HTTP status.
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, _ := json.Marshal(map[string]any{
			"error": map[string]any{"code": e.code, "message": e.message, "details": e.details},
			"meta":  map[string]any{"request_id": "req-1"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.restStatus)
		w.Write(body)
	}))
	t.Cleanup(rest.Close)

	// GraphQL: HTTP 200, the field null, errors[0].extensions.{code,details}.
	gql := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			OperationName string `json:"operationName"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		ext := map[string]any{"code": e.code, "request_id": "req-1"}
		if len(e.details) > 0 {
			ext["details"] = e.details
		}
		body, _ := json.Marshal(map[string]any{
			"errors": []any{map[string]any{"message": e.message, "path": []string{in.OperationName}, "extensions": ext}},
			"data":   nil,
		})
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	t.Cleanup(gql.Close)

	// gRPC: a status with an ErrorInfo detail, domain chabi, the details and
	// the request ID as metadata.
	fail := func(string, any) (any, error) {
		md := map[string]string{"request_id": "req-1"}
		for k, v := range e.details {
			md[k] = v
		}
		st, err := status.New(e.grpcCode, e.message).WithDetails(&errdetails.ErrorInfo{Reason: e.code, Domain: "chabi", Metadata: md})
		if err != nil {
			t.Fatal(err)
		}
		return nil, st.Err()
	}
	g := newGRPCFake(t, fail)

	return map[string]Client{
		"rest":    NewREST(rest.URL, "app-id", "app-secret"),
		"graphql": NewGraphQL(gql.URL, "app-id", "app-secret"),
		"grpc":    g.client,
	}
}

// Review focus 3, error parity: the same Chabi error reaches the backend as
// the same *Error (code, status, message and details) on every transport.
func TestErrorsAreTheSameOnEveryTransport(t *testing.T) {
	login := func(c Client) error {
		_, err := c.Login(context.Background(), "ada@example.com", "pw", ClientMeta{})
		return err
	}
	refresh := func(c Client) error {
		_, err := c.Refresh(context.Background(), "rt", ClientMeta{})
		return err
	}
	cases := []struct {
		name string
		say  chabiSays
		call func(Client) error
		want Error
	}{
		{"invalid_credentials",
			chabiSays{code: "invalid_credentials", message: "the email or password is wrong", restStatus: 401, grpcCode: codes.Unauthenticated},
			login, Error{Status: 401, Code: "invalid_credentials", Message: "the email or password is wrong"}},
		{"mfa_required with its mfa_token",
			chabiSays{code: "mfa_required", message: "a second step is needed",
				details:    map[string]string{"mfa_token": "mfa-tok-1", "expires_in": "300"},
				restStatus: 401, grpcCode: codes.Unauthenticated},
			login, Error{Status: 401, Code: "mfa_required", Message: "a second step is needed",
				Details: map[string]string{"mfa_token": "mfa-tok-1", "expires_in": "300"}}},
		{"refresh_token_reused",
			chabiSays{code: "refresh_token_reused", message: "the refresh token was already used", restStatus: 401, grpcCode: codes.Unauthenticated},
			refresh, Error{Status: 401, Code: "refresh_token_reused", Message: "the refresh token was already used"}},
		{"rate_limited with retry_after_seconds",
			chabiSays{code: "rate_limited", message: "too many requests",
				details:    map[string]string{"retry_after_seconds": "17"},
				restStatus: 429, grpcCode: codes.ResourceExhausted},
			login, Error{Status: 429, Code: "rate_limited", Message: "too many requests",
				Details: map[string]string{"retry_after_seconds": "17"}}},
		{"internal_error is upstream_error without details",
			chabiSays{code: "internal_error", message: "an internal error occurred",
				details: map[string]string{"secret": "s"}, restStatus: 500, grpcCode: codes.Internal},
			login, Error{Status: 502, Code: "upstream_error", Message: "Chabi answered with an error the backend does not know"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clients := failingTransports(t, tc.say)
			for _, name := range []string{"rest", "graphql", "grpc"} {
				err := tc.call(clients[name])
				got := asError(t, err)
				if !reflect.DeepEqual(*got, tc.want) {
					t.Errorf("%s: got %s, want %s", name, show(got), show(&tc.want))
				}
			}
		})
	}
}

func show(e *Error) string {
	return fmt.Sprintf("{%d %s %q %v}", e.Status, e.Code, e.Message, e.Details)
}
