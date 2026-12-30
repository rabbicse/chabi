package chabi

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

// repeatCase is a secret of a request, and what an answer says.
type repeatCase struct{ Name, As, Secret, Text string }

func (c repeatCase) request(t *testing.T) request {
	t.Helper()
	switch c.As {
	case "bearer":
		return request{method: "GET", path: "/x", authorization: "Bearer " + c.Secret}
	case "basic":
		return request{method: "GET", path: "/x", authorization: "Basic " + c.Secret}
	case "password":
		return request{method: "POST", path: "/x", json: map[string]any{"password": c.Secret}}
	}
	t.Fatalf("%s: a secret cannot be sent as %q", c.Name, c.As)
	return request{}
}

// sharedCases are read by the tests of the Python and the TypeScript SDK too.
func sharedCases(t *testing.T) (cases struct {
	Paths      struct{ Refused, Sent []string }
	IDs        struct{ Refused []string }
	Repeats    []repeatCase
	NoRepeats  []repeatCase `json:"no_repeats"`
	ErrorPaths []struct {
		Name, Bearer, Path string
		Shown              bool
	} `json:"error_paths"`
	Requests []struct {
		Name, Method, Path, Message string
		Body                        json.RawMessage
		MessageShown                bool   `json:"message_shown"`
		RequestID                   string `json:"request_id"`
		RequestIDShown              bool   `json:"request_id_shown"`
	}
	Fields struct {
		Malformed []string
		Repeats   []struct {
			Name, Text string
			Fields     json.RawMessage
		}
		Bodies []struct {
			Name, Text string
			Body       json.RawMessage
		}
		RequestIDs []struct {
			Name      string
			Fields    json.RawMessage
			RequestID string `json:"request_id"`
			Shown     bool
		} `json:"request_ids"`
	}
}) {
	t.Helper()
	if err := json.Unmarshal(must(os.ReadFile("../../testdata/cases.json"))(t), &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Paths.Refused) == 0 || len(cases.Paths.Sent) == 0 || len(cases.IDs.Refused) == 0 || len(cases.Repeats) == 0 ||
		len(cases.NoRepeats) == 0 || len(cases.ErrorPaths) == 0 || len(cases.Requests) == 0 || len(cases.Fields.Malformed) == 0 || len(cases.Fields.Repeats) == 0 ||
		len(cases.Fields.Bodies) == 0 || len(cases.Fields.RequestIDs) == 0 {
		t.Fatal("a part of the shared cases is missing")
	}
	return cases
}

func TestSharedPaths(t *testing.T) {
	c := fakechabi.New(t)
	paths := sharedCases(t).Paths
	for _, base := range []string{"", "/id"} {
		tr := mustTransport(t, c.URL+base, httpOptions{})
		before := len(c.Requests())
		for _, path := range paths.Refused {
			if _, err := tr.call(t.Context(), request{method: "GET", path: path}); err == nil || errors.As(err, new(*Error)) {
				t.Errorf("the path %q gave %v", path, err)
			}
		}
		if sent := len(c.Requests()) - before; sent != 0 {
			t.Errorf("%d requests were sent", sent)
		}
		for _, path := range paths.Sent {
			before := len(c.Requests())
			_, err := tr.call(t.Context(), request{method: "GET", path: path})
			if seen := c.Requests(); len(seen) != before+1 {
				t.Errorf("the path %q was not sent: %v", path, err)
			} else if got := seen[before].URI; got != base+path {
				t.Errorf("the path %q was sent as %q", path, got)
			}
		}
	}
}

// The rule for IDs refuses each of them itself, and does not leave it to the one for paths.
func TestSharedIDs(t *testing.T) {
	for _, id := range sharedCases(t).IDs.Refused {
		if segment, err := (argument{"the group ID", id}).segment(); err == nil || !strings.Contains(err.Error(), "the group ID") {
			t.Errorf("the ID %q gave %q, %v", id, segment, err)
		}
	}
}

func TestSharedRepeats(t *testing.T) {
	const hidden = "status 400; the message repeats a secret of the request and is not shown"
	cases := sharedCases(t)
	check := func(c repeatCase, want string) {
		t.Helper()
		text := must(json.Marshal(map[string]any{"error": map[string]any{"code": "invalid_input", "message": c.Text}}))(t)
		_, err := mustTransport(t, "https://id.example.com", httpOptions{client: canned(400, nil, string(text))}).call(t.Context(), c.request(t))
		if e := failed(t, err, ErrAPI, "invalid_input"); e.Message != want {
			t.Errorf("%s: got the message %q", c.Name, e.Message)
		}
	}
	for _, c := range cases.Repeats {
		check(c, hidden)
	}
	for _, c := range cases.NoRepeats {
		check(c, c.Text)
	}
}

func TestSharedErrorPaths(t *testing.T) {
	broken := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("no") })}
	for _, c := range sharedCases(t).ErrorPaths {
		_, err := mustTransport(t, "https://id.example.com", httpOptions{client: broken}).
			call(t.Context(), request{method: "GET", path: c.Path, authorization: "Bearer " + c.Bearer})
		path, _, _ := strings.Cut(c.Path, "?")
		if e := failed(t, err, ErrUnavailable, CodeUnavailable); strings.Contains(e.Error(), path) != c.Shown {
			t.Errorf("%s: got %v", c.Name, e)
		}
	}
}

func TestSharedRequests(t *testing.T) {
	for _, c := range sharedCases(t).Requests {
		r := request{method: c.Method, path: c.Path}
		if c.Body != nil {
			r.json = c.Body
		}
		answer := must(json.Marshal(map[string]any{"error": map[string]any{"code": "invalid_input", "message": c.Message}, "meta": map[string]any{"request_id": c.RequestID}}))(t)
		_, err := mustTransport(t, "https://id.example.com", httpOptions{client: canned(400, nil, string(answer))}).call(t.Context(), r)
		message, id := "status 400; the message repeats a secret of the request and is not shown", ""
		if c.MessageShown {
			message = c.Message
		}
		if c.RequestIDShown {
			id = c.RequestID
		}
		if e := failed(t, err, ErrAPI, CodeInvalidInput); e.Message != message || e.RequestID != id {
			t.Errorf("%s: got the message %q and the request ID %q", c.Name, e.Message, e.RequestID)
		}
	}
}
