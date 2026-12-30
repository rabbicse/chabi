package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// stateError is what a PostgreSQL driver's error looks like to the store.
type stateError string

func (e stateError) Error() string    { return "ERROR: fake (SQLSTATE " + string(e) + ")" }
func (e stateError) SQLState() string { return string(e) }

func TestRetryDeadlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		calls int // when fn fails every time
	}{
		{"postgres deadlock", stateError("40P01"), maxAttempts},
		{"wrapped postgres deadlock", fmt.Errorf("exec: %w", stateError("40P01")), maxAttempts},
		{"mysql deadlock", errors.New("Error 1213 (40001): Deadlock found"), maxAttempts},
		{"postgres duplicate key", stateError("23505"), 1},
		{"postgres serialization failure", stateError("40001"), 1},
		{"mysql duplicate key", errors.New("Error 1062 (23000): Duplicate entry '40P01'"), 1},
		{"other", errors.New("connection refused"), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			err := retryDeadlock(context.Background(), func() error { calls++; return c.err })
			if err != c.err || calls != c.calls {
				t.Fatalf("%d calls, %v; want %d and the last error", calls, err, c.calls)
			}
			calls = 0
			err = retryDeadlock(context.Background(), func() error {
				if calls++; calls == 1 {
					return c.err
				}
				return nil
			})
			if retried := c.calls > 1; retried != (err == nil) {
				t.Fatalf("after one failure: %d calls, %v", calls, err)
			}
		})
	}
}
