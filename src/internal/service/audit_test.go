package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// An audit event is written even if the request that caused it is over, but a
// database that does not answer cannot hold the request without limit: the
// write has 10 seconds, counted from when it starts.
func TestAuditWriteHasADeadline(t *testing.T) {
	const limit = 10 * time.Second
	st := &contextStore{Store: memory.New(), given: map[string]givenContext{}}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	_, app, _ := w.newTenant("acme")

	cases := []struct {
		name    string
		request func() (context.Context, context.CancelFunc)
	}{
		{"request without a deadline", func() (context.Context, context.CancelFunc) { return ctx, func() {} }},
		{"request cancelled", func() (context.Context, context.CancelFunc) {
			c, cancel := context.WithCancel(ctx)
			cancel()
			return c, cancel
		}},
		{"request past its deadline", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(ctx, time.Now().Add(-time.Second))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rctx, cancel := c.request()
			defer cancel()
			clear(st.given)
			from := time.Now().Add(limit)
			if _, _, err := w.Svc.Login(rctx, app, "nobody@example.com", "not the password", meta); err == nil {
				t.Fatal("a sign-in with a wrong password succeeded")
			}
			to := time.Now().Add(limit)
			g, ok := st.given["AppendAuditEvent"]
			switch {
			case !ok:
				t.Fatal("no audit event was written")
			case g.err != nil:
				t.Fatal("the audit write was cancelled with the request")
			case !g.limited:
				t.Fatal("the audit write has no deadline")
			case g.deadline.Before(from) || g.deadline.After(to):
				t.Fatalf("the audit write was not given %v from when it started", limit)
			}
		})
	}
}
