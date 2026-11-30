package ratelimit

import (
	"context"
	"sync/atomic"
	"time"
)

// Taker is a token bucket that several instances share, such as one in Redis.
// It must return quickly, because a request is waiting.
type Taker interface {
	Take(ctx context.Context, key string, perSecond float64, burst int) (ok bool, wait time.Duration, err error)
}

// Shared limits each key across all instances. A request must pass this
// instance's own limit first, then the shared one. If the shared one cannot
// answer, the local result stands, so an outage never switches the limit off.
// The local limit also keeps a flood from reaching the shared server.
type Shared struct {
	local     *Limiter
	remote    Taker
	key       func(string) string
	localOnly atomic.Int64
}

// NewShared uses the rate and burst of local. key turns a limiter key into the
// name sent to the shared server.
func NewShared(local *Limiter, remote Taker, key func(string) string) *Shared {
	return &Shared{local: local, remote: remote, key: key}
}

// Allow reports whether the key may proceed and, if not, how long to wait.
func (s *Shared) Allow(key string) (bool, time.Duration) {
	if s.local.rate <= 0 {
		return true, 0
	}
	if ok, wait := s.local.Allow(key); !ok {
		return false, wait
	}
	ok, wait, err := s.remote.Take(context.Background(), s.key(key), s.local.rate, int(s.local.burst))
	if err != nil {
		s.localOnly.Add(1)
		return true, 0
	}
	return ok, wait
}

// LocalOnly is how many requests were allowed by the local limit alone,
// because the shared one could not answer.
func (s *Shared) LocalOnly() int64 { return s.localOnly.Load() }
