package cached

import (
	"context"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

const retryEvery = 500 * time.Millisecond

// uncleared holds the keys whose copies could not be cleared after a change.
// Servers that did not notice the outage may still use those copies.
type uncleared struct {
	mu      sync.Mutex
	keys    map[string]time.Time // each key, and when any old copy has expired
	running bool
	stop    chan struct{}
	stopped sync.Once
}

// Stop ends the retries. Copies that are still not cleared expire by themselves.
func (s *Store) Stop() { s.uncleared.stopped.Do(func() { close(s.uncleared.stop) }) }

// clearLater keeps trying to clear a key until it works or the copy expires.
func (s *Store) clearLater(key string, err error) {
	s.log.Warn("a change was saved, but its cached copy could not be cleared; trying again until the copy expires",
		"expires_within", (s.opt.TTL + writeTimeout).String(), "error", err)
	u := &s.uncleared
	u.mu.Lock()
	defer u.mu.Unlock()
	// The extra time covers a write that timed out but is still being applied.
	u.keys[key] = s.now().Add(s.opt.TTL + writeTimeout)
	if !u.running {
		u.running = true
		go s.clearUntilDone()
	}
}

func (s *Store) clearUntilDone() {
	u := &s.uncleared
	tick := time.NewTicker(retryEvery)
	defer tick.Stop()
	for {
		select {
		case <-u.stop:
			return
		case <-tick.C:
		}
		u.mu.Lock()
		pending := make(map[string]time.Time, len(u.keys))
		for key, until := range u.keys {
			pending[key] = until
		}
		u.mu.Unlock()
		done, down := map[string]time.Time{}, false
		for key, until := range pending {
			if !s.now().Before(until) {
				done[key] = until
			} else if !down { // after one failure, wait for the next round
				// No write began with this token, so this deletes the copy and
				// refuses fills for a while.
				if s.cache.EndWrite(context.Background(), key, security.NewToken(""), nil, s.opt.TTL, hold) == nil {
					done[key] = until
				} else {
					down = true
				}
			}
		}
		u.mu.Lock()
		for key, until := range done {
			if u.keys[key].Equal(until) { // not changed again in the meantime
				delete(u.keys, key)
			}
		}
		if len(u.keys) == 0 {
			u.running = false
			u.mu.Unlock()
			return
		}
		u.mu.Unlock()
	}
}
