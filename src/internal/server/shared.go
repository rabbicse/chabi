package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/cached"
)

// shared holds the parts that use Redis. Without it, they are the plain store
// and the local limiter.
type shared struct {
	store   store.Store
	lookup  store.Lookup
	limiter access.Limiter
	metrics func(io.Writer) // nil without Redis
	guard   *cache.Guard
	records *cached.Store // nil if nothing is cached
}

func (s *shared) close() {
	if s.records != nil {
		s.records.Stop()
	}
	if s.guard != nil {
		_ = s.guard.Close()
	}
}

// openShared adds the cache and the shared rate limit. Redis may be down:
// Chabi starts without it and uses it once it answers.
func openShared(ctx context.Context, cfg *config.Config, st store.Store, local *ratelimit.Limiter, log *slog.Logger, exts []Extension) (*shared, error) {
	s := &shared{store: st, lookup: st, limiter: local}
	if cfg.RedisURL == "" {
		return s, nil
	}
	var open func(string) (cache.Backend, error)
	for _, ext := range exts {
		if ext.Cache != nil {
			open = ext.Cache
		}
	}
	if open == nil {
		return nil, errors.New("CHABI_REDIS_URL is set but this binary was built without Redis support")
	}
	sealer, err := cache.NewSealer(cfg.RedisSecret)
	if err != nil {
		return nil, err
	}
	backend, err := open(cfg.RedisURL)
	if err != nil {
		return nil, err
	}
	s.guard = cache.NewGuard(backend, log)
	if err := s.guard.Ping(ctx); err != nil {
		log.Warn("Redis did not answer; starting without it and trying again as requests arrive", "error", err)
	}

	var records *cached.Store
	if cfg.CacheMode != "off" {
		records = cached.New(st, s.guard, sealer, cached.Options{Mode: cached.Mode(cfg.CacheMode), TTL: cfg.CacheTTL}, log)
		s.store, s.lookup, s.records = records, records.Lookup(), records
	}
	var limits *ratelimit.Shared
	if cfg.RateLimitShared {
		limits = ratelimit.NewShared(local, s.guard, func(id string) string { return sealer.Key("ratelimit", id) })
		s.limiter = limits
	}
	s.metrics = func(w io.Writer) { writeSharedMetrics(w, s.guard, records, limits) }
	log.Info("Redis is configured", "cache", cfg.CacheMode, "cache_ttl", cfg.CacheTTL.String(), "shared_rate_limit", cfg.RateLimitShared)
	return s, nil
}

func writeSharedMetrics(w io.Writer, g *cache.Guard, records *cached.Store, limits *ratelimit.Shared) {
	up := 0
	if g.Available() {
		up = 1
	}
	fmt.Fprintf(w, "# HELP chabi_redis_available Whether Chabi is using Redis (1) or has paused after repeated failures (0).\n# TYPE chabi_redis_available gauge\nchabi_redis_available %d\n", up)
	fmt.Fprintf(w, "# HELP chabi_redis_failures_total Failed calls to Redis.\n# TYPE chabi_redis_failures_total counter\nchabi_redis_failures_total %d\n", g.Failures())
	if records != nil {
		hits, misses := records.Stats()
		fmt.Fprintf(w, "# HELP chabi_cache_lookups_total Cached lookups by result.\n# TYPE chabi_cache_lookups_total counter\n"+
			"chabi_cache_lookups_total{result=\"hit\"} %d\nchabi_cache_lookups_total{result=\"miss\"} %d\n", hits, misses)
	}
	if limits != nil {
		fmt.Fprintf(w, "# HELP chabi_rate_limit_local_total Requests allowed by this instance's own limit alone, because Redis did not answer.\n"+
			"# TYPE chabi_rate_limit_local_total counter\nchabi_rate_limit_local_total %d\n", limits.LocalOnly())
	}
}
