// Package rediscache lets Chabi share its cache and rate limits through Redis.
//
// It is a module of its own so that the Redis client stays out of Chabi's
// dependency-free core. A binary links it by passing Extension to server.Main:
//
//	server.Main(os.Args[1:], version, os.Stdout, os.Stderr, rediscache.Extension())
//
// It needs one address that always reaches the primary, such as a single
// server or a managed service. Redis Cluster and Sentinel are not supported.
package rediscache

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"

	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/server"
)

// Extension adds Redis support. It is used only if CHABI_REDIS_URL is set.
func Extension() server.Extension {
	return server.Extension{Name: "redis", Cache: Open}
}

// The scripts make each step atomic. A fence that starts with "w:" means a
// write is in progress, or its place in the order of writes is unknown.
//
// beginWrite and endWrite must delete first. A full Redis refuses a script
// whose first change adds data, but it always allows a delete, and after that
// the rest of the script.
var (
	fill = redis.NewScript(`
if (redis.call('GET', KEYS[2]) or '') == ARGV[1] and string.sub(ARGV[1], 1, 2) ~= 'w:' then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
end
return 1`)

	beginWrite = redis.NewScript(`
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], 'w:' .. ARGV[1], 'PX', ARGV[2])
return 1`)

	endWrite = redis.NewScript(`
redis.call('DEL', KEYS[1])
if redis.call('GET', KEYS[2]) ~= 'w:' .. ARGV[1] then
  redis.call('SET', KEYS[2], 'w:overlap:' .. ARGV[1], 'PX', ARGV[4])
  return 0
end
redis.call('SET', KEYS[2], 'd:' .. ARGV[1], 'PX', ARGV[4])
if ARGV[2] ~= '' then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
end
return 1`)

	// Times are in milliseconds and come from Redis, so instances whose
	// clocks differ still share one budget. Returns the wait, or 0 if allowed.
	take = redis.NewScript(`
local rate, burst = tonumber(ARGV[1]) / 1000, tonumber(ARGV[2])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens, at = tonumber(b[1]) or burst, tonumber(b[2]) or now
tokens = math.min(burst, tokens + math.max(0, now - at) * rate)
local wait = 0
if tokens >= 1 then
  tokens = tokens - 1
else
  wait = math.ceil((1 - tokens) / rate)
end
redis.call('HSET', KEYS[1], 'tokens', string.format('%.6f', tokens), 'at', string.format('%.0f', now))
redis.call('PEXPIRE', KEYS[1], math.ceil(burst / rate) + 1000)
return wait`)
)

type backend struct{ c *redis.Client }

// Open returns a backend for a redis:// or rediss:// (TLS) URL. It does not
// connect yet, so Chabi can start while Redis is down.
func Open(url string) (cache.Backend, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		// The parser's errors can contain the URL, and so the password.
		return nil, errors.New("CHABI_REDIS_URL is not a valid Redis URL")
	}
	// cache.Guard decides how long to wait and when to try again. These are
	// set after parsing so that the URL cannot change them.
	opt.ContextTimeoutEnabled = true
	opt.MaxRetries = -1
	opt.DialTimeout = 2 * time.Second // connecting continues after a call gives up
	opt.DialerRetries = 1
	opt.ReadTimeout = cache.CallTimeout
	opt.WriteTimeout = cache.CallTimeout
	opt.PoolTimeout = cache.CallTimeout
	opt.DisableIdentity = true // no CLIENT SETINFO, so the user needs fewer permissions
	opt.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	return &backend{redis.NewClient(opt)}, nil
}

func init() { redis.SetLogger(quiet{}) }

// quiet drops the client's own log lines. They are not structured, and
// cache.Guard already logs when Redis fails and recovers.
type quiet struct{}

func (quiet) Printf(context.Context, string, ...any) {}

func keys(key string) []string { return []string{"{" + key + "}:value", "{" + key + "}:fence"} }

func ms(d time.Duration) int64 { return max(1, d.Milliseconds()) }

func (b *backend) Ping(ctx context.Context) error { return b.c.Ping(ctx).Err() }
func (b *backend) Close() error                   { return b.c.Close() }

func (b *backend) Read(ctx context.Context, key string) ([]byte, string, error) {
	got, err := b.c.MGet(ctx, keys(key)...).Result()
	if err != nil {
		return nil, "", err
	}
	fence, _ := got[1].(string)
	if v, ok := got[0].(string); ok {
		return []byte(v), fence, nil
	}
	return nil, fence, nil
}

func (b *backend) Fill(ctx context.Context, key, fence string, value []byte, ttl time.Duration) error {
	return fill.Run(ctx, b.c, keys(key), fence, value, ms(ttl)).Err()
}

func (b *backend) BeginWrite(ctx context.Context, key, token string, hold time.Duration) error {
	return beginWrite.Run(ctx, b.c, keys(key), token, ms(hold)).Err()
}

func (b *backend) EndWrite(ctx context.Context, key, token string, value []byte, ttl, hold time.Duration) error {
	return endWrite.Run(ctx, b.c, keys(key), token, value, ms(ttl), ms(hold)).Err()
}

func (b *backend) Take(ctx context.Context, key string, perSecond float64, burst int) (bool, time.Duration, error) {
	wait, err := take.Run(ctx, b.c, []string{"{" + key + "}:bucket"}, strconv.FormatFloat(perSecond, 'f', -1, 64), burst).Int64()
	if err != nil {
		return false, 0, err
	}
	return wait == 0, time.Duration(wait) * time.Millisecond, nil
}
