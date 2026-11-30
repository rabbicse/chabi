// Package cache defines what Chabi needs from a shared server such as Redis,
// and protects Chabi from it. Nothing here is a source of truth: everything
// can be lost at any moment, and Chabi must keep working correctly.
//
// The package has no third-party code. Clients live in modules of their own.
package cache

import (
	"context"
	"errors"
	"time"
)

// ErrUnavailable means the backend was not called because it has been failing.
var ErrUnavailable = errors.New("cache: backend unavailable")

// Backend is a shared server. Each method except Ping must be atomic.
//
// Every key has a fence, which changes whenever the key is written. It stops
// a slow reader from storing a record that has been changed since it was
// loaded. These are the rules, which cachetest checks:
//
//	reader: Read -> miss and fence -> load from the database -> Fill
//	writer: BeginWrite -> write to the database -> EndWrite
type Backend interface {
	Ping(ctx context.Context) error
	Close() error

	// Read returns the value, nil if there is none, and the current fence.
	Read(ctx context.Context, key string) (value []byte, fence string, err error)
	// Fill stores a value if the fence is still the one Read returned and no
	// write is in progress. Otherwise it does nothing.
	Fill(ctx context.Context, key, fence string, value []byte, ttl time.Duration) error

	// BeginWrite deletes the value and refuses fills until the write ends or
	// hold passes. token must be unique to the write.
	BeginWrite(ctx context.Context, key, token string, hold time.Duration) error
	// EndWrite ends a write. If no other write to the key has begun or ended
	// since BeginWrite, it stores the value (nil stores nothing) and allows
	// fills again. Otherwise the order in the database is unknown, so it
	// deletes the value and refuses fills for hold.
	EndWrite(ctx context.Context, key, token string, value []byte, ttl, hold time.Duration) error

	// Take takes one token from the key's bucket, which holds up to burst
	// tokens and gains perSecond of them each second. If there is none, it
	// returns how long to wait for one.
	Take(ctx context.Context, key string, perSecond float64, burst int) (ok bool, wait time.Duration, err error)
}
