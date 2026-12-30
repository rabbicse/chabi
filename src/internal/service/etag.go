package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// errPreconditionFailed answers a write whose If-Match names no current tag.
// It has the code of store.ErrStale, which answers the same thing when the
// record changes between the check and the write.
var errPreconditionFailed = domain.E(domain.KindPreconditionFailed, "precondition_failed",
	"the resource does not match the given entity tag")

// ETag is the strong entity tag of v, the representation the API returns:
// the first 22 characters of the unpadded base64url SHA-256 of its JSON, in
// double quotes.
func ETag(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// The representations are plain structs that always marshal, but for the
		// values of user fields, which are JSON from the store: a damaged one
		// ends up here. There is no right tag then. Every transport answers a
		// panic with internal_error, and no tag. They log the panic, so it has
		// none of err, which quotes the value.
		panic("service: cannot compute the entity tag: a value is not JSON")
	}
	sum := sha256.Sum256(b)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:])[:22] + `"`
}

// ParseETags parses an If-Match or If-None-Match value: "*" (any is true) or
// a comma-separated list of entity tags, each `"…"` or `W/"…"`, returned as
// written. An empty or malformed value is an error.
func ParseETags(h string) (any bool, tags []string, err error) {
	h = strings.TrimSpace(h)
	if h == "*" {
		return true, nil, nil
	}
	bad := errorString("must be * or a comma-separated list of entity tags")
	for part := range strings.SplitSeq(h, ",") {
		tag := strings.Trim(part, " \t")
		if !validETag(tag) {
			return false, nil, bad
		}
		tags = append(tags, tag)
	}
	return false, tags, nil
}

type errorString string

func (e errorString) Error() string { return string(e) }

// validETag reports whether t is an entity-tag: an optional W/ and an
// opaque-tag of etagc characters (0x21, 0x23-0x7E, 0x80-0xFF) in quotes.
func validETag(t string) bool {
	t = strings.TrimPrefix(t, "W/")
	if len(t) < 2 || t[0] != '"' || t[len(t)-1] != '"' {
		return false
	}
	for _, c := range []byte(t[1 : len(t)-1]) {
		if c != 0x21 && (c < 0x23 || c == 0x7F) {
			return false
		}
	}
	return true
}

// checkIfMatch applies an If-Match value to the current representation of an
// existing record: "" passes, "*" passes, otherwise one of the listed tags
// must equal ETag(current) by strong comparison, so weak tags never match.
func checkIfMatch(h string, current any) error {
	if h == "" {
		return nil
	}
	any, tags, err := ParseETags(h)
	if err != nil {
		return domain.Invalid("if_match", err.Error())
	}
	if any {
		return nil
	}
	tag := ETag(current)
	for _, t := range tags {
		if t == tag {
			return nil
		}
	}
	return errPreconditionFailed
}

// comparesTag reports whether checkIfMatch looks at the representation: not for
// "" and "*". A malformed value counts as a tag, for checkIfMatch to refuse.
func comparesTag(h string) bool {
	any, _, _ := ParseETags(h)
	return h != "" && !any
}

// errKeptChanging answers an update without a precondition whose record
// changed under it on every attempt.
var errKeptChanging = domain.E(domain.KindConflict, "conflict",
	"the resource kept changing during the update; try again")

// errPasswordChanged answers a password write whose user got another
// password from another request in between. It has the code of
// errKeptChanging, so clients see the same conflict; it is a separate value
// so callers can tell that the password now on the user is not theirs.
var errPasswordChanged = domain.E(domain.KindConflict, "conflict",
	"the password was changed by another request during the update; try again")

// maxWriteAttempts bounds how often an update without a precondition is
// re-applied to a record that keeps changing.
const maxWriteAttempts = 3

// writeCAS runs attempt, a read-modify-write that writes with expect = the
// updated_at it has just read, so no write ever lands on a version it did
// not see. With a precondition (If-Match or If-None-Match) store.ErrStale is
// final: the caller gets precondition_failed. Without one, attempt runs
// again on a fresh read, validation included, up to maxWriteAttempts times,
// then errKeptChanging. Only the store's own stale signal is retried: the
// service's precondition_failed has the same code but is an answer.
func writeCAS(precondition bool, attempt func() error) error {
	for i := 1; ; i++ {
		err := attempt()
		if precondition || !isStoreStale(err) {
			return err
		}
		if i == maxWriteAttempts {
			return errKeptChanging
		}
	}
}

// isStoreStale reports whether err is, or wraps, store.ErrStale itself.
// errors.Is would not do: domain errors match on their code, and
// errPreconditionFailed has the code of store.ErrStale.
func isStoreStale(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if err == error(store.ErrStale) {
			return true
		}
	}
	return false
}

// passwordCAS runs write, which replaces u's password hash with a
// compare-and-swap on read (u's updated_at), through writeCAS. If u changed
// meanwhile, u is read again and write retried, but only while its password
// hash is still the one first read: a password set by another request in
// between is never overwritten (errPasswordChanged). When u keeps changing
// with its password hash untouched, the result is errKeptChanging.
func (s *Service) passwordCAS(ctx context.Context, u *domain.User, write func(u *domain.User, read time.Time) error) error {
	proven, first := u.PasswordHash, true
	return writeCAS(false, func() error {
		if !first {
			fresh, err := s.store.GetUser(ctx, u.TenantID, u.ID)
			if err != nil {
				return err
			}
			if fresh.PasswordHash != proven {
				return errPasswordChanged
			}
			*u = *fresh
		}
		first = false
		return write(u, u.UpdatedAt)
	})
}

// touch is the next updated_at of a record last updated at prev. It always
// moves forward, even within one millisecond, which keeps the compare-and-swap
// on updated_at sound.
func (s *Service) touch(prev time.Time) time.Time {
	now := s.now()
	if next := prev.UTC().Truncate(time.Millisecond).Add(time.Millisecond); now.Before(next) {
		return next
	}
	return now
}
