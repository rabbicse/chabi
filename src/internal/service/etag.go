package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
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
		// The representations are plain structs; this cannot happen.
		panic("service: cannot compute the entity tag: " + err.Error())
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

// expectFor is the updated_at a write must find: the value just read when
// the caller sent If-Match, otherwise zero, which writes unconditionally.
func expectFor(m Meta, read time.Time) time.Time {
	if m.IfMatch == "" {
		return time.Time{}
	}
	return read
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
