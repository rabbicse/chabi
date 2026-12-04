package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// PageRequest asks for one page of a newest-first list. Limit 0 means no
// limit. Cursor, the NextCursor of an earlier page of the same list, continues
// from where that page ended; it cannot be combined with an Offset.
type PageRequest struct {
	Limit  int
	Offset int
	Cursor string
}

// PageInfo describes a page: the number of matches across all pages, and the
// cursor of the next page, empty when this is the last one.
type PageInfo struct {
	Total      int
	NextCursor string
}

const maxCursorLen = 512

// cursorBody is what a cursor holds. It is not secret and not signed: it only
// positions a list the caller may already read, and the list's own query
// still decides what is in it. The scope tag stops a cursor from one list (or
// one set of filters) from being used on another.
type cursorBody struct {
	V     int    `json:"v"`
	Scope string `json:"s"`
	At    int64  `json:"t"` // created_at, Unix nanoseconds
	ID    string `json:"i"`
}

// listScope names a list and its filters for the cursor's scope tag. The
// parts are JSON-encoded, so no filter value can run into the next one.
func listScope(parts ...string) string {
	raw, _ := json.Marshal(parts)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func encodeCursor(scope string, c store.Cursor) string {
	raw, _ := json.Marshal(cursorBody{V: 1, Scope: scope, At: c.CreatedAt.UnixNano(), ID: c.ID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(scope, s string) (*store.Cursor, error) {
	bad := domain.Invalid("cursor", "is not a cursor for this list")
	if len(s) > maxCursorLen {
		return nil, bad
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, bad
	}
	var b cursorBody
	if json.Unmarshal(raw, &b) != nil || b.V != 1 || b.Scope != scope || b.ID == "" {
		return nil, bad
	}
	return &store.Cursor{CreatedAt: time.Unix(0, b.At).UTC(), ID: b.ID}, nil
}

// listPage reads one page through list, asking for one extra item to learn
// whether another page follows.
func listPage[T any](req PageRequest, scope string, key func(T) store.Cursor,
	list func(store.Page) ([]T, int, error)) ([]T, PageInfo, error) {
	p := store.Page{Limit: req.Limit, Offset: req.Offset}
	if req.Cursor != "" {
		if req.Offset != 0 {
			return nil, PageInfo{}, domain.Invalid("cursor", "cannot be combined with offset")
		}
		at, err := decodeCursor(scope, req.Cursor)
		if err != nil {
			return nil, PageInfo{}, err
		}
		p.After = at
	}
	if p.Limit > 0 {
		p.Limit++
	}
	items, total, err := list(p)
	if err != nil {
		return nil, PageInfo{}, err
	}
	info := PageInfo{Total: total}
	if req.Limit > 0 && len(items) > req.Limit {
		items = items[:req.Limit]
		info.NextCursor = encodeCursor(scope, key(items[len(items)-1]))
	}
	return items, info, nil
}
