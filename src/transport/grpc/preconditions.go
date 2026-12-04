package grpcapi

import (
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// condition is the if_match, if_none_match and idempotency_key fields of a
// request; nil means the field was not set.
type condition struct {
	IfMatch, IfNoneMatch, IdempotencyKey *string
}

// apply puts the fields into m. A field that was set but is empty is refused
// here, because the service reads "" as absent and an empty condition must
// never mean "no condition". The returned flag is set by the service when a
// create answers a replay.
func (c condition) apply(m *service.Meta) (*bool, error) {
	for _, a := range []struct {
		v     *string
		field string
		dst   *string
	}{{c.IfMatch, "if_match", &m.IfMatch}, {c.IfNoneMatch, "if_none_match", &m.IfNoneMatch}, {c.IdempotencyKey, "idempotency_key", &m.IdempotencyKey}} {
		if a.v == nil {
			continue
		}
		if strings.TrimSpace(*a.v) == "" {
			return nil, domain.Invalid(a.field, "must not be empty")
		}
		*a.dst = *a.v
	}
	replayed := false
	m.Replayed = &replayed
	return &replayed, nil
}

// ifMatch is the condition of an update.
func ifMatch(v *string) condition { return condition{IfMatch: v} }

// idempotent is the condition of a create.
func idempotent(v *string) condition { return condition{IdempotencyKey: v} }
