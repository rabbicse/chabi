package graphqlapi

import (
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// condition is the ifMatch, ifNoneMatch and idempotencyKey arguments of a
// field; nil means the argument was null or omitted.
type condition struct {
	IfMatch, IfNoneMatch, IdempotencyKey *string
}

// apply puts the arguments into m. An argument that was sent but is empty is
// refused here, because the service reads "" as absent and an empty
// condition must never mean "no condition". The returned flag is set by the
// service when a create answers a replay.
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
