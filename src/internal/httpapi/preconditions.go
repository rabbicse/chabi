package httpapi

import (
	"net/http"
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// The request headers of conditional and idempotent requests.
const (
	hdrIfMatch        = "If-Match"
	hdrIfNoneMatch    = "If-None-Match"
	hdrIdempotencyKey = "Idempotency-Key"
)

// headerUse is the set of those headers a route accepts.
type headerUse uint8

const (
	useIfMatch headerUse = 1 << iota
	useIfNoneMatch
	useIdempotencyKey
)

const tenantPath = "/api/v1/tenants/{tenant_id}"

// conditionalRoutes is the explicit allow-list, keyed by the ServeMux
// pattern: reads of one tagged resource take If-None-Match (a tenant's policy
// carries the tenant's tag), the guarded writes If-Match (setting an identity
// provider also If-None-Match: *), and the admin creates Idempotency-Key. Any
// other route refuses these headers, so that a client never mistakes an
// ignored condition for a checked one.
var conditionalRoutes = map[string]headerUse{
	"GET " + tenantPath:                        useIfNoneMatch,
	"GET " + tenantPath + "/policy":            useIfNoneMatch,
	"GET " + tenantPath + "/applications/{id}": useIfNoneMatch,
	"GET " + tenantPath + "/users/{id}":        useIfNoneMatch,
	"GET " + tenantPath + "/roles/{id}":        useIfNoneMatch,
	"GET " + tenantPath + "/groups/{id}":       useIfNoneMatch,
	"GET " + tenantPath + "/user-fields/{id}":  useIfNoneMatch,
	"GET /api/v1/users/me":                     useIfNoneMatch,

	"PATCH " + tenantPath:                                  useIfMatch,
	"PATCH " + tenantPath + "/policy":                      useIfMatch,
	"PATCH " + tenantPath + "/applications/{id}":           useIfMatch,
	"PATCH " + tenantPath + "/users/{id}":                  useIfMatch,
	"PATCH " + tenantPath + "/roles/{id}":                  useIfMatch,
	"PATCH " + tenantPath + "/groups/{id}":                 useIfMatch,
	"PATCH " + tenantPath + "/user-fields/{id}":            useIfMatch,
	"PUT " + tenantPath + "/roles/{id}/permissions":        useIfMatch,
	"PATCH /api/v1/users/me":                               useIfMatch,
	"PUT " + tenantPath + "/identity-providers/{provider}": useIfMatch | useIfNoneMatch,
	// The read of a webhook answers a tag but takes no If-None-Match: the tag
	// leaves out the delivery counters (service.WebhookETag).
	"PATCH " + tenantPath + "/webhooks/{id}": useIfMatch,
	"PATCH " + serverWebhooks + "/{id}":      useIfMatch,

	"POST /api/v1/tenants":                 useIdempotencyKey,
	"POST " + tenantPath + "/applications": useIdempotencyKey,
	"POST " + tenantPath + "/users":        useIdempotencyKey,
	"POST " + tenantPath + "/permissions":  useIdempotencyKey,
	"POST " + tenantPath + "/roles":        useIdempotencyKey,
	"POST " + tenantPath + "/user-fields":  useIdempotencyKey,
}

var errPreconditionNotSupported = domain.E(domain.KindInvalid, "precondition_not_supported",
	"If-Match and If-None-Match are not supported on this route")

// checkConditionalHeaders refuses If-Match, If-None-Match and
// Idempotency-Key on a route (a ServeMux pattern) that does not take them,
// and refuses them sent empty on a route that does: an empty header never
// means "no condition".
func checkConditionalHeaders(r *http.Request, pattern string) error {
	use := conditionalRoutes[pattern]
	for _, h := range []struct {
		name, field string
		bit         headerUse
	}{{hdrIfMatch, "if_match", useIfMatch}, {hdrIfNoneMatch, "if_none_match", useIfNoneMatch}} {
		if _, sent := r.Header[h.name]; !sent {
			continue
		}
		if use&h.bit == 0 {
			return errPreconditionNotSupported
		}
		if headerList(r, h.name) == "" {
			return domain.Invalid(h.field, "must not be empty")
		}
	}
	if vs, sent := r.Header[hdrIdempotencyKey]; sent {
		if use&useIdempotencyKey == 0 {
			return domain.Invalid("idempotency_key", "not supported on this route")
		}
		if len(vs) != 1 {
			return domain.Invalid("idempotency_key", "must be sent once")
		}
		if strings.TrimSpace(vs[0]) == "" {
			return domain.Invalid("idempotency_key", "must not be empty")
		}
	}
	return nil
}

// headerList is the value of a list header sent on one or more lines, the
// lines joined with ", " (RFC 9110, section 5.3), or "" when absent.
func headerList(r *http.Request, name string) string {
	return strings.TrimSpace(strings.Join(r.Header.Values(name), ", "))
}

// readTagged answers a read of one tagged resource: 304 with the tag and no
// body when If-None-Match matches it (weak comparison; * matches the
// existing resource), otherwise 200 with data and the tag.
func readTagged(w http.ResponseWriter, r *http.Request, data any, tag string) error {
	if inm := headerList(r, hdrIfNoneMatch); inm != "" {
		anyTag, tags, err := service.ParseETags(inm)
		if err != nil {
			return domain.Invalid("if_none_match", err.Error())
		}
		if anyTag || weakMatch(tags, tag) {
			w.Header().Set("ETag", tag)
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	w.Header().Set("ETag", tag)
	respond(w, r, http.StatusOK, data)
	return nil
}

// weakMatch reports whether any of tags equals tag, ignoring W/ prefixes.
func weakMatch(tags []string, tag string) bool {
	tag = strings.TrimPrefix(tag, "W/")
	for _, t := range tags {
		if strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
}

// respondTagged writes data with tag as its ETag.
func respondTagged(w http.ResponseWriter, r *http.Request, status int, data any, tag string) {
	w.Header().Set("ETag", tag)
	respond(w, r, status, data)
}

// replayable makes m report a replayed idempotent create; created then
// answers it.
func replayable(m *service.Meta) *bool {
	replayed := false
	m.Replayed = &replayed
	return &replayed
}

// created answers a create: 201 with data, its tag when it has one ("" for
// none), and Idempotent-Replayed: true when an earlier request with the same
// Idempotency-Key created it.
func created(w http.ResponseWriter, r *http.Request, data any, tag string, replayed *bool) {
	if *replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	if tag != "" {
		w.Header().Set("ETag", tag)
	}
	respond(w, r, http.StatusCreated, data)
}
