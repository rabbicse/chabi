package service

import (
	"sync"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// Creating a generic provider fetches a document from a URL that a tenant
// administrator chose, and a create that fails stores nothing, so the number
// of providers does not bound how many run. These limits do, on each instance.
const (
	maxTenantDiscoveries = 2
	maxDiscoveries       = 16

	// discoveryRetryAfter is the longest that one fetch takes, in seconds.
	discoveryRetryAfter = "10"
)

// discoverySlots counts the creates that are reading a discovery document. The
// zero value is ready to use.
type discoverySlots struct {
	mu      sync.Mutex
	total   int
	tenants map[string]int // no entry is zero, so it has at most total entries
}

// take reserves a slot for the tenant without waiting. When there is none, it
// returns ErrRateLimited; otherwise the caller must call release once.
func (d *discoverySlots) take(tenantID string) (release func(), err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.total >= maxDiscoveries || d.tenants[tenantID] >= maxTenantDiscoveries {
		e := *domain.ErrRateLimited
		e.Details = map[string]string{"retry_after_seconds": discoveryRetryAfter}
		return nil, &e
	}
	if d.tenants == nil {
		d.tenants = map[string]int{}
	}
	d.total++
	d.tenants[tenantID]++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.total--
		if d.tenants[tenantID]--; d.tenants[tenantID] == 0 {
			delete(d.tenants, tenantID)
		}
	}, nil
}
