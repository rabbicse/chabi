// Generic OpenID Connect providers, which a tenant names by issuer URL. Every
// request for one goes through the guarded client (egress.go), and what is
// fetched is cached per issuer.

package social

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

const (
	discoveryMaxAge = time.Hour
	maxEndpointLen  = 2048
)

// maxCachedIssuers bounds the cache; a variable so that tests can lower it.
var maxCachedIssuers = 256

// discovery is what is read of a provider's discovery document.
type discovery struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
}

// issuerEntry is the cache of one issuer. mu guards everything but used, which
// Client.issuersMu guards.
type issuerEntry struct {
	mu sync.Mutex

	doc        *discovery
	docAt      time.Time // when doc was fetched
	docAttempt time.Time // last fetch, successful or not
	docFail    string    // reason of the last attempt, "" if it succeeded

	keys        jwt.KeyFunc
	keysAt      time.Time
	keysAttempt time.Time
	keysFail    string
	gen         int // counts successful fetches of the keys

	used time.Time
}

// entry returns the cache of issuer, adding it if needed and then dropping the
// one used longest ago when there are too many. The lock is never held during a
// request, so that a slow issuer delays only its own callers.
func (c *Client) entry(issuer string, now time.Time) *issuerEntry {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	e := c.issuers[issuer]
	if e == nil {
		if c.issuers == nil {
			c.issuers = map[string]*issuerEntry{}
		}
		if len(c.issuers) >= maxCachedIssuers {
			var oldest string
			for k, v := range c.issuers {
				if oldest == "" || v.used.Before(c.issuers[oldest].used) {
					oldest = k
				}
			}
			delete(c.issuers, oldest)
		}
		e = &issuerEntry{}
		c.issuers[issuer] = e
	}
	e.used = now
	return e
}

// Discover reads and checks the discovery document of issuer, or uses the
// cached one. A refusal is a *Failure.
func (c *Client) Discover(ctx context.Context, issuer string, now time.Time) error {
	if _, f := c.discover(ctx, issuer, now); f != nil {
		return f
	}
	return nil
}

// discover returns the document of issuer, at most an hour old. A failed fetch
// is not repeated for a minute: the same reason is returned meanwhile.
func (c *Client) discover(ctx context.Context, issuer string, now time.Time) (*discovery, *Failure) {
	if c.CheckIssuer(issuer) != nil {
		return nil, fail("issuer_invalid")
	}
	e := c.entry(issuer, now)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.doc != nil && now.Sub(e.docAt) < discoveryMaxAge {
		return e.doc, nil
	}
	if e.docFail != "" && now.Sub(e.docAttempt) < jwksMinRefetch {
		return nil, fail(e.docFail)
	}
	e.docAttempt = now
	doc, f := c.fetchDiscovery(ctx, issuer)
	if f != nil {
		e.docFail = f.Reason
		return nil, f
	}
	e.doc, e.docAt, e.docFail = doc, now, ""
	return doc, nil
}

func (c *Client) fetchDiscovery(ctx context.Context, issuer string) (*discovery, *Failure) {
	// Shared by every caller, so it must not end with this caller's context
	// (see fetchLocked). The client's own timeout bounds it.
	raw, f := c.doWith(c.guarded, context.WithoutCancel(ctx), "GET", issuer+"/.well-known/openid-configuration", nil,
		map[string]string{"Accept": "application/json"})
	if f != nil {
		return nil, f
	}
	var doc discovery
	if json.Unmarshal(raw, &doc) != nil || doc.Authorization == "" || doc.Token == "" || doc.JWKS == "" {
		return nil, fail("discovery_invalid")
	}
	// Byte for byte: no case folding and no slash added or removed.
	if doc.Issuer != issuer {
		return nil, fail("issuer_mismatch")
	}
	// The provider names these, so they pass the rules of a tenant-named URL
	// before anything uses them.
	for _, u := range []string{doc.Authorization, doc.Token, doc.JWKS} {
		if !c.checkURL(u, maxEndpointLen) {
			return nil, fail("discovery_invalid")
		}
	}
	return &doc, nil
}
