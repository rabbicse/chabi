package social

import (
	"context"
	"time"
)

// SetMaxCachedIssuers changes the bound of the issuer cache until restore is
// called.
func SetMaxCachedIssuers(n int) (restore func()) {
	old := maxCachedIssuers
	maxCachedIssuers = n
	return func() { maxCachedIssuers = old }
}

// SetExchangeTimeout changes the time one exchange may take until restore is
// called.
func SetExchangeTimeout(d time.Duration) (restore func()) {
	old := exchangeTimeout
	exchangeTimeout = d
	return func() { exchangeTimeout = old }
}

// CachedIssuers is the number of issuers in the cache.
func (c *Client) CachedIssuers() int {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	return len(c.issuers)
}

// CachedAuthMethods is what is kept of the cached document's authentication
// methods.
func (c *Client) CachedAuthMethods(issuer string) []string {
	c.issuersMu.Lock()
	e := c.issuers[issuer]
	c.issuersMu.Unlock()
	if e == nil {
		return nil
	}
	e.mu.lock(context.Background())
	defer e.mu.unlock()
	return e.doc.AuthMethods
}

// CheckURL is checkURL.
func (c *Client) CheckURL(raw string, max int) bool { return c.checkURL(raw, max) }

// RefetchTwice takes the keys of issuer at first, then plays two sign-ins that
// both find a key ID missing from them at later. It reports whether each was
// given keys.
func (c *Client) RefetchTwice(ctx context.Context, issuer string, first, later time.Time) (bool, bool, error) {
	e := c.entry(issuer, first)
	defer c.release(e)
	if _, f := c.discoverEntry(ctx, e, issuer, first); f != nil {
		return false, false, f
	}
	_, gen, f := c.issuerKeys(ctx, e, first)
	if f != nil {
		return false, false, f
	}
	a := c.refetchIssuerKeys(ctx, e, later, gen)
	b := c.refetchIssuerKeys(ctx, e, later, gen)
	return a != nil, b != nil, nil
}
