package social

// SetMaxCachedIssuers changes the bound of the issuer cache until restore is
// called.
func SetMaxCachedIssuers(n int) (restore func()) {
	old := maxCachedIssuers
	maxCachedIssuers = n
	return func() { maxCachedIssuers = old }
}

// CachedIssuers is the number of issuers in the cache.
func (c *Client) CachedIssuers() int {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	return len(c.issuers)
}

// CheckURL is checkURL.
func (c *Client) CheckURL(raw string, max int) bool { return c.checkURL(raw, max) }
