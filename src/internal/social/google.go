package social

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

const clockSkew = time.Minute

// idTokenClaims are the claims jwt.Verify does not decode. They are read from
// the payload only after the signature has been verified.
type idTokenClaims struct {
	Issuer        string          `json:"iss"`
	IssuedAt      int64           `json:"iat"`
	AuthorizedP   string          `json:"azp"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	HostedDomain  string          `json:"hd"`
	Name          string          `json:"name"`
}

func (c *Client) exchangeGoogle(ctx context.Context, s Settings, code, redirectURI, verifier, nonce string, now time.Time) (*Identity, error) {
	raw, f := c.do(ctx, "POST", c.endpoints.GoogleToken, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {s.ClientID},
		"client_secret": {s.ClientSecret},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}, map[string]string{"Accept": "application/json"})
	if f != nil {
		return nil, f
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &tok) != nil || tok.IDToken == "" {
		return nil, fail("provider_response")
	}
	return c.checkIDToken(ctx, s, tok.IDToken, nonce, now)
}

func (c *Client) checkIDToken(ctx context.Context, s Settings, idToken, nonce string, now time.Time) (*Identity, error) {
	val := jwt.Validation{
		Algorithms: []jwt.Algorithm{jwt.RS256},
		Audience:   s.ClientID,
		Now:        func() time.Time { return now },
		Leeway:     clockSkew,
	}
	claims, f := c.verify(ctx, idToken, val, now)
	if f != nil {
		return nil, f
	}
	// The signature holds, so the payload can be trusted enough to read.
	parts := strings.Split(idToken, ".")
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	var extra idTokenClaims
	if err != nil || json.Unmarshal(payload, &extra) != nil {
		return nil, fail("id_token_malformed")
	}

	if extra.Issuer != "https://accounts.google.com" && extra.Issuer != "accounts.google.com" {
		return nil, fail("id_token_issuer")
	}
	// jwt.Verify checked that client_id is one of the audiences; there must be no other.
	if len(claims.Audience) != 1 || claims.Audience[0] != s.ClientID {
		return nil, fail("id_token_audience")
	}
	if extra.AuthorizedP != "" && extra.AuthorizedP != s.ClientID {
		return nil, fail("id_token_azp")
	}
	// A fresh token: issued at most five minutes ago, and not in the future
	// beyond the clock skew. Without iat there is no way to tell.
	iat := time.Unix(extra.IssuedAt, 0)
	if extra.IssuedAt == 0 || iat.After(now.Add(clockSkew)) || iat.Before(now.Add(-5*time.Minute)) {
		return nil, fail("id_token_iat")
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(extra.Nonce), []byte(nonce)) != 1 {
		return nil, fail("nonce_mismatch")
	}
	if claims.Subject == "" || extra.Email == "" {
		return nil, fail("id_token_claims")
	}
	// Only the JSON boolean true counts; the string "true" does not.
	if strings.TrimSpace(string(extra.EmailVerified)) != "true" {
		return nil, fail("email_unverified")
	}
	if len(s.AllowedDomains) > 0 {
		ok := false
		for _, d := range s.AllowedDomains {
			// Allowed domains are lowercase and Google signs hd: compare exactly.
			if extra.HostedDomain != "" && d == extra.HostedDomain {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fail("domain_not_allowed")
		}
	}
	return &Identity{Subject: claims.Subject, Email: extra.Email, Name: extra.Name, EmailVerified: true}, nil
}

// verify runs jwt.Verify against the cached JWKS. An unknown key ID may mean
// Google rotated its keys, so the set is refetched once (at most once a minute)
// before giving up. If another sign-in already refetched since this one took
// its keys, the current keys are used instead of fetching again.
func (c *Client) verify(ctx context.Context, token string, val jwt.Validation, now time.Time) (*jwt.Claims, *Failure) {
	keys, gen, f := c.currentKeys(ctx, now)
	if f != nil {
		return nil, f
	}
	claims, err := jwt.Verify(token, keys, val)
	if errors.Is(err, jwt.ErrUnknownKey) {
		if keys = c.refetchIfStale(ctx, now, gen); keys != nil {
			claims, err = jwt.Verify(token, keys, val)
		}
	}
	if err != nil {
		return nil, fail(idTokenReason(err))
	}
	return claims, nil
}

func idTokenReason(err error) string {
	switch {
	case errors.Is(err, jwt.ErrAlgorithm):
		return "id_token_algorithm"
	case errors.Is(err, jwt.ErrUnknownKey):
		return "id_token_unknown_key"
	case errors.Is(err, jwt.ErrSignature):
		return "id_token_signature"
	case errors.Is(err, jwt.ErrExpired):
		return "id_token_expired"
	case errors.Is(err, jwt.ErrNotYetValid):
		return "id_token_not_yet_valid"
	case errors.Is(err, jwt.ErrAudience):
		return "id_token_audience"
	}
	return "id_token_malformed"
}

// currentKeys returns the cached key set and its generation, fetching when
// there is none or it is older than an hour. A failed fetch is not repeated
// for a minute: the same reason is returned meanwhile. Keys older than an hour
// are never used, but they are kept until a fetch succeeds.
func (c *Client) currentKeys(ctx context.Context, now time.Time) (jwt.KeyFunc, int, *Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && now.Sub(c.fetchedAt) < jwksMaxAge {
		return c.keys, c.gen, nil
	}
	if c.attempted && c.lastFail != "" && now.Sub(c.lastAttempt) < jwksMinRefetch {
		return nil, 0, fail(c.lastFail)
	}
	if f := c.fetchLocked(ctx, now); f != nil {
		return nil, 0, f
	}
	return c.keys, c.gen, nil
}

// refetchIfStale returns fresh keys when another caller refetched since gen,
// fetches when the last attempt is at least a minute old, and otherwise
// returns nil. A failed fetch also returns nil, and keeps the previous keys.
func (c *Client) refetchIfStale(ctx context.Context, now time.Time, gen int) jwt.KeyFunc {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return c.keys
	}
	if now.Sub(c.lastAttempt) < jwksMinRefetch {
		return nil
	}
	if c.fetchLocked(ctx, now) != nil {
		return nil
	}
	return c.keys
}

// fetchLocked replaces the cache only with a set that holds a usable RSA
// signing key. Callers hold c.mu.
func (c *Client) fetchLocked(ctx context.Context, now time.Time) *Failure {
	c.attempted, c.lastAttempt = true, now
	// The cache is shared by every caller, so the fetch must not end when this
	// caller's context does: that would store a failure that is not the
	// provider's and refuse every sign-in for a minute. The client's own
	// timeout bounds it.
	raw, f := c.do(context.WithoutCancel(ctx), "GET", c.endpoints.GoogleJWKS, nil, map[string]string{"Accept": "application/json"})
	if f == nil {
		var set jwt.JWKS
		if json.Unmarshal(raw, &set) != nil || !hasSigningKey(set) {
			f = fail("provider_response")
		} else {
			c.keys, c.fetchedAt, c.lastFail = set.KeyFunc(), now, ""
			c.gen++
			return nil
		}
	}
	c.lastFail = f.Reason
	return f
}

func hasSigningKey(set jwt.JWKS) bool {
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if _, err := k.RSAPublicKey(); err == nil {
			return true
		}
	}
	return false
}
