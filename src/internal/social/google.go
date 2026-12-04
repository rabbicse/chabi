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
	if len(claims.Audience) != 1 {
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
			if extra.HostedDomain != "" && strings.EqualFold(d, extra.HostedDomain) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fail("domain_not_allowed")
		}
	}
	return &Identity{Subject: claims.Subject, Email: extra.Email, Name: extra.Name}, nil
}

// verify runs jwt.Verify against the cached JWKS. An unknown key ID may mean
// Google rotated its keys, so the set is refetched once (at most once a minute)
// before giving up.
func (c *Client) verify(ctx context.Context, token string, val jwt.Validation, now time.Time) (*jwt.Claims, *Failure) {
	keys, f := c.currentKeys(ctx, now, false)
	if f != nil {
		return nil, f
	}
	claims, err := jwt.Verify(token, keys, val)
	if errors.Is(err, jwt.ErrUnknownKey) {
		var refetched bool
		if keys, f = c.refetchIfStale(ctx, now); f != nil {
			return nil, f
		} else if keys != nil {
			refetched = true
		}
		if refetched {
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

// currentKeys returns the cached key set, fetching it when there is none or it
// is older than an hour.
func (c *Client) currentKeys(ctx context.Context, now time.Time, force bool) (jwt.KeyFunc, *Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && !force && now.Sub(c.fetchedAt) < jwksMaxAge {
		return c.keys, nil
	}
	return c.fetchLocked(ctx, now)
}

// refetchIfStale fetches again when the last fetch is at least a minute old.
// It returns nil keys, and no failure, when it is not.
func (c *Client) refetchIfStale(ctx context.Context, now time.Time) (jwt.KeyFunc, *Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.fetchedAt) < jwksMinRefetch {
		return nil, nil
	}
	return c.fetchLocked(ctx, now)
}

func (c *Client) fetchLocked(ctx context.Context, now time.Time) (jwt.KeyFunc, *Failure) {
	raw, f := c.do(ctx, "GET", c.endpoints.GoogleJWKS, nil, map[string]string{"Accept": "application/json"})
	if f != nil {
		return nil, f
	}
	var set jwt.JWKS
	if json.Unmarshal(raw, &set) != nil {
		return nil, fail("provider_response")
	}
	c.keys, c.fetchedAt = set.KeyFunc(), now
	return c.keys, nil
}
