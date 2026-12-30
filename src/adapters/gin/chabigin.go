// Package chabigin adapts github.com/rabbicse/chabi/src/guard to the Gin web
// framework. It is a separate Go module so that Gin never becomes a
// dependency of the Chabi core.
package chabigin

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/rabbicse/chabi/src/guard"
	"github.com/rabbicse/chabi/src/jwt"
)

const claimsKey = "chabi.claims"

func deny(c *gin.Context, status int, code, message string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Bearer error="`+code+`"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

// Authenticate rejects requests without a valid Chabi access token (401)
// and stores the verified claims for later handlers. A token bound to a key
// is valid only with its DPoP proof; see guard.VerifyRequest.
func Authenticate(g *guard.Guard) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, err := g.VerifyRequest(c.Request)
		switch {
		case err == nil:
			c.Set(claimsKey, claims)
			c.Request = c.Request.WithContext(guard.WithClaims(c.Request.Context(), claims))
			c.Next()
		case errors.Is(err, guard.ErrMissingToken):
			deny(c, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
		case errors.Is(err, guard.ErrProofRequired), errors.Is(err, guard.ErrProof):
			c.Header("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256"`)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_dpop_proof",
				"message": "the DPoP proof is missing, invalid or was already used"}})
		case errors.Is(err, jwt.ErrExpired):
			deny(c, http.StatusUnauthorized, "token_expired", "the access token is invalid or expired")
		default:
			deny(c, http.StatusUnauthorized, "invalid_token", "the access token is invalid or expired")
		}
	}
}

// Claims returns the verified claims of the current request.
func Claims(c *gin.Context) (*jwt.Claims, bool) {
	v, ok := c.Get(claimsKey)
	if !ok {
		return nil, false
	}
	claims, ok := v.(*jwt.Claims)
	return claims, ok
}

func require(check func(*jwt.Claims) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, ok := Claims(c)
		if !ok {
			deny(c, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
			return
		}
		if !check(claims) {
			deny(c, http.StatusForbidden, "forbidden", "you do not have permission to perform this action")
			return
		}
		c.Next()
	}
}

// RequirePermission allows only tokens carrying every listed permission.
func RequirePermission(permissions ...string) gin.HandlerFunc {
	return require(func(cl *jwt.Claims) bool {
		for _, p := range permissions {
			if !cl.HasPermission(p) {
				return false
			}
		}
		return true
	})
}

// RequireRole allows only tokens carrying at least one of the listed roles.
func RequireRole(roles ...string) gin.HandlerFunc {
	return require(func(cl *jwt.Claims) bool {
		for _, r := range roles {
			if cl.HasRole(r) {
				return true
			}
		}
		return false
	})
}
