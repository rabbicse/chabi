package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

// maxLeeway is the most a verifier can be told to forgive.
const maxLeeway = 300 * time.Second

// VerifierConfig is what a [Verifier] is made from. Issuer and Audience are required; the
// zero value of every other field is its default.
type VerifierConfig struct {
	// Issuer is Chabi's issuer, the "iss" of the tokens to accept. Slashes at its end are
	// dropped, as Chabi does. The comparison is exact.
	Issuer string
	// Audience is the client ID of the application the tokens must be for, or several. One
	// of them must be in the token. Without this check, a token for any other application
	// of the same Chabi would pass.
	Audience []string
	// JWKSURL is where the signing keys are. The default is the issuer with
	// /.well-known/jwks.json.
	JWKSURL string
	// Algorithms are the ones to accept, of RS256, RS384 and RS512. The default, nil, is
	// all three; a list that is empty is refused.
	Algorithms []string
	// CacheTTL is how long fetched keys are used without asking again: 5 minutes by
	// default. Once there are keys, there are at least 30 seconds between two fetches, so a
	// shorter time has no effect.
	CacheTTL time.Duration
	// Leeway is how far the clocks of Chabi and of this computer may be apart when a token
	// begins and ends: 0 by default, and at most 300 seconds.
	Leeway time.Duration
	// Timeout is for one fetch of the keys, to the end of the answer: 5 seconds by default.
	Timeout time.Duration
	// AllowInsecureHTTP allows keys to be fetched over plain http from a host other than
	// this computer. Whoever can change that traffic can make tokens that pass.
	AllowInsecureHTTP bool
	// HTTPClient fetches the keys. It is copied, and the copy follows no redirect. Its
	// transport must give up when the context of a request ends: one that does not keeps a
	// goroutine for every fetch until it returns.
	HTTPClient *http.Client
	// Now is the clock: time.Now by default.
	Now func() time.Time
	// OnError answers a request that the middleware does not let through: with [WriteError]
	// by default. It gets the whole error, so that the application can log Error.Reason,
	// which the caller must not be told. One of your own has to write the answer too: with
	// none, net/http sends an empty 200. So end it with WriteError:
	//
	//	OnError: func(w http.ResponseWriter, r *http.Request, e *chabi.Error) {
	//		log.Printf("%q: %v (%s)", r.URL.Path, e, e.Reason())
	//		chabi.WriteError(w, e)
	//	}
	OnError func(http.ResponseWriter, *http.Request, *Error)
}

// Verifier checks access tokens of one Chabi without asking it about each: it fetches the
// signing keys and keeps them. It can be used by several goroutines at once. Make one and
// keep it, because the keys are kept in it.
//
// It cannot know that a session was ended or a user disabled before the token expires.
// Ask Chabi (introspection) where that matters.
//
// It takes bearer tokens only. A token that is bound to a client's key (DPoP), which is any
// token with a cnf claim, is refused with the code CodeInvalidToken, because the verifier does
// not check the proof that must come with it. A service that wants such tokens can use Chabi's
// package src/guard, which checks the proof, or ask Chabi: introspection reports the key in
// cnf, but the service still has to check the proof.
type Verifier struct {
	rules   tokenRules
	keys    *keyCache
	onError func(http.ResponseWriter, *http.Request, *Error)
}

// NewVerifier makes a verifier. It fetches nothing yet.
func NewVerifier(config VerifierConfig) (*Verifier, error) {
	issuer := strings.TrimRight(config.Issuer, "/")
	if issuer == "" {
		return nil, errors.New("chabi: a verifier needs an issuer")
	}
	if len(config.Audience) == 0 || slices.Contains(config.Audience, "") {
		return nil, errors.New("chabi: a verifier needs an audience: the client ID that the tokens must be for")
	}
	accepted := []string{RS256, RS384, RS512}
	for _, alg := range config.Algorithms {
		if !slices.Contains(accepted, alg) {
			return nil, errors.New("chabi: a verifier accepts RS256, RS384 and RS512 only")
		}
	}
	if config.Algorithms != nil {
		if len(config.Algorithms) == 0 { // as a filter may leave it: not a wish for all
			return nil, errors.New("chabi: a verifier needs an algorithm to accept; leave the list nil for all three")
		}
		accepted = slices.Clone(config.Algorithms)
	}
	if config.Leeway < 0 || config.Leeway > maxLeeway {
		return nil, errors.New("chabi: the leeway must be between 0 and 300 seconds")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	url := config.JWKSURL
	if url == "" {
		url = issuer + "/.well-known/jwks.json"
	}
	keys, err := newKeyCache(keyCacheOptions{
		url: url, ttl: config.CacheTTL, timeout: config.Timeout, allowInsecureHTTP: config.AllowInsecureHTTP, client: config.HTTPClient, now: now,
	})
	if err != nil {
		return nil, err
	}
	rules := tokenRules{issuer: issuer, audience: slices.Clone(config.Audience), algorithms: accepted, leeway: config.Leeway, now: now}
	onError := config.OnError
	if onError == nil {
		onError = func(w http.ResponseWriter, _ *http.Request, e *Error) { WriteError(w, e) }
	}
	return &Verifier{rules: rules, keys: keys, onError: onError}, nil
}

// Verify gives the claims of an access token. An error that is ErrToken says that the
// token is not to be accepted: with the code CodeTokenExpired it was good and has expired,
// and otherwise the code is CodeInvalidToken. Error.Reason says more, for the application's
// own log. ErrKeysUnavailable is no verdict: Chabi's keys could not be had, or ctx ended
// first, so answer with a 503 and not a 401.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	return verifyJWS(ctx, token, v.rules, v.keys.key)
}

// Claims is what a verified access token says. A claim that the token does not have is the
// zero value.
type Claims struct {
	Issuer string
	// Subject is the user's ID or, in a token from the client-credentials grant, the
	// application's client ID.
	Subject                        string
	Audience                       []string
	ExpiresAt, NotBefore, IssuedAt time.Time
	// ID is the token's own.
	ID string
	// SessionID is empty in a token from the client-credentials grant.
	SessionID string
	// TenantID is the tenant of the user. The verifier does not check it: an application that
	// serves one tenant, or keeps the data of several apart, has to compare it.
	TenantID           string
	ClientID, Email    string
	Roles, Permissions []string
	// Fields are the user's values of the user fields that the application lists in its
	// token_fields (new, not independently reviewed), as they were when the token was issued: a
	// string, an int64 or a bool each. It is empty, and not nil, when the token has none.
	Fields map[string]any
	// Raw is the whole payload of the token.
	Raw json.RawMessage
}

func (c Claims) shown() []shown {
	return []shown{
		{"Issuer", c.Issuer}, {"Subject", c.Subject}, {"Audience", c.Audience}, {"ExpiresAt", c.ExpiresAt}, {"NotBefore", c.NotBefore},
		{"IssuedAt", c.IssuedAt}, {"ID", c.ID}, {"SessionID", c.SessionID}, {"TenantID", c.TenantID}, {"ClientID", c.ClientID},
		{"Email", c.Email}, {"Roles", c.Roles}, {"Permissions", c.Permissions},
	}
}

// Format implements fmt.Formatter without the values of the fields. See [User].
func (c Claims) Format(s fmt.State, verb rune) { formatShown(s, verb, "Claims", c.shown()) }

// LogValue implements slog.LogValuer without the values of the fields.
func (c Claims) LogValue() slog.Value { return logShown(c.shown()) }
