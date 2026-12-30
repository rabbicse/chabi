package chabi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ConfidentialClient is the client of a confidential application, one that runs on a server
// and holds a client secret. It is one for the whole server, can be used by several goroutines
// at once, and keeps nothing about a user.
//
// The client ID and the secret go as HTTP Basic with every call but Profile, UpdateProfile,
// Authorize, and Request with a Bearer or with NoIdentify, and but the ones for groups and those that
// manage invitations, which take the token of an administrator. The client sends the secret nowhere
// else, and shows it in no error and in no printed form of itself.
//
// Chabi sees the address of this server and the name of the SDK as those of the user, unless
// the context of a call says otherwise: see [WithForwarded].
type ConfidentialClient struct{ *authAPI }

// NewConfidentialClient makes a client. It calls nothing yet. Take the secret from the
// server's configuration, never from code.
//
// A client ID or a secret that is empty, is not UTF-8 or has a control character in it (a
// line break at the end of a file, for example) is refused, and so is an ID with a colon.
func NewConfidentialClient(config ClientConfig, clientSecret Secret) (*ConfidentialClient, error) {
	api, err := newAuthAPI(config)
	if err != nil {
		return nil, err
	}
	if err := checkBasic("the client ID", config.ClientID); err != nil {
		return nil, err
	}
	if strings.Contains(config.ClientID, ":") {
		return nil, errors.New("chabi: the client ID must not hold a colon: HTTP Basic ends it there")
	}
	if err := checkBasic("the client secret", clientSecret.Reveal()); err != nil {
		return nil, err
	}
	// Only the functions below hold the secret: fmt prints a function as an address, wherever
	// it is, and a field as it is where it cannot call Format.
	authorization := NewSecret("Basic " + base64.StdEncoding.EncodeToString([]byte(config.ClientID+":"+clientSecret.Reveal())))
	api.identify = func() (map[string]string, string) { return nil, authorization.Reveal() }
	api.checkBody = func(text []byte) error {
		if namesClientSecret(text) || holds(text, clientSecret.Reveal()) {
			return errors.New("chabi: the body holds a client secret: the client sends its own in the Authorization header, and nowhere else")
		}
		return nil
	}
	api.headers = forwardedHeaders
	return &ConfidentialClient{api}, nil
}

// checkBasic refuses a text that would reach Chabi through HTTP Basic as another one, or not at
// all. Chabi reads the two as they are, with no percent-decoding (src/internal/httpapi/api.go,
// client).
func checkBasic(what, text string) error {
	if text == "" {
		return fmt.Errorf("chabi: %s must not be empty", what)
	}
	if !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return fmt.Errorf("chabi: %s holds a line break, another control character or something that is not UTF-8", what)
	}
	return nil
}

// holds reports whether a JSON text has the secret in it: in a string, however it is escaped,
// in the name of a member or in a number. It reads the text piece by piece, because a map
// would not show a member that is there twice.
func holds(text []byte, secret string) bool {
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return false // the end: json.Marshal has written the text, so there is no other error
		}
		switch token := token.(type) {
		case string:
			if strings.Contains(token, secret) {
				return true
			}
		case json.Number:
			if strings.Contains(token.String(), secret) {
				return true
			}
		}
	}
}

func (c ConfidentialClient) shown() []shown {
	if c.authAPI == nil {
		return nil
	}
	return []shown{{"ClientID", c.clientID}, {"Origin", c.Origin()}}
}

// Format implements fmt.Formatter without the secret.
func (c ConfidentialClient) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "ConfidentialClient", c.shown())
}

// LogValue implements slog.LogValuer without the secret.
func (c ConfidentialClient) LogValue() slog.Value { return logShown(c.shown()) }

// Introspect asks Chabi what an access token is worth now, also after a sign-out or a change
// of roles. A token that is worth nothing is an Introspection that is not Active, and no error.
//
// Active alone is not enough to accept a token: Chabi answers for the tokens of every
// application of the same tenant. Compare Introspection.ClientID with the application that the
// token must be for:
//
//	result, err := client.Introspect(ctx, token)
//	if err != nil || !result.Active || result.ClientID != "my-app" {
//		// refuse it
//	}
//
// Every call comes from the address of this server, and Chabi limits the calls from one
// address (CodeRateLimited), so this is not for every request of a busy API: see [Verifier].
func (c *ConfidentialClient) Introspect(ctx context.Context, token Secret) (*Introspection, error) {
	if err := needed(argument{"the access token", token.Reveal()}); err != nil {
		return nil, err
	}
	answer, err := c.post(forNobody(ctx), routeIntrospect, members{"token": token})
	if err != nil {
		return nil, err
	}
	return introspectionOf(answer)
}

// ClientCredentials gives an access token of the application itself, with no user and no
// refresh token. Ask for another one before it ends.
//
// The token carries roles and permissions only if a tenant administrator gave the
// application roles. The verifiers and the permission middleware accept such a token when its
// audience is theirs, so a handler that needs a user must check for one: a token of this
// grant has no session (SessionID is empty) and its subject is the client ID.
func (c *ConfidentialClient) ClientCredentials(ctx context.Context) (*Tokens, error) {
	return c.token(forNobody(ctx), url.Values{"grant_type": {"client_credentials"}})
}

// ---- the user a call is made for ----

// maxAgentLength is how many characters of a user agent are passed on.
const maxAgentLength = 512

// Forwarded is the user a call is made for, as the application's own server saw them. Chabi
// keeps both with the session and in its audit log, and limits the sign-ins from one address.
type Forwarded struct {
	// IP is the user's address. The zero value is none, and one with a zone is refused. Chabi
	// reads it only with CHABI_TRUST_PROXY_HEADERS=true, and sees this server's address
	// otherwise. Take it from the connection, or from a proxy of your own: what a user can
	// write into a header is not an address to pass on.
	IP netip.Addr
	// UserAgent is the user's User-Agent header, or empty. Only the first 512 characters are
	// sent. One with a line break or another control character is refused.
	UserAgent string
}

type forwardedKey struct{}

// WithForwarded gives a context for the calls that a [ConfidentialClient] makes for a user, in
// place of what an outer one says. It holds for a refresh that a Session makes with this
// context too. Introspect and ClientCredentials are not made for a user and do not read it,
// and neither does a [PublicClient].
//
// A value that cannot be sent fails the call, and nothing is sent.
func WithForwarded(ctx context.Context, f Forwarded) context.Context {
	return context.WithValue(ctx, forwardedKey{}, f)
}

func forNobody(ctx context.Context) context.Context { return WithForwarded(ctx, Forwarded{}) }

// forwardedHeaders are the headers for the Forwarded of a context. The errors do not quote it:
// a user wrote it.
func forwardedHeaders(ctx context.Context) (map[string]string, error) {
	f, _ := ctx.Value(forwardedKey{}).(Forwarded)
	headers := map[string]string{}
	if f.IP.Zone() != "" { // Chabi would pass over it, and take this server's address
		return nil, errors.New("chabi: Forwarded.IP must not have a zone")
	}
	if f.IP.IsValid() {
		headers["X-Forwarded-For"] = f.IP.Unmap().String()
	}
	if f.UserAgent != "" {
		if err := checkHeader("User-Agent", f.UserAgent); err != nil { // all of it, also what is cut off
			return nil, err
		}
		headers["User-Agent"] = firstCharacters(f.UserAgent, maxAgentLength)
	}
	return headers, nil
}

func firstCharacters(text string, limit int) string {
	n := 0
	for i := range text {
		if n == limit {
			return text[:i]
		}
		n++
	}
	return text
}
