package chabi

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// The results the clients return. Raw is Chabi's answer as it was received, so a member
// this version does not name can still be read. Where the answer holds a secret, Raw is a
// Secret too.

// User is a user as Chabi describes one.
//
// Neither fmt nor log/slog shows Fields and Raw when it prints a User or a pointer to one, also
// inside another value, and the same holds for [Profile] and [Claims]. There are limits, because the
// values are plain ones and not each a [Secret]:
//   - fmt does not ask a type how to print it with %w and %p, and cannot in an unexported field of
//     another struct. There it can show them, also those of Tokens.User. Behind a pointer it does so
//     only with a verb that is not one for pointers, such as %s: %v, %+v and %#v show an address.
//   - slog's JSON handler shows them for a struct, slice or map with a User inside, as [Tokens] says.
type User struct {
	ID, Email, Name string
	EmailVerified   bool
	// Fields are the values of the tenant's user fields that the caller may see, by the name of the
	// field (new, not independently reviewed): a string, an int64 or a bool each. It is empty, and
	// not nil, when there are none, and with a server that has no user fields.
	Fields map[string]any
	Raw    json.RawMessage
}

func (u User) shown() []shown {
	return []shown{{"ID", u.ID}, {"Email", u.Email}, {"Name", u.Name}, {"EmailVerified", u.EmailVerified}}
}

// Format implements fmt.Formatter without the values of the fields.
func (u User) Format(s fmt.State, verb rune) { formatShown(s, verb, "User", u.shown()) }

// LogValue implements slog.LogValuer without the values of the fields.
func (u User) LogValue() slog.Value { return logShown(u.shown()) }

// Profile is a user with their roles and permissions.
type Profile struct {
	User
	Roles, Permissions []string
}

func (p Profile) shown() []shown {
	return append(p.User.shown(), shown{"Roles", p.Roles}, shown{"Permissions", p.Permissions})
}

// Format implements fmt.Formatter without the values of the fields.
func (p Profile) Format(s fmt.State, verb rune) { formatShown(s, verb, "Profile", p.shown()) }

// LogValue implements slog.LogValuer without the values of the fields.
func (p Profile) LogValue() slog.Value { return logShown(p.shown()) }

// Device is the device of a sign-in, for an application that tracks devices. Token is set
// only when the device is new: Chabi shows it once.
type Device struct {
	ID    string
	Token Secret
}

func (d Device) shown() []shown { return []shown{{"ID", d.ID}} }

// Format implements fmt.Formatter without the token.
func (d Device) Format(s fmt.State, verb rune) { formatShown(s, verb, "Device", d.shown()) }

// LogValue implements slog.LogValuer without the token.
func (d Device) LogValue() slog.Value { return logShown(d.shown()) }

// Tokens is what a sign-in or a refresh gives.
//
// The tokens are of the type [Secret]: fmt does not show them, whatever the verb and
// wherever the Tokens are, and neither does log/slog for a Tokens or *Tokens that is
// logged as the value itself. json.Marshal does write them, so that a backend can seal a
// session into its own storage. slog's JSON handler uses json.Marshal for a struct, slice or
// map with Tokens inside, and so writes them into the log: log SessionID instead, or give
// such a type a LogValue method.
//
// slog reports a nil pointer to a Secret, or to a struct that holds one, as a LogValue that
// panicked. The program goes on, and nothing secret is in the report.
type Tokens struct {
	AccessToken Secret
	TokenType   string
	ExpiresIn   time.Duration
	// ExpiresAt is when the access token ends, by the client's clock.
	ExpiresAt        time.Time
	RefreshToken     Secret
	RefreshExpiresIn time.Duration
	SessionID, Scope string
	// IDToken is there when the scope has "openid". The SDK does not verify it.
	IDToken Secret
	Device  *Device
	User    *User
	Raw     Secret
}

func (t Tokens) shown() []shown {
	return []shown{
		{"TokenType", t.TokenType}, {"ExpiresIn", t.ExpiresIn}, {"ExpiresAt", t.ExpiresAt},
		{"RefreshExpiresIn", t.RefreshExpiresIn}, {"SessionID", t.SessionID}, {"Scope", t.Scope},
	}
}

// Format implements fmt.Formatter without the tokens.
func (t Tokens) Format(s fmt.State, verb rune) { formatShown(s, verb, "Tokens", t.shown()) }

// LogValue implements slog.LogValuer without the tokens.
func (t Tokens) LogValue() slog.Value { return logShown(t.shown()) }

// Authorization is the answer to an authorization request: a code to exchange for tokens.
// What [Tokens] says about printing holds for it too.
type Authorization struct {
	Code, State Secret
	RedirectURI string
	// RedirectTo is RedirectURI with the code, the state and the issuer in its query.
	RedirectTo Secret
	Issuer     string
	ExpiresIn  time.Duration
	Device     *Device
	Raw        Secret
}

func (a Authorization) shown() []shown {
	return []shown{{"RedirectURI", a.RedirectURI}, {"Issuer", a.Issuer}, {"ExpiresIn", a.ExpiresIn}}
}

// Format implements fmt.Formatter without the code.
func (a Authorization) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "Authorization", a.shown())
}

// LogValue implements slog.LogValuer without the code.
func (a Authorization) LogValue() slog.Value { return logShown(a.shown()) }

// Introspection is what Chabi says about an access token.
//
// Active alone is not enough to accept it: Chabi answers for a token of every application
// of the tenant. Compare ClientID with the application the token must be for.
type Introspection struct {
	Active                                                bool
	Subject, TenantID, ClientID, SessionID, Email, Issuer string
	Roles, Permissions                                    []string
	ExpiresAt, IssuedAt                                   time.Time
	Raw                                                   json.RawMessage
}
