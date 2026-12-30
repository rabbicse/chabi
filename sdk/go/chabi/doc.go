// Package chabi is the Go SDK for Chabi, the API-only identity server. It is new, not
// independently reviewed, and not published yet.
//
// Every failure that comes from Chabi, or from the way to it, is an [*Error]. errors.As
// gives its code and status, and errors.Is with one of the sentinels says what kind it is:
//
//	var e *chabi.Error
//	switch {
//	case errors.Is(err, chabi.ErrMFARequired):
//		// ask for a code, then finish the sign-in
//	case errors.As(err, &e) && e.Code == chabi.CodeInvalidCredentials:
//		// wrong email or password
//	}
//
// The package never logs, reads the environment or touches a file. Its results do not show
// a token, a password, a code or a secret when they are printed with fmt or logged with
// log/slog, with one exception: slog's JSON handler writes a struct, slice or map that
// holds tokens with json.Marshal, which does write them. See [Secret].
// Neither do they show the values of user fields, with more limits: see [User].
//
// The text of an error has the message of the server only when the answer has one of
// Chabi's two shapes for an error, and only when the message has none of the secrets in it
// that the request sent: the credentials of the Authorization header, the client secret,
// and each value of the body and the query but those known to be public, such as a client
// ID or an email address (inside "fields" none is). A secret is noticed when it is whole, as it
// was sent or escaped
// for JSON or for a URL. A server that puts a part of one into its message, or a secret the
// request did not hold, is not found out. The code of an error is held to the same rule,
// but a secret of less than 16 bytes counts there only when it is the whole code.
package chabi
