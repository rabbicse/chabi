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
// The package never logs, reads the environment or touches a file. Its errors, and its
// results when they are printed with fmt or logged with log/slog, do not show a token, a
// password, a code or a secret, with one exception: slog's JSON handler writes a struct,
// slice or map that holds tokens with json.Marshal, which does write them. See [Secret].
package chabi
