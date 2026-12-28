package service

import (
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// A session stores Chabi's own names for how it was opened
// (domain.AuthPassword and so on), written once when it is created. The amr
// claim is derived from them whenever a token is minted, so the mapping can
// change without touching stored sessions.

// amrOf returns the values Chabi puts in amr for the methods a session
// recorded: "pwd" for a password (checked directly or with OPAQUE), "otp" for
// a TOTP code, "user" for a security key or a passkey, and "mfa" whenever a
// second factor was checked in that sign-in (a TOTP code, a recovery code, a
// security key) or a passkey stood in for both. A social provider account, a
// remembered device and any name it does not know add nothing. The result has
// no duplicates, is in that order, and is nil when empty.
func amrOf(methods []string) []string {
	var pwd, otp, user, mfa bool
	for _, m := range methods {
		switch m {
		case domain.AuthPassword, domain.AuthOPAQUE:
			pwd = true
		case domain.AuthTOTP:
			otp, mfa = true, true
		case domain.AuthRecovery:
			mfa = true
		case domain.AuthWebAuthn, domain.AuthPasskey:
			user, mfa = true, true
		}
	}
	var out []string
	for _, v := range []struct {
		on   bool
		name string
	}{{pwd, "pwd"}, {otp, "otp"}, {user, "user"}, {mfa, "mfa"}} {
		if v.on {
			out = append(out, v.name)
		}
	}
	return out
}

// authMethod is the name a session records for the first step f. A first
// step added without a name here is recorded as "unknown", which amrOf maps
// to nothing, rather than as something that was not checked.
func (f firstFactor) authMethod() string {
	switch f {
	case passwordFactor:
		return domain.AuthPassword
	case externalFactor:
		return domain.AuthExternal
	case opaqueFactor:
		return domain.AuthOPAQUE
	case passkeyFactor:
		return domain.AuthPasskey
	}
	return "unknown"
}

// authTimeOf is when the user behind sess last signed in: the shared sign-in's
// time for a session opened from one, otherwise when the session was opened.
// A session stored without an auth time counts from its creation.
func authTimeOf(sess *domain.Session) time.Time {
	if sess.AuthTime.IsZero() {
		return sess.CreatedAt
	}
	return sess.AuthTime
}
