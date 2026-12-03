// Package pake is the interface between Chabi's core and the password-proof
// protocol (OPAQUE), which needs third-party code and so lives in a module of
// its own (src/opaque). The core sees only opaque byte strings: it stores
// records, forwards messages and keeps the expected client MAC between the two
// sign-in requests.
//
// None of these values may be logged or audited: messages, records, MACs and
// the key all help an attacker.
package pake

import "errors"

// Suite identifies the one protocol configuration Chabi uses. It is stored
// with every record, so that a later suite can tell old records apart.
const Suite = 1

var (
	// ErrBadMessage is returned for a message or record that cannot be decoded
	// or is not valid in the suite.
	ErrBadMessage = errors.New("pake: malformed or invalid message")
	// ErrAuthentication is returned when the client's proof is wrong.
	ErrAuthentication = errors.New("pake: wrong proof")
)

// Server answers the server side of registration and sign-in. It holds no
// state between calls and is safe for concurrent use.
type Server interface {
	// RegistrationResponse answers a client's registration request for the
	// credential credentialID, which must be used again at every sign-in.
	// A bad request is ErrBadMessage.
	RegistrationResponse(credentialID, request []byte) ([]byte, error)
	// CheckRecord validates the record a client uploads at the end of
	// registration and returns it re-serialized, ready to store. A bad
	// upload is ErrBadMessage.
	CheckRecord(upload []byte) ([]byte, error)
	// StartLogin answers ke1 for a stored record. It returns ke2 for the
	// client and the client MAC that FinishLogin expects. A bad ke1 is
	// ErrBadMessage; a stored record that cannot be decoded is another error.
	StartLogin(credentialID, record, ke1 []byte) (ke2, clientMAC []byte, err error)
	// StartFakeLogin answers ke1 like StartLogin, for an account that does
	// not exist or has no record, with a fake record derived from fakeID
	// (also used as the credential ID). The same fakeID gets the same fake
	// record every time, as a real account keeps its record. FinishLogin
	// refuses every ke3 a client can make for it.
	StartFakeLogin(fakeID, ke1 []byte) (ke2, clientMAC []byte, err error)
	// FinishLogin checks the client's ke3 against the client MAC from
	// StartLogin or StartFakeLogin. A malformed ke3 is ErrBadMessage, a wrong
	// one ErrAuthentication.
	FinishLogin(ke3, clientMAC []byte) error
}

// Factory builds a Server from the server's secret key (CHABI_OPAQUE_KEY).
// Every instance built from the same key answers the same way, so records
// registered on one work on all.
type Factory func(key []byte) (Server, error)
