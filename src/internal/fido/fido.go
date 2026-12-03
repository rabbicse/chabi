// Package fido is the interface between Chabi's core and WebAuthn, which
// needs third-party code and so lives in a module of its own (src/webauthn).
// The core sees only byte strings: it issues challenges, stores credentials
// and passes the browser's JSON response through.
//
// None of these values may be logged or audited: challenges, responses and
// public keys all help an attacker.
package fido

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// ErrBadResponse is returned for a response that cannot be decoded or fails
// verification. It never says which, so a caller cannot learn why.
var ErrBadResponse = errors.New("fido: malformed or failed WebAuthn response")

// COSE algorithm numbers Chabi accepts, in order of preference.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// Algorithms lists the accepted algorithms in the order offered to browsers.
var Algorithms = []int{AlgES256, AlgEdDSA, AlgRS256}

// RP is the relying party an application configures: its ID and the origins
// allowed to call WebAuthn for it.
type RP struct {
	ID      string
	Origins []string
}

// Credential is what the core stores for a registered key.
type Credential struct {
	ID, PublicKey, AAGUID []byte
	SignCount             uint32
	Transports            []string
	BackupEligible        bool
	BackupState           bool
	UserVerified          bool
}

// Verifier checks WebAuthn responses. It holds no state between calls and is
// safe for concurrent use.
type Verifier interface {
	// VerifyRegistration checks a registration response against the
	// challenge and user handle that were issued, and returns the new
	// credential. Any failure is ErrBadResponse.
	VerifyRegistration(rp RP, challenge, userHandle, response []byte) (*Credential, error)
	// VerifyAssertion checks a sign-in response against the challenge and
	// the stored credential. It returns the new signature counter and
	// whether the user was verified. Any failure is ErrBadResponse.
	VerifyAssertion(rp RP, challenge []byte, stored Credential, response []byte) (signCount uint32, userVerified bool, err error)
}

// ResponseID returns the credential ID of a PublicKeyCredential JSON: its
// top-level "id", base64url-decoded. A missing or invalid id is ErrBadResponse.
func ResponseID(response []byte) ([]byte, error) {
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response, &r); err != nil || r.ID == "" {
		return nil, ErrBadResponse
	}
	id, err := base64.RawURLEncoding.DecodeString(r.ID)
	if err != nil || len(id) == 0 {
		return nil, ErrBadResponse
	}
	return id, nil
}
