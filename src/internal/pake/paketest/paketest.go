// Package paketest is a stand-in for the OPAQUE protocol for tests of code
// that cannot import src/opaque; it has no security of any kind. (OPAQUE
// sign-in itself is experimental, off by default, not independently reviewed.)
//
// A registration request is "reg1:" and anything; the response is "reg2:" and
// the credential ID, and the client uploads "rec:" and that ID, stored as
// "stored:" and the ID. ke1 is "ke1:" and anything; ke2 is "ke2:" and the
// record, and the proof (ke3) is sha256(record ‖ ke1), so a test client works
// out the proof from ke2, as an OPAQUE client does from its password.
package paketest

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"

	"github.com/rabbicse/chabi/src/internal/pake"
)

// Server is the stand-in pake.Server.
type Server struct{}

// Proof is the ke3 that Server expects for a record and a ke1.
func Proof(record, ke1 []byte) []byte {
	h := sha256.New()
	h.Write(record)
	h.Write(ke1)
	return h.Sum(nil)
}

// KE1 returns a ke1 that encodes to "_" in base64url ("/" in the standard
// alphabet), and whose length needs padding.
func KE1() []byte { return append([]byte("ke1:"), 0xfb, 0xff, 0xbf) }

// RegistrationRequest returns a registration request, encoding like KE1.
func RegistrationRequest() []byte { return append([]byte("reg1:"), 0xfb, 0xff, 0xbf) }

// Upload is the client's side of the end of a registration: what it uploads
// for the server's registration response.
func Upload(registrationResponse []byte) ([]byte, bool) {
	id, ok := bytes.CutPrefix(registrationResponse, []byte("reg2:"))
	if !ok {
		return nil, false
	}
	return append([]byte("rec:"), id...), true
}

// KE3 is the client's side of the end of a sign-in: the proof for the server's
// ke2, answering ke1.
func KE3(ke2, ke1 []byte) ([]byte, bool) {
	record, ok := bytes.CutPrefix(ke2, []byte("ke2:"))
	if !ok {
		return nil, false
	}
	return Proof(record, ke1), true
}

// RegistrationResponse implements pake.Server.
func (Server) RegistrationResponse(credentialID, request []byte) ([]byte, error) {
	if !bytes.HasPrefix(request, []byte("reg1:")) {
		return nil, pake.ErrBadMessage
	}
	return append([]byte("reg2:"), credentialID...), nil
}

// CheckRecord implements pake.Server.
func (Server) CheckRecord(upload []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(upload, []byte("rec:"))
	if !ok || len(rest) == 0 {
		return nil, pake.ErrBadMessage
	}
	return append([]byte("stored:"), rest...), nil
}

// StartLogin implements pake.Server.
func (Server) StartLogin(credentialID, record, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	return append([]byte("ke2:"), record...), Proof(record, ke1), nil
}

// StartFakeLogin implements pake.Server.
func (Server) StartFakeLogin(fakeID, ke1 []byte) ([]byte, []byte, error) {
	if !bytes.HasPrefix(ke1, []byte("ke1:")) {
		return nil, nil, pake.ErrBadMessage
	}
	sum := sha256.Sum256(fakeID)
	return append([]byte("ke2:"), sum[:]...), Proof(sum[:], ke1), nil
}

// FinishLogin implements pake.Server.
func (Server) FinishLogin(ke3, clientMAC []byte) error {
	if len(ke3) != sha256.Size {
		return pake.ErrBadMessage
	}
	if subtle.ConstantTimeCompare(ke3, clientMAC) != 1 {
		return pake.ErrAuthentication
	}
	return nil
}
