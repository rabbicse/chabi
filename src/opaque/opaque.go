// Package opaque implements Chabi's password-proof server (pake.Server) with
// github.com/bytemare/opaque, an implementation of OPAQUE (RFC 9807) that runs
// the RFC's test vectors. It is a module of its own so that the core module
// stays free of third-party code.
//
// Everything the server needs comes from one secret key (CHABI_OPAQUE_KEY):
// the OPRF seed, the server's long-term key pair and the fake records answered
// for accounts without a record. Servers built from the same key answer alike.
package opaque

import (
	"crypto"
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/bytemare/ecc"
	"github.com/bytemare/ksf"
	opaquelib "github.com/bytemare/opaque"
	"github.com/bytemare/opaque/message"

	"github.com/rabbicse/chabi/src/internal/pake"
)

// minKeyLength is the shortest key New accepts, in bytes.
const minKeyLength = 32

// group is the OPRF and AKE group of the suite.
const group = ecc.Ristretto255Sha512

// envelopeLength is the suite's envelope size: a nonce (32 bytes) and an
// HMAC-SHA-512 tag. The library does not export it, so it is computed here.
const envelopeLength = 32 + sha512.Size

// Labels of the key derivations. Changing one changes every record.
const (
	infoOPRFSeed    = "chabi opaque oprf seed v1"
	infoAKEKey      = "chabi opaque ake key v1"
	dstAKEKey       = "chabi-opaque-ake-v1"
	infoFakeMasking = "chabi opaque fake masking v1"
	infoFakeClient  = "chabi opaque fake client v1"
	dstFakeClient   = "chabi-opaque-fake-v1"
)

// suiteConfiguration is pake.Suite: ristretto255 for the OPRF and the AKE,
// SHA-512 for the hash, KDF and MAC, an empty context, and Argon2id as the
// KSF, which only clients run.
func suiteConfiguration() *opaquelib.Configuration {
	return &opaquelib.Configuration{
		OPRF:    opaquelib.RistrettoSha512,
		AKE:     opaquelib.RistrettoSha512,
		KSF:     ksf.Argon2id,
		KDF:     crypto.SHA512,
		MAC:     crypto.SHA512,
		Hash:    crypto.SHA512,
		Context: nil,
	}
}

type opaqueServer struct {
	key    []byte // for the fake records
	server *opaquelib.Server
}

// New returns the server for key, which must be at least 32 bytes.
func New(key []byte) (pake.Server, error) {
	if len(key) < minKeyLength {
		return nil, fmt.Errorf("opaque: the key must be at least %d bytes", minKeyLength)
	}
	srv, err := opaquelib.NewServer(suiteConfiguration())
	if err != nil {
		return nil, fmt.Errorf("opaque: %v", err)
	}
	seed, err := derive(key, infoOPRFSeed, 64)
	if err != nil {
		return nil, err
	}
	akeSeed, err := derive(key, infoAKEKey, 64)
	if err != nil {
		return nil, err
	}
	sk := group.HashToScalar(akeSeed, []byte(dstAKEKey))
	if err := srv.SetKeyMaterial(&opaquelib.ServerKeyMaterial{
		PrivateKey:     sk,
		PublicKeyBytes: group.Base().Multiply(sk).Encode(),
		OPRFGlobalSeed: seed,
	}); err != nil {
		return nil, fmt.Errorf("opaque: %v", err)
	}
	return &opaqueServer{key: append([]byte(nil), key...), server: srv}, nil
}

// derive is HKDF-SHA-512 of the key, without a salt.
func derive(key []byte, info string, n int) ([]byte, error) {
	out, err := hkdf.Key(sha512.New, key, nil, info, n)
	if err != nil {
		return nil, fmt.Errorf("opaque: key derivation: %v", err)
	}
	return out, nil
}

// badMessage wraps a decoding error. The library's errors name the problem,
// never the bytes.
func badMessage(what string, err error) error {
	return fmt.Errorf("%w: %s: %v", pake.ErrBadMessage, what, err)
}

func (s *opaqueServer) RegistrationResponse(credentialID, request []byte) ([]byte, error) {
	if len(credentialID) == 0 {
		return nil, errors.New("opaque: empty credential ID")
	}
	req, err := s.server.Deserialize.RegistrationRequest(request)
	if err != nil {
		return nil, badMessage("registration request", err)
	}
	resp, err := s.server.RegistrationResponse(req, credentialID, nil)
	if err != nil {
		return nil, fmt.Errorf("opaque: registration response: %v", err)
	}
	return resp.Serialize(), nil
}

func (s *opaqueServer) CheckRecord(upload []byte) ([]byte, error) {
	rec, err := s.server.Deserialize.RegistrationRecord(upload)
	if err != nil {
		return nil, badMessage("registration record", err)
	}
	return rec.Serialize(), nil
}

func (s *opaqueServer) StartLogin(credentialID, record, ke1 []byte) ([]byte, []byte, error) {
	k1, err := s.server.Deserialize.KE1(ke1)
	if err != nil {
		return nil, nil, badMessage("ke1", err)
	}
	rec, err := s.server.Deserialize.RegistrationRecord(record)
	if err != nil {
		// Records are checked before they are stored, so this one was damaged.
		return nil, nil, fmt.Errorf("opaque: the stored record is invalid: %v", err)
	}
	return s.respond(k1, credentialID, rec)
}

func (s *opaqueServer) StartFakeLogin(fakeID, ke1 []byte) ([]byte, []byte, error) {
	k1, err := s.server.Deserialize.KE1(ke1)
	if err != nil {
		return nil, nil, badMessage("ke1", err)
	}
	rec, err := s.fakeRecord(fakeID)
	if err != nil {
		return nil, nil, err
	}
	return s.respond(k1, fakeID, rec)
}

func (s *opaqueServer) respond(ke1 *message.KE1, credentialID []byte, rec *message.RegistrationRecord) ([]byte, []byte, error) {
	if len(credentialID) == 0 {
		return nil, nil, errors.New("opaque: empty credential ID")
	}
	ke2, out, err := s.server.GenerateKE2(ke1, &opaquelib.ClientRecord{
		RegistrationRecord:   rec,
		CredentialIdentifier: credentialID,
	})
	if err != nil {
		// ke1 has been decoded already, so this is not the client's fault.
		return nil, nil, fmt.Errorf("opaque: ke2: %v", err)
	}
	return ke2.Serialize(), out.ClientMAC, nil
}

// fakeRecord derives the record answered for fakeID when there is no real
// one. It is the same for the same key and fakeID every time; the library's
// Configuration.GetFakeRecord is random on every call, so it is not used.
func (s *opaqueServer) fakeRecord(fakeID []byte) (*message.RegistrationRecord, error) {
	maskingKey, err := derive(s.key, infoFakeMasking+string(fakeID), 64)
	if err != nil {
		return nil, err
	}
	clientSeed, err := derive(s.key, infoFakeClient+string(fakeID), 64)
	if err != nil {
		return nil, err
	}
	sk := group.HashToScalar(clientSeed, []byte(dstFakeClient))
	return &message.RegistrationRecord{
		ClientPublicKey: group.Base().Multiply(sk),
		MaskingKey:      maskingKey,
		Envelope:        make([]byte, envelopeLength),
	}, nil
}

func (s *opaqueServer) FinishLogin(ke3, clientMAC []byte) error {
	k3, err := s.server.Deserialize.KE3(ke3)
	if err != nil {
		return badMessage("ke3", err)
	}
	if err := s.server.LoginFinish(k3, clientMAC); err != nil {
		return pake.ErrAuthentication
	}
	return nil
}
