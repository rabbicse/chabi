// Package softkey is a software authenticator for tests. It answers the
// options Chabi sends with the JSON a browser would post back, signed with a
// private key it keeps in memory.
//
// It is a test authenticator, not for production use: its keys are not
// protected in any way, and it does whatever its fields say, including
// making responses no real authenticator would make.
package softkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"

	"github.com/rabbicse/chabi/src/internal/fido"
)

// Alg is a COSE algorithm number.
type Alg int

const (
	ES256 Alg = -7
	EdDSA Alg = -8
	// ES512 is one Chabi does not accept, for tests that it is refused.
	ES512 Alg = -36
	RS256 Alg = -257
)

// Authenticator data flags.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// Key is one credential on a software authenticator. Change its fields
// between calls to make the responses a test needs.
type Key struct {
	Alg Alg
	// Format is the attestation format of Create: "none", or "packed" with
	// self-attestation (signed with the credential's own key).
	Format       string
	SignCount    uint32
	UserPresent  bool
	UserVerified bool
	// NoCounter makes Get leave SignCount alone, as authenticators that
	// keep no counter do (they report 0 every time).
	NoCounter      bool
	BackupEligible bool
	BackupState    bool
	CredentialID   []byte
	AAGUID         []byte
	Transports     []string
	// UserHandle, if set, is returned by Get, as a discoverable credential
	// returns the handle it was created with.
	UserHandle []byte
	// CredProps, if set, is reported by Create as the credProps extension's
	// rk (whether the credential is discoverable).
	CredProps *bool
	// EditClientData, if set, may change the client data before it is
	// encoded and signed, to make a response a browser would not.
	EditClientData func(clientData map[string]any)

	priv crypto.Signer
}

// New makes a key with a new private key, a random 32-byte credential ID
// and AAGUID, the "none" attestation format, user presence and
// verification, and the "usb" transport.
func New(alg Alg) *Key {
	k := &Key{Alg: alg, Format: "none", UserPresent: true, UserVerified: true,
		CredentialID: random(32), AAGUID: random(16), Transports: []string{"usb"}}
	var err error
	switch alg {
	case ES256:
		k.priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ES512:
		k.priv, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case EdDSA:
		_, k.priv, err = ed25519.GenerateKey(rand.Reader)
	case RS256:
		k.priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		panic(fmt.Sprintf("softkey: unsupported algorithm %d", alg))
	}
	if err != nil {
		panic(err)
	}
	return k
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

var b64 = base64.RawURLEncoding

// Create answers creation options as navigator.credentials.create would for
// origin, and returns the PublicKeyCredential in its toJSON() form.
func (k *Key) Create(origin string, opts fido.CreationOptions) ([]byte, error) {
	clientData, err := k.clientData("webauthn.create", opts.Challenge, origin)
	if err != nil {
		return nil, err
	}
	cose, err := k.coseKey()
	if err != nil {
		return nil, err
	}
	authData := k.authData(opts.RP.ID, flagAT)
	authData = append(authData, k.AAGUID...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(k.CredentialID)))
	authData = append(authData, k.CredentialID...)
	authData = append(authData, cose...)

	stmt := map[string]any{}
	switch k.Format {
	case "none":
	case "packed":
		sig, err := k.sign(authData, clientData)
		if err != nil {
			return nil, err
		}
		stmt = map[string]any{"alg": int(k.Alg), "sig": sig}
	default:
		return nil, fmt.Errorf("softkey: unsupported format %q", k.Format)
	}
	attObj, err := cbor.Marshal(map[string]any{"fmt": k.Format, "attStmt": stmt, "authData": authData})
	if err != nil {
		return nil, err
	}
	ext := map[string]any{}
	if k.CredProps != nil {
		ext["credProps"] = map[string]any{"rk": *k.CredProps}
	}
	return k.credential(map[string]any{
		"clientDataJSON":    b64.EncodeToString(clientData),
		"attestationObject": b64.EncodeToString(attObj),
		"transports":        k.Transports,
	}, ext)
}

// Get answers request options as navigator.credentials.get would for
// origin, and returns the PublicKeyCredential in its toJSON() form. It adds
// one to SignCount first unless NoCounter is set.
func (k *Key) Get(origin string, opts fido.RequestOptions) ([]byte, error) {
	if !k.NoCounter {
		k.SignCount++
	}
	clientData, err := k.clientData("webauthn.get", opts.Challenge, origin)
	if err != nil {
		return nil, err
	}
	authData := k.authData(opts.RPID, 0)
	sig, err := k.sign(authData, clientData)
	if err != nil {
		return nil, err
	}
	response := map[string]any{
		"clientDataJSON":    b64.EncodeToString(clientData),
		"authenticatorData": b64.EncodeToString(authData),
		"signature":         b64.EncodeToString(sig),
	}
	if len(k.UserHandle) > 0 {
		response["userHandle"] = b64.EncodeToString(k.UserHandle)
	}
	return k.credential(response, map[string]any{})
}

func (k *Key) clientData(typ, challenge, origin string) ([]byte, error) {
	cd := map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false}
	if k.EditClientData != nil {
		k.EditClientData(cd)
	}
	return json.Marshal(cd)
}

// authData returns the RP ID hash, the flags and the counter.
func (k *Key) authData(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	if k.UserPresent {
		flags |= flagUP
	}
	if k.UserVerified {
		flags |= flagUV
	}
	if k.BackupEligible {
		flags |= flagBE
	}
	if k.BackupState {
		flags |= flagBS
	}
	b := append(h[:], flags)
	return binary.BigEndian.AppendUint32(b, k.SignCount)
}

// sign signs authData followed by the hash of the client data, as both
// assertions and packed attestation statements do.
func (k *Key) sign(authData, clientData []byte) ([]byte, error) {
	h := sha256.Sum256(clientData)
	msg := append(append([]byte{}, authData...), h[:]...)
	switch priv := k.priv.(type) {
	case *rsa.PrivateKey:
		d := sha256.Sum256(msg)
		return rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d[:])
	case ed25519.PrivateKey:
		return ed25519.Sign(priv, msg), nil
	case *ecdsa.PrivateKey:
		var digest []byte
		if k.Alg == ES512 {
			d := crypto.SHA512.New()
			d.Write(msg)
			digest = d.Sum(nil)
		} else {
			d := sha256.Sum256(msg)
			digest = d[:]
		}
		return ecdsa.SignASN1(rand.Reader, priv, digest)
	}
	return nil, fmt.Errorf("softkey: no private key")
}

// coseKey returns the public key as a COSE_Key.
func (k *Key) coseKey() ([]byte, error) {
	switch priv := k.priv.(type) {
	case *rsa.PrivateKey:
		return cbor.Marshal(map[int]any{1: 3, 3: int(k.Alg), -1: priv.N.Bytes(), -2: big.NewInt(int64(priv.E)).Bytes()})
	case ed25519.PrivateKey:
		return cbor.Marshal(map[int]any{1: 1, 3: int(k.Alg), -1: 6, -2: []byte(priv.Public().(ed25519.PublicKey))})
	case *ecdsa.PrivateKey:
		raw, err := priv.PublicKey.ECDH()
		if err != nil {
			return nil, err
		}
		pt := raw.Bytes()[1:] // uncompressed point without the 0x04 prefix
		n := len(pt) / 2
		crv := 1
		if k.Alg == ES512 {
			crv = 3
		}
		return cbor.Marshal(map[int]any{1: 2, 3: int(k.Alg), -1: crv, -2: pt[:n], -3: pt[n:]})
	}
	return nil, fmt.Errorf("softkey: no private key")
}

func (k *Key) credential(response, extensionResults map[string]any) ([]byte, error) {
	id := b64.EncodeToString(k.CredentialID)
	return json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key",
		"authenticatorAttachment": "cross-platform",
		"clientExtensionResults":  extensionResults,
		"response":                response,
	})
}
