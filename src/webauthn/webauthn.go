// Package webauthn verifies WebAuthn registration and sign-in responses for
// Chabi's core, using github.com/go-webauthn/webauthn. It lives in a module
// of its own so that the core stays free of third-party code; the core sees
// it only as a fido.Verifier.
//
// It accepts the "none" attestation format and any statement the library can
// verify (such as "packed" self-attestation) without judging whether the
// authenticator is trustworthy: there is no metadata service and no list of
// trusted roots. User presence is always required; user verification is
// reported, not required. Cross-origin (iframe) calls are refused.
package webauthn

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/rabbicse/chabi/src/internal/fido"
)

// maxCredentialIDLength is the longest credential ID WebAuthn allows.
const maxCredentialIDLength = 1023

// androidOriginPrefix starts the origin an Android app's calls carry.
const androidOriginPrefix = "android:apk-key-hash:"

// params are the algorithms a new credential may use (fido.Algorithms).
var params = func() []protocol.CredentialParameter {
	p := make([]protocol.CredentialParameter, 0, len(fido.Algorithms))
	for _, alg := range fido.Algorithms {
		p = append(p, protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType,
			Algorithm: webauthncose.COSEAlgorithmIdentifier(alg)})
	}
	return p
}()

// transports are the transport names kept from a registration response.
var transports = []string{"usb", "nfc", "ble", "smart-card", "hybrid", "internal"}

type verifier struct{}

// New returns the verifier. It holds no state and is safe for concurrent use.
func New() fido.Verifier { return verifier{} }

// origins splits the RP's origins into the web origins and the opaque
// (Android app) origins the library takes separately. An http origin is
// kept only when both it and the RP ID are localhost, so a misconfigured
// application cannot make WebAuthn accept a page served without TLS.
// Anything else is dropped.
func origins(rp fido.RP) (web, opaque []string) {
	for _, o := range rp.Origins {
		switch {
		case strings.HasPrefix(o, "https://"):
			web = append(web, o)
		case strings.HasPrefix(o, "http://"):
			if u, err := url.Parse(o); err == nil && rp.ID == "localhost" && u.Hostname() == "localhost" {
				web = append(web, o)
			}
		case strings.HasPrefix(o, androidOriginPrefix) && len(o) > len(androidOriginPrefix):
			opaque = append(opaque, o)
		}
	}
	return web, opaque
}

// VerifyRegistration checks a navigator.credentials.create() response.
//
// userHandle is not part of a registration response (the authenticator
// returns it only when signing in), so it is ignored: the core ties the
// registration to its user through the challenge it issued.
func (verifier) VerifyRegistration(rp fido.RP, challenge, _ []byte, response []byte) (*fido.Credential, error) {
	if len(challenge) == 0 || rp.ID == "" {
		return nil, fido.ErrBadResponse
	}
	p, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, fido.ErrBadResponse
	}
	web, opaque := origins(rp)
	if _, err := p.Verify(base64.RawURLEncoding.EncodeToString(challenge), rp.ID, web, opaque, nil,
		protocol.TopOriginExplicitVerificationMode, false /* cross-origin */, false /* user verification */, true, /* user presence */
		nil /* no metadata service */, params, protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return nil, fido.ErrBadResponse
	}
	auth := p.Response.AttestationObject.AuthData
	// The library has checked that rawId is the attested credential ID.
	if len(p.RawID) == 0 || len(p.RawID) > maxCredentialIDLength || len(auth.AttData.CredentialPublicKey) == 0 {
		return nil, fido.ErrBadResponse
	}
	var kept []string
	for _, t := range p.Response.Transports {
		if s := string(t); slices.Contains(transports, s) && !slices.Contains(kept, s) {
			kept = append(kept, s)
		}
	}
	return &fido.Credential{
		ID:             bytes.Clone(p.RawID),
		PublicKey:      bytes.Clone(auth.AttData.CredentialPublicKey),
		AAGUID:         bytes.Clone(auth.AttData.AAGUID),
		SignCount:      auth.Counter,
		Transports:     kept,
		BackupEligible: auth.Flags.HasBackupEligible(),
		BackupState:    auth.Flags.HasBackupState(),
		UserVerified:   auth.Flags.HasUserVerified(),
	}, nil
}

// VerifyAssertion checks a navigator.credentials.get() response made with
// the stored credential.
func (verifier) VerifyAssertion(rp fido.RP, challenge []byte, stored fido.Credential, response []byte) (uint32, bool, error) {
	if len(challenge) == 0 || rp.ID == "" || len(stored.ID) == 0 {
		return 0, false, fido.ErrBadResponse
	}
	p, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return 0, false, fido.ErrBadResponse
	}
	// The library checks the signature with the key it is given; it is up to
	// us that the response names the credential that key belongs to.
	if len(p.RawID) > maxCredentialIDLength || !bytes.Equal(p.RawID, stored.ID) {
		return 0, false, fido.ErrBadResponse
	}
	web, opaque := origins(rp)
	if err := p.Verify(base64.RawURLEncoding.EncodeToString(challenge), rp.ID, "" /* no AppID */, web, opaque, nil,
		protocol.TopOriginExplicitVerificationMode, false /* cross-origin */, false /* user verification */, true, /* user presence */
		stored.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return 0, false, fido.ErrBadResponse
	}
	auth := p.Response.AuthenticatorData
	return auth.Counter, auth.Flags.HasUserVerified(), nil
}

// VerifyPasskey checks a navigator.credentials.get() response for a sign-in
// with a passkey alone, made with the stored credential. It checks what
// VerifyAssertion checks, and also returns the backup flags and the user
// handle. As there, user verification is reported, not required.
func (verifier) VerifyPasskey(rp fido.RP, challenge []byte, stored fido.Credential, response []byte) (*fido.Assertion, error) {
	if len(challenge) == 0 || rp.ID == "" || len(stored.ID) == 0 {
		return nil, fido.ErrBadResponse
	}
	p, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, fido.ErrBadResponse
	}
	if len(p.RawID) > maxCredentialIDLength || !bytes.Equal(p.RawID, stored.ID) {
		return nil, fido.ErrBadResponse
	}
	web, opaque := origins(rp)
	if err := p.Verify(base64.RawURLEncoding.EncodeToString(challenge), rp.ID, "" /* no AppID */, web, opaque, nil,
		protocol.TopOriginExplicitVerificationMode, false /* cross-origin */, false /* user verification */, true, /* user presence */
		stored.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return nil, fido.ErrBadResponse
	}
	auth := p.Response.AuthenticatorData
	var handle []byte
	if len(p.Response.UserHandle) > 0 {
		handle = bytes.Clone(p.Response.UserHandle)
	}
	return &fido.Assertion{
		SignCount:      auth.Counter,
		UserVerified:   auth.Flags.HasUserVerified(),
		BackupEligible: auth.Flags.HasBackupEligible(),
		BackupState:    auth.Flags.HasBackupState(),
		UserHandle:     handle,
	}, nil
}
