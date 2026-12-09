// Package fidotest is a fido.Verifier for tests. It checks no signatures:
// it only compares what a fake response says with what was issued.
package fidotest

import (
	"encoding/base64"
	"encoding/json"
	"slices"

	"github.com/rabbicse/chabi/src/internal/fido"
)

type fake struct {
	Challenge      string `json:"challenge"`
	Origin         string `json:"origin"`
	SignCount      uint32 `json:"sign_count"`
	UserVerified   bool   `json:"user_verified"`
	UserHandle     string `json:"user_handle,omitempty"` // base64url
	BackupEligible bool   `json:"backup_eligible,omitempty"`
	BackupState    bool   `json:"backup_state,omitempty"`
	CredProps      *bool  `json:"cred_props,omitempty"`
}

type response struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// ClientExtensionResults is where a browser puts credProps, which
	// fido.ReportedDiscoverable reads.
	ClientExtensionResults *extensionResults `json:"clientExtensionResults,omitempty"`
	Fake                   fake              `json:"fake"`
}

type extensionResults struct {
	CredProps struct {
		RK bool `json:"rk"`
	} `json:"credProps"`
}

// Verifier implements fido.Verifier without signatures.
type Verifier struct {
	// OnVerify, if set, is called inside every verification, so a test can
	// check what happened before it.
	OnVerify func()
}

func (v Verifier) parse(rp fido.RP, challenge, raw []byte) (*response, error) {
	if v.OnVerify != nil {
		v.OnVerify()
	}
	var r response
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fido.ErrBadResponse
	}
	if r.Fake.Challenge != base64.RawURLEncoding.EncodeToString(challenge) || !slices.Contains(rp.Origins, r.Fake.Origin) {
		return nil, fido.ErrBadResponse
	}
	return &r, nil
}

// VerifyRegistration accepts a response made by Registration.
func (v Verifier) VerifyRegistration(rp fido.RP, challenge, userHandle, raw []byte) (*fido.Credential, error) {
	r, err := v.parse(rp, challenge, raw)
	if err != nil {
		return nil, err
	}
	id, err := fido.ResponseID(raw)
	if err != nil {
		return nil, err
	}
	return &fido.Credential{ID: id, PublicKey: append([]byte("pub:"), id...), SignCount: r.Fake.SignCount,
		UserVerified: r.Fake.UserVerified, BackupEligible: r.Fake.BackupEligible, BackupState: r.Fake.BackupState}, nil
}

// VerifyAssertion accepts a response made by Assertion for the stored key.
func (v Verifier) VerifyAssertion(rp fido.RP, challenge []byte, stored fido.Credential, raw []byte) (uint32, bool, error) {
	r, err := v.parse(rp, challenge, raw)
	if err != nil {
		return 0, false, err
	}
	id, err := fido.ResponseID(raw)
	if err != nil || !slices.Equal(id, stored.ID) {
		return 0, false, fido.ErrBadResponse
	}
	return r.Fake.SignCount, r.Fake.UserVerified, nil
}

// VerifyPasskey accepts a response made by Passkey.Assertion (or Assertion)
// for the stored key.
func (v Verifier) VerifyPasskey(rp fido.RP, challenge []byte, stored fido.Credential, raw []byte) (*fido.Assertion, error) {
	r, err := v.parse(rp, challenge, raw)
	if err != nil {
		return nil, err
	}
	id, err := fido.ResponseID(raw)
	if err != nil || !slices.Equal(id, stored.ID) {
		return nil, fido.ErrBadResponse
	}
	var handle []byte
	if r.Fake.UserHandle != "" {
		if handle, err = base64.RawURLEncoding.DecodeString(r.Fake.UserHandle); err != nil {
			return nil, fido.ErrBadResponse
		}
	}
	return &fido.Assertion{SignCount: r.Fake.SignCount, UserVerified: r.Fake.UserVerified,
		BackupEligible: r.Fake.BackupEligible, BackupState: r.Fake.BackupState, UserHandle: handle}, nil
}

func build(credID []byte, f fake) []byte {
	r := response{ID: base64.RawURLEncoding.EncodeToString(credID), Type: "public-key", Fake: f}
	if f.CredProps != nil {
		r.ClientExtensionResults = &extensionResults{}
		r.ClientExtensionResults.CredProps.RK = *f.CredProps
	}
	b, _ := json.Marshal(r)
	return b
}

// Registration makes the response a browser would send for opts.
func Registration(origin string, opts fido.CreationOptions, credID []byte) []byte {
	return build(credID, fake{Challenge: opts.Challenge, Origin: origin, UserVerified: true})
}

// Assertion makes the response a browser would send for opts.
func Assertion(origin string, opts fido.RequestOptions, credID []byte, signCount uint32) []byte {
	return build(credID, fake{Challenge: opts.Challenge, Origin: origin, SignCount: signCount, UserVerified: true})
}

// Passkey describes the answers of a fake passkey. The user is verified
// unless NoUV is set.
type Passkey struct {
	Origin             string
	Challenge          string // as in the options, base64url
	CredID, UserHandle []byte
	SignCount          uint32
	NoUV               bool
	BackupEligible     bool
	BackupState        bool
	// CredProps, if set, is reported as credProps.rk by Registration.
	CredProps *bool
}

func (p Passkey) fake() fake {
	return fake{Challenge: p.Challenge, Origin: p.Origin, SignCount: p.SignCount, UserVerified: !p.NoUV,
		BackupEligible: p.BackupEligible, BackupState: p.BackupState}
}

// Registration makes the response a browser would send when adding p.
func (p Passkey) Registration() []byte {
	f := p.fake()
	f.CredProps = p.CredProps
	return build(p.CredID, f)
}

// Assertion makes the response a browser would send when signing in with p.
func (p Passkey) Assertion() []byte {
	f := p.fake()
	f.UserHandle = base64.RawURLEncoding.EncodeToString(p.UserHandle)
	return build(p.CredID, f)
}
