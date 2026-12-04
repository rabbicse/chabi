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
	Challenge    string `json:"challenge"`
	Origin       string `json:"origin"`
	SignCount    uint32 `json:"sign_count"`
	UserVerified bool   `json:"user_verified"`
}

type response struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Fake fake   `json:"fake"`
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
		UserVerified: r.Fake.UserVerified}, nil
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

func build(origin, challenge string, credID []byte, signCount uint32) []byte {
	b, _ := json.Marshal(response{ID: base64.RawURLEncoding.EncodeToString(credID), Type: "public-key",
		Fake: fake{Challenge: challenge, Origin: origin, SignCount: signCount, UserVerified: true}})
	return b
}

// Registration makes the response a browser would send for opts.
func Registration(origin string, opts fido.CreationOptions, credID []byte) []byte {
	return build(origin, opts.Challenge, credID, 0)
}

// Assertion makes the response a browser would send for opts.
func Assertion(origin string, opts fido.RequestOptions, credID []byte, signCount uint32) []byte {
	return build(origin, opts.Challenge, credID, signCount)
}
