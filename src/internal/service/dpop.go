package service

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/jwt"
)

// DPoPMaxAge and DPoPLeeway are the window of a proof's iat: how old it may
// be, and how far ahead of this server's clock.
const (
	DPoPMaxAge = 60 * time.Second
	DPoPLeeway = 10 * time.Second
)

// DPoP is what one transport request said about proof of possession. The
// transport builds one per request and puts the same one in every Meta of that
// request: the proof is verified once and recorded at most once, however often
// it is asked for. It must never be logged.
type DPoP struct {
	// RequestID names the request in the log of a refused proof. Set it
	// before the object is shared.
	RequestID string

	values      []string
	method, url string
	scheme      bool

	verifyOnce sync.Once
	// unrecorded passed verification but nothing says it was not used before:
	// only spendProof may read it.
	unrecorded *jwt.DPoPProof
	verifyErr  error

	recordOnce sync.Once
	proof      *jwt.DPoPProof
	err        error
}

// NewDPoP takes every DPoP header or metadata value of the request, the method
// and URL a proof must name, and whether the credential came as
// "Authorization: DPoP …".
func NewDPoP(values []string, method, url string, scheme bool) *DPoP {
	return &DPoP{values: slices.Clone(values), method: method, url: url, scheme: scheme}
}

// Sent reports whether the request carried a proof, good or not.
func (d *DPoP) Sent() bool { return d != nil && len(d.values) > 0 }

// Scheme reports whether the credential came under the DPoP scheme.
func (d *DPoP) Scheme() bool { return d != nil && d.scheme }

var errProofUnchecked = errors.New("service: the DPoP proof was not checked")

// proof returns the request's proof, verified and recorded, or nil with no
// error when the request sent none. Every other outcome is an error: a proof
// that cannot be verified or recorded refuses the request. It is the only way
// to a proof's content, so whatever is minted or accepted on a proof comes
// after its record.
func (s *Service) proof(ctx context.Context, d *DPoP) (*jwt.DPoPProof, error) {
	if !d.Sent() {
		return nil, nil
	}
	d.recordOnce.Do(func() {
		// Once does not run again after a panic, so the refusal is in place
		// first: no later call may read "no proof".
		d.err = errProofUnchecked
		d.proof, d.err = s.spendProof(ctx, d)
	})
	return d.proof, d.err
}

// checkProof verifies the request's proof, if it sent one, and writes nothing.
// It is for refusing a bad proof before anything is looked up. It returns no
// proof, and passing it accepts nothing: a replay is only found by proof.
func (s *Service) checkProof(d *DPoP) error {
	if !d.Sent() {
		return nil
	}
	d.verifyOnce.Do(func() {
		d.verifyErr = errProofUnchecked
		d.unrecorded, d.verifyErr = s.verifyProof(d)
	})
	return d.verifyErr
}

// verifyProof checks everything about the proof that needs no storage.
func (s *Service) verifyProof(d *DPoP) (*jwt.DPoPProof, error) {
	// RFC 9449 section 4.3: exactly one proof.
	if len(d.values) != 1 {
		return nil, s.refuseProof(d, "malformed")
	}
	p, err := jwt.VerifyDPoP(d.values[0], jwt.DPoPValidation{
		Method: d.method, URL: d.url, Now: s.opt.Clock, MaxAge: DPoPMaxAge, Leeway: DPoPLeeway,
	})
	if err != nil {
		return nil, s.refuseProof(d, proofReason(err))
	}
	return p, nil
}

// spendProof records the verified proof, so that it works only once.
func (s *Service) spendProof(ctx context.Context, d *DPoP) (*jwt.DPoPProof, error) {
	if err := s.checkProof(d); err != nil {
		return nil, err
	}
	p := d.unrecorded
	// The key is part of the record, so that one client cannot spend another
	// client's jti.
	id := security.HashToken(p.Thumbprint + "\n" + p.ID)
	err := s.store.UseDPoPProof(ctx, id, s.now().Add(DPoPMaxAge+DPoPLeeway))
	if errors.Is(err, domain.ErrConflict) {
		return nil, s.refuseProof(d, "replayed")
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// refuseProof logs a refusal, with its reason and nothing from the proof, and
// returns its error. It is not audited, so that a stranger cannot fill the
// audit log.
func (s *Service) refuseProof(d *DPoP, reason string) *domain.Error {
	s.log.Info("dpop proof refused", "reason", reason, "request_id", d.RequestID)
	return proofError(reason)
}

// proofError is domain.ErrInvalidDPoPProof with the reason in its details.
func proofError(reason string) *domain.Error {
	e := *domain.ErrInvalidDPoPProof
	e.Details = map[string]string{"reason": reason}
	return &e
}

// proofReason names the check of jwt.VerifyDPoP that failed.
func proofReason(err error) string {
	switch {
	case errors.Is(err, jwt.ErrDPoPAlgorithm):
		return "algorithm"
	case errors.Is(err, jwt.ErrDPoPKey):
		return "key"
	case errors.Is(err, jwt.ErrDPoPSignature):
		return "signature"
	case errors.Is(err, jwt.ErrDPoPMethod):
		return "method"
	case errors.Is(err, jwt.ErrDPoPURL):
		return "url"
	case errors.Is(err, jwt.ErrDPoPTime):
		return "time"
	default:
		return "malformed"
	}
}
