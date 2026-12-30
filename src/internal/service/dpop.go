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
// request: the proof is verified and recorded once, however often it is asked
// for. It must never be logged.
type DPoP struct {
	values      []string
	method, url string
	scheme      bool

	once  sync.Once
	proof *jwt.DPoPProof
	err   error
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

// proof returns the request's verified proof, or nil with no error when the
// request sent none. Every other outcome is an error: a proof that cannot be
// verified or recorded refuses the request.
func (s *Service) proof(ctx context.Context, d *DPoP) (*jwt.DPoPProof, error) {
	if !d.Sent() {
		return nil, nil
	}
	d.once.Do(func() {
		// Once does not run again after a panic, so the refusal is in place
		// before the check: no later call may read "no proof".
		d.err = errProofUnchecked
		d.proof, d.err = s.spendProof(ctx, d)
	})
	return d.proof, d.err
}

// spendProof verifies the proof and records it, so that it works only once.
func (s *Service) spendProof(ctx context.Context, d *DPoP) (*jwt.DPoPProof, error) {
	// RFC 9449 section 4.3: exactly one proof.
	if len(d.values) != 1 {
		return nil, s.refuseProof("malformed")
	}
	p, err := jwt.VerifyDPoP(d.values[0], jwt.DPoPValidation{
		Method: d.method, URL: d.url, Now: s.opt.Clock, MaxAge: DPoPMaxAge, Leeway: DPoPLeeway,
	})
	if err != nil {
		return nil, s.refuseProof(proofReason(err))
	}
	// The key is part of the record, so that one client cannot spend another
	// client's jti.
	id := security.HashToken(p.Thumbprint + "\n" + p.ID)
	err = s.store.UseDPoPProof(ctx, id, s.now().Add(DPoPMaxAge+DPoPLeeway))
	if errors.Is(err, domain.ErrConflict) {
		return nil, s.refuseProof("replayed")
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// refuseProof logs a refusal, with its reason and nothing from the proof, and
// returns its error. It is not audited, so that a stranger cannot fill the
// audit log.
func (s *Service) refuseProof(reason string) *domain.Error {
	s.log.Info("dpop proof refused", "reason", reason)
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
