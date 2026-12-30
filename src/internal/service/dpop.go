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
	// only spendProof may use it, and checkKey and checkBinding to refuse a
	// proof before spendProof.
	unrecorded *jwt.DPoPProof
	verifyErr  error

	recordOnce sync.Once
	proof      *jwt.DPoPProof
	err        error

	logOnce sync.Once // one line per request, however often it is refused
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
// that cannot be verified or recorded refuses the request. Whatever is minted
// or accepted on a proof must come after this call: checkKey and checkBinding
// read the proof before it is recorded, but only to refuse it.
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

// checkKey is checkProof for a proof that must be by the key with thumbprint
// jkt. The request must have sent one. It writes nothing and accepts nothing.
func (s *Service) checkKey(d *DPoP, jkt string) error {
	if err := s.checkProof(d); err != nil {
		return err
	}
	if !security.ConstantTimeEqual(d.unrecorded.Thumbprint, jkt) {
		return s.refuseProof(d, "key_mismatch")
	}
	return nil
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

// refuseProof logs the first refusal of a request, with its reason and nothing
// from the proof, and returns its error. It is not audited, so that a stranger
// cannot fill the audit log.
func (s *Service) refuseProof(d *DPoP, reason string) *domain.Error {
	// A nil d means that the transport built none.
	if d == nil {
		d = &DPoP{}
	}
	d.logOnce.Do(func() {
		s.log.Info("dpop proof refused", "reason", reason, "request_id", d.RequestID)
	})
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

// The token_type of an access token.
const (
	TokenTypeBearer = "Bearer"
	TokenTypeDPoP   = "DPoP"
)

// issuanceKey is the rule for minting: it returns the thumbprint the tokens
// are to be bound to, "" for bearer tokens. boundTo is the thumbprint of the
// refresh token being rotated, "" everywhere else.
//
//	proof in the request | app requires one | boundTo        | result
//	none                 | no               | ""             | bearer
//	none                 | yes              | any            | missing
//	none                 | any              | set            | missing
//	invalid or replayed  | any              | any            | its reason
//	valid                | any              | "" or the same | its thumbprint
//	valid                | any              | another        | key_mismatch
//
// A bad proof is an error even when the application does not require one: a
// request that carries a proof never gets a bearer token. The proof is
// recorded here, once its key fits, so that another key writes nothing.
func (s *Service) issuanceKey(ctx context.Context, app *domain.Application, m Meta, boundTo string) (string, error) {
	if err := s.checkIssuanceKey(app, m, boundTo); err != nil {
		return "", err
	}
	if !m.DPoP.Sent() {
		return "", nil
	}
	p, err := s.proof(ctx, m.DPoP)
	if err != nil {
		return "", err
	}
	return p.Thumbprint, nil
}

// checkIssuanceKey is every row of issuanceKey's table but "replayed". It
// writes nothing and allows nothing by itself.
func (s *Service) checkIssuanceKey(app *domain.Application, m Meta, boundTo string) error {
	if boundTo == "" {
		return s.checkIssuance(app, m)
	}
	if !m.DPoP.Sent() {
		return s.refuseProof(m.DPoP, "missing")
	}
	return s.checkKey(m.DPoP, boundTo)
}

// checkIssuance is what can be refused before anything is looked up or spent:
// a proof that is required and missing, or one that does not verify. It writes
// nothing and allows nothing by itself; issuanceKey decides.
func (s *Service) checkIssuance(app *domain.Application, m Meta) error {
	if m.DPoP.Sent() {
		return s.checkProof(m.DPoP)
	}
	if app.RequireDPoP {
		return s.refuseProof(m.DPoP, "missing")
	}
	return nil
}

// binding is the cnf claim and token_type of an access token bound to jkt, or
// of a bearer token when jkt is "".
func binding(jkt string) (*jwt.Confirmation, string) {
	if jkt == "" {
		return nil, TokenTypeBearer
	}
	return &jwt.Confirmation{JKT: jkt}, TokenTypeDPoP
}

// boundKey is the thumbprint an access token is bound to, or "".
func boundKey(c *jwt.Claims) string {
	if c.Confirmation == nil {
		return ""
	}
	return c.Confirmation.JKT
}

// checkBinding is the rule for accepting an access token on Chabi's own API. c
// are the token's claims.
//
//	token   | request                               | result
//	unbound | Bearer scheme; any proof is not read  | accepted
//	unbound | DPoP scheme                           | invalid_token
//	bound   | Bearer scheme, or no proof            | missing
//	bound   | proof invalid or replayed             | its reason
//	bound   | proof by another key                  | key_mismatch
//	bound   | proof without this token's hash (ath) | token
//	bound   | proof by its key, with its hash       | accepted
//
// The proof is compared with the token before it is recorded, so that one that
// does not fit writes nothing, and recorded before the token is accepted.
func (s *Service) checkBinding(ctx context.Context, c *jwt.Claims, accessToken string, m Meta) error {
	jkt := boundKey(c)
	if jkt == "" {
		if m.DPoP.Scheme() {
			return domain.ErrInvalidToken
		}
		return nil
	}
	if !m.DPoP.Scheme() || !m.DPoP.Sent() {
		return s.refuseProof(m.DPoP, "missing")
	}
	if err := s.checkKey(m.DPoP, jkt); err != nil {
		return err
	}
	if !m.DPoP.unrecorded.Matches(accessToken) {
		return s.refuseProof(m.DPoP, "token")
	}
	_, err := s.proof(ctx, m.DPoP)
	return err
}

// bindingMetadata adds dpop_jkt to the audit metadata of an issuance when the
// tokens are bound, and returns md as it is when they are not.
func (s *Service) bindingMetadata(ctx context.Context, md map[string]string, m Meta, t *Tokens) map[string]string {
	if t.TokenType != TokenTypeDPoP {
		return md
	}
	// The request's proof, as already recorded: it costs nothing.
	p, err := s.proof(ctx, m.DPoP)
	if err != nil || p == nil {
		return md
	}
	if md == nil {
		md = map[string]string{}
	}
	md["dpop_jkt"] = p.Thumbprint
	return md
}
