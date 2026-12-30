package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Idempotency key policy.
const (
	idempotencyKeyMax   = 255
	idempotencyLifetime = 24 * time.Hour
	idempotencyLease    = 60 * time.Second
	// idempotencyCompleteRetries is how many more times a create that
	// succeeded tries to mark its key done after an error.
	idempotencyCompleteRetries = 2
)

// The operations that take an idempotency key.
const (
	opTenantCreate      = "tenant.create"
	opApplicationCreate = "application.create"
	opUserCreate        = "user.create"
	opPermissionCreate  = "permission.create"
	opRoleCreate        = "role.create"
	opUserFieldCreate   = "user_field.create"
)

var (
	errIdempotencyKeyReused = domain.E(domain.KindUnprocessable, "idempotency_key_reused",
		"this idempotency key was used with a different request")
	errIdempotencyKeyInUse = domain.E(domain.KindConflict, "idempotency_key_in_use",
		"a request with this idempotency key is still in progress; try again later")
)

// validIdempotencyKey reports whether k is 1-255 bytes, each a visible ASCII
// character (0x21-0x7E).
func validIdempotencyKey(k string) bool {
	if len(k) == 0 || len(k) > idempotencyKeyMax {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7E {
			return false
		}
	}
	return true
}

// idempotencyID is the record ID of a key: a hash of who used it, in which
// tenant, on which operation, and the key itself, so that one caller's key
// never replays another's create. The raw key is not stored.
func idempotencyID(m Meta, tenantID, op string) string {
	sum := sha256.Sum256([]byte(m.ActorType + "\x00" + m.ActorID + "\x00" + tenantID + "\x00" + op + "\x00" + m.IdempotencyKey))
	return hex.EncodeToString(sum[:])
}

// fingerprint is the hash of a create's input. Callers clear any password
// first: the record must not hold anything derived from one.
func fingerprint(input any) string {
	b, err := json.Marshal(input)
	if err != nil {
		// The inputs are plain structs; this cannot happen.
		panic("service: cannot fingerprint the request: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// idempotent runs create under m.IdempotencyKey. Without a key it just runs
// create. With one, it reserves the key for (caller, tenantID, op): a key
// already done with the same input calls replay with the created resource's
// ID instead, and sets *m.Replayed; a key done with other input is
// idempotency_key_reused; a key another request holds is
// idempotency_key_in_use. A create that fails releases the key, so a
// corrected retry can use it.
func (s *Service) idempotent(ctx context.Context, m Meta, op, tenantID string, input any,
	create func() (resourceID string, err error), replay func(resourceID string) error) error {
	if m.IdempotencyKey == "" {
		_, err := create()
		return err
	}
	if !validIdempotencyKey(m.IdempotencyKey) {
		return domain.Invalid("idempotency_key", "must be 1-255 visible ASCII characters")
	}
	// Keys are scoped to the caller; without one, every anonymous request
	// would share a scope.
	if m.ActorType == "" || m.ActorID == "" {
		return domain.Invalid("idempotency_key", "needs an authenticated caller")
	}
	now := s.now()
	rec := &domain.IdempotencyRecord{
		ID: idempotencyID(m, tenantID, op), Fingerprint: fingerprint(input),
		State: domain.IdempotencyPending, Token: hex.EncodeToString(security.RandomBytes(16)),
		LeaseUntil: now.Add(idempotencyLease), CreatedAt: now, ExpiresAt: now.Add(idempotencyLifetime),
	}
	existing, err := s.store.ReserveIdempotencyKey(ctx, rec, now)
	if err != nil {
		return err
	}
	if existing != nil {
		if existing.State != domain.IdempotencyDone {
			return errIdempotencyKeyInUse
		}
		if existing.Fingerprint != rec.Fingerprint {
			return errIdempotencyKeyReused
		}
		if err := replay(existing.ResourceID); err != nil {
			return err
		}
		if m.Replayed != nil {
			*m.Replayed = true
		}
		return nil
	}

	// The key is ours. Unless the create succeeds, release it, even if
	// create panics.
	bg := context.WithoutCancel(ctx)
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		if err := s.store.ReleaseIdempotencyKey(bg, rec.ID, rec.Token); err != nil {
			s.log.Error("idempotency key not released", "operation", op, "error", err)
		}
	}()
	id, err := create()
	if err != nil {
		return err
	}
	succeeded = true
	// A failure other than a stale token may be passing, so try again (as
	// the same holder) before leaving the record pending until its lease
	// ends, after which a retry could create a second resource.
	err = s.store.CompleteIdempotencyKey(bg, rec.ID, rec.Token, id)
	for i := 0; i < idempotencyCompleteRetries && err != nil && !errors.Is(err, store.ErrStale); i++ {
		err = s.store.CompleteIdempotencyKey(bg, rec.ID, rec.Token, id)
	}
	if err != nil {
		// The resource exists; it is the caller's answer either way. A stale
		// token means the lease ran out and another request took the key
		// over.
		if errors.Is(err, store.ErrStale) {
			s.log.Warn("idempotency key taken over before the create finished", "operation", op, "resource_id", id)
		} else {
			s.log.Error("idempotency key not completed", "operation", op, "resource_id", id, "error", err)
		}
	}
	return nil
}
