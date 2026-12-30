package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// A tenant's policy can only make sign-in stricter than the server's own
// limits (CHABI_PASSWORD_MIN_LENGTH, CHABI_MAX_FAILED_LOGINS,
// CHABI_LOCKOUT_DURATION). A stored 0 means "follow the server". The values a
// tenant can store are bounded by the limits below; the values enforced are
// always the stricter of the stored value and the server's, so a server limit
// raised after a tenant stored a value wins without rewriting the record.

const (
	// maxPolicyPasswordMinLength is the longest minimum a tenant can ask
	// for, unless the server's own minimum is longer.
	maxPolicyPasswordMinLength = 128
	// minPolicyMaxFailedLogins is the lowest threshold a tenant can ask for,
	// unless the server's own threshold is lower.
	minPolicyMaxFailedLogins = 3
	// maxPolicyLockoutSeconds is the longest lockout a tenant can ask for,
	// unless the server's own lockout is longer.
	maxPolicyLockoutSeconds = 86400
)

// policy is a tenant's effective policy: what sign-in enforces.
type policy struct {
	// MFARequired is domain.MFARequiredOff, MFARequiredAdmins or
	// MFARequiredAll, never another value.
	MFARequired       string
	PasswordMinLength int
	MaxFailedLogins   int
	Lockout           time.Duration
	// SignUp is domain.SignUpOpen or SignUpInvited, never another value.
	SignUp string
}

// effectivePolicy is the policy enforced for t: the stricter of t's stored
// values and the server's. An mfa_required value this version does not know
// counts as all, and such a sign_up value as invited, so an unknown rule fails
// closed.
func (s *Service) effectivePolicy(t *domain.Tenant) policy {
	p := policy{
		MFARequired:       domain.MFARequiredAll,
		PasswordMinLength: max(s.opt.PasswordMinLength, t.PasswordMinLength),
		MaxFailedLogins:   s.opt.MaxFailedLogins,
		Lockout:           max(s.opt.LockoutDuration, time.Duration(t.LockoutSeconds)*time.Second),
		SignUp:            domain.SignUpInvited,
	}
	switch t.SignUp {
	case "", domain.SignUpOpen:
		p.SignUp = domain.SignUpOpen
	}
	switch t.MFARequired {
	case "", domain.MFARequiredOff:
		p.MFARequired = domain.MFARequiredOff
	case domain.MFARequiredAdmins:
		p.MFARequired = domain.MFARequiredAdmins
	}
	if t.MaxFailedLogins > 0 {
		p.MaxFailedLogins = min(s.opt.MaxFailedLogins, t.MaxFailedLogins)
	}
	return p
}

// tenantPolicy reads the tenant from the main database, never the cached
// lookup, and returns its effective policy.
func (s *Service) tenantPolicy(ctx context.Context, tenantID string) (policy, error) {
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return policy{}, err
	}
	return s.effectivePolicy(t), nil
}

// mfaRuleCovers reports whether u's tenant requires u to sign in with a
// second factor. The tenant is read from the main database. Under "admins"
// it reads u's roles; an error reading either is returned, never taken as
// "not covered".
func (s *Service) mfaRuleCovers(ctx context.Context, u *domain.User) (bool, error) {
	return s.mfaRuleCoversUser(ctx, u.TenantID, u.ID)
}

// mfaRuleCoversUser is mfaRuleCovers for a user known only by tenant and ID,
// as a session or a principal names them.
func (s *Service) mfaRuleCoversUser(ctx context.Context, tenantID, userID string) (bool, error) {
	p, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return false, err
	}
	switch p.MFARequired {
	case domain.MFARequiredOff:
		return false, nil
	case domain.MFARequiredAdmins:
		_, perms, err := s.rolesOf(ctx, tenantID, userID)
		if err != nil {
			return false, err
		}
		return slices.Contains(perms, domain.PermissionAdmin), nil
	}
	return true, nil
}

// errPolicyUnmet means that a session was opened without a second factor and
// its tenant's MFA rule now covers its user, so the session counts as ended.
// Callers report it exactly as they report errSSOEnded.
var errPolicyUnmet = errors.New("service: the session does not meet the tenant's MFA rule")

// meetsMFARule reports whether a sign-in method satisfies the MFA rule:
// a second factor, a passkey, or a device remembered after one.
func meetsMFARule(method string) bool {
	switch method {
	case domain.AuthTOTP, domain.AuthRecovery, domain.AuthWebAuthn, domain.AuthPasskey, domain.AuthRemembered:
		return true
	}
	return false
}

// checkSessionPolicy returns errPolicyUnmet if sess was opened without a
// method that satisfies the MFA rule and the rule now covers its user (read
// from the main database, with the user's roles as they are now). A session
// with an empty method list, from before sessions recorded them, does not
// satisfy it. Every check of a session calls it next to checkSSOLink: code
// exchange, refresh, Authenticate and Introspect. Refresh also calls it
// before the refresh token is spent. Nothing is
// revoked and a refused refresh token is not spent, so turning the rule off
// brings the session back with the same tokens; a refused authorization
// code is spent, as any code is once presented. Any other error is
// returned, never taken as "allowed".
func (s *Service) checkSessionPolicy(ctx context.Context, sess *domain.Session) error {
	if slices.ContainsFunc(sess.AuthMethods, meetsMFARule) {
		return nil
	}
	covered, err := s.mfaRuleCoversUser(ctx, sess.TenantID, sess.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return errPolicyUnmet // the tenant is gone, and the session with it
	}
	if err != nil {
		return err
	}
	if covered {
		return errPolicyUnmet
	}
	return nil
}

// PolicyValues are a tenant's policy values: as stored (0 means "follow the
// server") or effective.
type PolicyValues struct {
	MFARequired       string `json:"mfa_required"`
	PasswordMinLength int    `json:"password_min_length"`
	MaxFailedLogins   int    `json:"max_failed_logins"`
	LockoutSeconds    int    `json:"lockout_seconds"`
	SignUp            string `json:"sign_up"`
}

// PolicyRange is the range of values a tenant can store for one number,
// besides 0.
type PolicyRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// PolicyLimits are the ranges this server accepts for a tenant's numbers.
type PolicyLimits struct {
	PasswordMinLength PolicyRange `json:"password_min_length"`
	MaxFailedLogins   PolicyRange `json:"max_failed_logins"`
	LockoutSeconds    PolicyRange `json:"lockout_seconds"`
}

// TenantPolicy is the representation of a tenant's policy: the stored
// values, the effective values and the limits. Its ETag is the tenant's, so
// one If-Match value works for the tenant and its policy.
type TenantPolicy struct {
	PolicyValues
	Effective PolicyValues `json:"effective"`
	Limits    PolicyLimits `json:"limits"`
	ETag      string       `json:"-"`
}

// TenantPolicyInput changes the fields that are not nil.
type TenantPolicyInput struct {
	MFARequired       *string
	PasswordMinLength *int
	MaxFailedLogins   *int
	LockoutSeconds    *int
	SignUp            *string
}

// ceilSeconds is d in whole seconds, rounded up.
func ceilSeconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}

func (s *Service) policyLimits() PolicyLimits {
	lockout := ceilSeconds(s.opt.LockoutDuration)
	return PolicyLimits{
		PasswordMinLength: PolicyRange{Min: s.opt.PasswordMinLength, Max: max(maxPolicyPasswordMinLength, s.opt.PasswordMinLength)},
		MaxFailedLogins:   PolicyRange{Min: min(minPolicyMaxFailedLogins, s.opt.MaxFailedLogins), Max: s.opt.MaxFailedLogins},
		LockoutSeconds:    PolicyRange{Min: lockout, Max: max(maxPolicyLockoutSeconds, lockout)},
	}
}

func storedPolicy(t *domain.Tenant) PolicyValues {
	v := PolicyValues{MFARequired: t.MFARequired, PasswordMinLength: t.PasswordMinLength,
		MaxFailedLogins: t.MaxFailedLogins, LockoutSeconds: t.LockoutSeconds, SignUp: t.SignUp}
	if v.SignUp == "" {
		v.SignUp = domain.SignUpOpen
	}
	if v.MFARequired == "" {
		v.MFARequired = domain.MFARequiredOff
	}
	return v
}

func (s *Service) tenantPolicyOf(t *domain.Tenant) *TenantPolicy {
	p := s.effectivePolicy(t)
	return &TenantPolicy{
		PolicyValues: storedPolicy(t),
		Effective: PolicyValues{MFARequired: p.MFARequired, PasswordMinLength: p.PasswordMinLength,
			MaxFailedLogins: p.MaxFailedLogins, LockoutSeconds: ceilSeconds(p.Lockout), SignUp: p.SignUp},
		Limits: s.policyLimits(),
		ETag:   ETag(t),
	}
}

// GetTenantPolicy returns a tenant's policy, read from the main database.
func (s *Service) GetTenantPolicy(ctx context.Context, tenantID string) (*TenantPolicy, error) {
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return s.tenantPolicyOf(t), nil
}

// checkPolicyNumber accepts 0 or a value within r.
func checkPolicyNumber(field string, v int, r PolicyRange) error {
	if v != 0 && (v < r.Min || v > r.Max) {
		return domain.Invalid(field, "must be 0 or between "+itoa(r.Min)+" and "+itoa(r.Max))
	}
	return nil
}

// UpdateTenantPolicy changes a tenant's policy. Only the fields named are
// checked against the limits: a stored value that a later server limit put
// out of range stays as it is until it is named. Requiring a second factor
// needs the MFA key, since without it nobody can set one up. m.IfMatch is
// compared with the tenant's ETag.
func (s *Service) UpdateTenantPolicy(ctx context.Context, tenantID string, in TenantPolicyInput, m Meta) (*TenantPolicy, error) {
	var t *domain.Tenant
	var was PolicyValues
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if t, err = s.store.GetTenant(ctx, tenantID); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, t); err != nil {
			return err
		}
		read := t.UpdatedAt
		was = storedPolicy(t)
		lim := s.policyLimits()
		if in.MFARequired != nil {
			switch *in.MFARequired {
			case domain.MFARequiredOff:
			case domain.MFARequiredAdmins, domain.MFARequiredAll:
				if s.vault == nil {
					return domain.ErrMFAUnavailable
				}
			default:
				return domain.Invalid("mfa_required", "must be off, admins or all")
			}
			t.MFARequired = *in.MFARequired
		}
		if in.PasswordMinLength != nil {
			if err := checkPolicyNumber("password_min_length", *in.PasswordMinLength, lim.PasswordMinLength); err != nil {
				return err
			}
			t.PasswordMinLength = *in.PasswordMinLength
		}
		if in.MaxFailedLogins != nil {
			if err := checkPolicyNumber("max_failed_logins", *in.MaxFailedLogins, lim.MaxFailedLogins); err != nil {
				return err
			}
			t.MaxFailedLogins = *in.MaxFailedLogins
		}
		if in.LockoutSeconds != nil {
			if err := checkPolicyNumber("lockout_seconds", *in.LockoutSeconds, lim.LockoutSeconds); err != nil {
				return err
			}
			t.LockoutSeconds = *in.LockoutSeconds
		}
		if in.SignUp != nil {
			if *in.SignUp != domain.SignUpOpen && *in.SignUp != domain.SignUpInvited {
				return domain.Invalid("sign_up", "must be open or invited")
			}
			t.SignUp = *in.SignUp
		}
		t.UpdatedAt = s.touch(read)
		return s.store.UpdateTenant(ctx, t, read)
	})
	if err != nil {
		return nil, err
	}
	now := storedPolicy(t)
	s.audit(ctx, t.ID, "tenant.policy.updated", m, t.ID, map[string]string{
		"mfa_required": now.MFARequired, "password_min_length": itoa(now.PasswordMinLength),
		"max_failed_logins": itoa(now.MaxFailedLogins), "lockout_seconds": itoa(now.LockoutSeconds),
		"mfa_required_was": was.MFARequired, "password_min_length_was": itoa(was.PasswordMinLength),
		"max_failed_logins_was": itoa(was.MaxFailedLogins), "lockout_seconds_was": itoa(was.LockoutSeconds),
		"sign_up": now.SignUp, "sign_up_was": was.SignUp,
	})
	return s.tenantPolicyOf(t), nil
}
