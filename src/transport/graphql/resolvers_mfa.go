package graphqlapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Multi-factor authentication for the signed-in user: the fields REST serves
// under /api/v1/users/me/mfa. All but MyMfa take a password or a code, so
// they are rate limited before the user is identified.

// throttledUser applies the credential rate limit, then identifies the user.
// changePassword uses it too.
func (r *resolver) throttledUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, service.Meta{}, err
	}
	return r.user(ctx)
}

func (r *resolver) MyMfa(ctx context.Context) (*mfaStatus, error) {
	p, _, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	st, err := r.svc.MFAStatus(ctx, p)
	if err != nil {
		return nil, err
	}
	return &mfaStatus{Enabled: st.Enabled, EnabledAt: optionalTime(st.EnabledAt), RecoveryCodesLeft: i32(int64(st.RecoveryCodesLeft)),
		WebauthnCredentials: i32(int64(st.WebAuthnCredentials))}, nil
}

func (r *resolver) BeginTotp(ctx context.Context, args struct{ Password string }) (*totpSetup, error) {
	p, m, err := r.throttledUser(ctx)
	if err != nil {
		return nil, err
	}
	s, err := r.svc.BeginTOTP(ctx, p, args.Password, m)
	if err != nil {
		return nil, err
	}
	return &totpSetup{Secret: s.Secret, OtpauthURI: s.URI, ExpiresIn: i32(s.ExpiresIn)}, nil
}

func (r *resolver) ConfirmTotp(ctx context.Context, args struct{ MfaCode string }) (*[]string, error) {
	p, m, err := r.throttledUser(ctx)
	if err != nil {
		return nil, err
	}
	return codeList(r.svc.ConfirmTOTP(ctx, p, args.MfaCode, m))
}

func (r *resolver) RegenerateRecoveryCodes(ctx context.Context, args struct{ Password, MfaCode string }) (*[]string, error) {
	p, m, err := r.throttledUser(ctx)
	if err != nil {
		return nil, err
	}
	return codeList(r.svc.RegenerateRecoveryCodes(ctx, p, args.Password, args.MfaCode, m))
}

func (r *resolver) DisableMfa(ctx context.Context, args struct{ Password, MfaCode string }) (*bool, error) {
	p, m, err := r.throttledUser(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.DisableMFA(ctx, p, args.Password, args.MfaCode, m))
}

// codeList returns null instead of an empty list when there is an error.
func codeList(codes []string, err error) (*[]string, error) {
	if err != nil {
		return nil, err
	}
	return &codes, nil
}
