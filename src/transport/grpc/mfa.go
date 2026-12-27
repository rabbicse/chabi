package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Multi-factor authentication: the second step of Login, enrolment at
// sign-in, and what a signed-in user or an administrator can change.
// Authorize handles its own second step.

func (a *api) LoginMFA(ctx context.Context, req *chabipb.LoginMFARequest) (*chabipb.LoginMFAResponse, error) {
	cred, err := a.credential(req.GetWebauthnChallengeId(), req.GetWebauthnCredentialJson())
	if err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, u, err := a.svc.LoginSecondStep(ctx, app, service.SignInInput{MFAToken: req.GetMfaToken(), MFACode: req.GetMfaCode(),
		EnrollmentToken: req.GetEnrollmentToken(), WebAuthnChallengeID: req.GetWebauthnChallengeId(), WebAuthnCredential: cred},
		signInMeta(ctx, req.GetDeviceToken(), req.GetRememberDevice()))
	if err != nil {
		return nil, err
	}
	return &chabipb.LoginMFAResponse{Tokens: tokensMsg(tokens), User: userMsg(u), Device: deviceGrantMsg(tokens.Device),
		RecoveryCodes: tokens.RecoveryCodes}, nil
}

// BeginMFAEnrollment starts enrolment at sign-in: the enrollment_token of an
// mfa_enrollment_required error, with the credentials of the application that
// got it, sets up an authenticator app for the user. It opens no session.
func (a *api) BeginMFAEnrollment(ctx context.Context, req *chabipb.BeginMFAEnrollmentRequest) (*chabipb.BeginMFAEnrollmentResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	s, err := a.svc.BeginMFAEnrollment(ctx, app, req.GetEnrollmentToken())
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginMFAEnrollmentResponse{Secret: s.Secret, OtpauthUri: s.URI, ExpiresIn: s.ExpiresIn}, nil
}

func (a *api) GetMyMFA(ctx context.Context, _ *chabipb.GetMyMFARequest) (*chabipb.GetMyMFAResponse, error) {
	p, _, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	st, err := a.svc.MFAStatus(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.GetMyMFAResponse{Enabled: st.Enabled, EnabledAt: optionalTimestamp(st.EnabledAt),
		RecoveryCodesLeft: int32(st.RecoveryCodesLeft), WebauthnCredentials: int32(st.WebAuthnCredentials)}, nil
}

func (a *api) BeginTOTP(ctx context.Context, req *chabipb.BeginTOTPRequest) (*chabipb.BeginTOTPResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	s, err := a.svc.BeginTOTP(ctx, p, req.GetPassword(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginTOTPResponse{Secret: s.Secret, OtpauthUri: s.URI, ExpiresIn: s.ExpiresIn}, nil
}

func (a *api) ConfirmTOTP(ctx context.Context, req *chabipb.ConfirmTOTPRequest) (*chabipb.ConfirmTOTPResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	recovery, err := a.svc.ConfirmTOTP(ctx, p, req.GetMfaCode(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.ConfirmTOTPResponse{RecoveryCodes: recovery}, nil
}

func (a *api) RegenerateRecoveryCodes(ctx context.Context, req *chabipb.RegenerateRecoveryCodesRequest) (*chabipb.RegenerateRecoveryCodesResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	recovery, err := a.svc.RegenerateRecoveryCodes(ctx, p, req.GetPassword(), req.GetMfaCode(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.RegenerateRecoveryCodesResponse{RecoveryCodes: recovery}, nil
}

func (a *api) DisableMFA(ctx context.Context, req *chabipb.DisableMFARequest) (*chabipb.DisableMFAResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.DisableMFA(ctx, p, req.GetPassword(), req.GetMfaCode(), m); err != nil {
		return nil, err
	}
	return &chabipb.DisableMFAResponse{}, nil
}

func (a *api) ResetUserMFA(ctx context.Context, req *chabipb.ResetUserMFARequest) (*chabipb.ResetUserMFAResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.ResetUserMFA(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.ResetUserMFAResponse{}, nil
}
