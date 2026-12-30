package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// AuthService: registration, sign-in and token lifecycle, for callers
// identified by application credentials.

func (a *api) Register(ctx context.Context, req *chabipb.RegisterRequest) (*chabipb.RegisterResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := refuseMember("fields", len(req.GetFields()) > 0); err != nil {
		return nil, err
	}
	in := service.RegisterInput{Email: req.GetEmail(), Password: req.GetPassword(), Name: req.GetName()}
	u, err := a.svc.Register(ctx, app, in, meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.RegisterResponse{User: userMsg(u)}, nil
}

func (a *api) Login(ctx context.Context, req *chabipb.LoginRequest) (*chabipb.LoginResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, u, err := a.svc.Login(ctx, app, req.GetEmail(), req.GetPassword(), signInMeta(ctx, req.GetDeviceToken(), false))
	if err != nil {
		return nil, err
	}
	return &chabipb.LoginResponse{Tokens: tokensMsg(tokens), User: userMsg(u), Device: deviceGrantMsg(tokens.Device)}, nil
}

func (a *api) Refresh(ctx context.Context, req *chabipb.RefreshRequest) (*chabipb.RefreshResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, err := a.svc.Refresh(ctx, app, req.GetRefreshToken(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.RefreshResponse{Tokens: tokensMsg(tokens)}, nil
}

// Logout accepts either a refresh token with application credentials, or just
// a bearer access token; both revoke the underlying session.
func (a *api) Logout(ctx context.Context, req *chabipb.LogoutRequest) (*chabipb.LogoutResponse, error) {
	if req.GetRefreshToken() == "" {
		p, m, err := a.user(ctx)
		if err != nil {
			return nil, err
		}
		if err := a.svc.LogoutSession(ctx, p, m); err != nil {
			return nil, err
		}
		return &chabipb.LogoutResponse{}, nil
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := a.svc.Logout(ctx, app, req.GetRefreshToken(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.LogoutResponse{}, nil
}

func (a *api) Introspect(ctx context.Context, req *chabipb.IntrospectRequest) (*chabipb.IntrospectResponse, error) {
	app, err := a.client(ctx, req, true)
	if err != nil {
		return nil, err
	}
	res, err := a.svc.Introspect(ctx, app, req.GetToken())
	if err != nil {
		return nil, err
	}
	key := ""
	if res.Confirmation != nil {
		key = res.Confirmation.JKT
	}
	return &chabipb.IntrospectResponse{
		Active: res.Active, Subject: res.Subject, TenantId: res.TenantID, ClientId: res.ClientID,
		SessionId: res.SessionID, Email: res.Email, Roles: res.Roles, Permissions: res.Permissions,
		Issuer: res.Issuer, ExpiresAt: unixTimestamp(res.ExpiresAt), IssuedAt: unixTimestamp(res.IssuedAt),
		Audience: res.Audience, NotBefore: unixTimestamp(res.NotBefore), TokenId: res.TokenID, TokenType: res.TokenType,
		Amr: res.AMR, AuthTime: unixTimestamp(res.AuthTime), Scope: res.Scope, ConfirmationJkt: key,
	}, nil
}

func (a *api) RequestEmailVerification(ctx context.Context, req *chabipb.RequestEmailVerificationRequest) (*chabipb.RequestEmailVerificationResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RequestEmailVerification(ctx, app, req.GetEmail()); err != nil {
		return nil, err
	}
	return &chabipb.RequestEmailVerificationResponse{}, nil
}

func (a *api) ConfirmEmail(ctx context.Context, req *chabipb.ConfirmEmailRequest) (*chabipb.ConfirmEmailResponse, error) {
	if err := a.svc.ConfirmEmail(ctx, req.GetToken(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.ConfirmEmailResponse{}, nil
}

func (a *api) ForgotPassword(ctx context.Context, req *chabipb.ForgotPasswordRequest) (*chabipb.ForgotPasswordResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := a.svc.ForgotPassword(ctx, app, req.GetEmail(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.ForgotPasswordResponse{}, nil
}

func (a *api) ResetPassword(ctx context.Context, req *chabipb.ResetPasswordRequest) (*chabipb.ResetPasswordResponse, error) {
	if err := a.svc.ResetPassword(ctx, req.GetToken(), req.GetNewPassword(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.ResetPasswordResponse{}, nil
}
