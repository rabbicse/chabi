package chabi

import (
	"context"
	"fmt"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// GRPC calls Chabi's gRPC API at CHABI_GRPC_TARGET with the chabipb clients
// generated from src/transport/grpc/proto (CONTRACT.md section 10).
//
// The channel is plaintext HTTP/2: Chabi's gRPC listener has no TLS (that is
// a proxy's job), so keep the target on loopback or a private network.
// Credentials travel only in the authorization metadata entry, never in the
// request's client_id / client_secret fields.
type GRPC struct {
	conn    *grpc.ClientConn
	auth    chabipb.AuthServiceClient
	account chabipb.AccountServiceClient
	basic   string
}

// NewGRPC returns a gRPC client for the application with this client ID and
// secret. The channel's user agent is chabi-example/<stack>: gRPC cannot
// carry the browser's per call (CONTRACT.md section 4.4). The connection is
// made on the first call. opts are for tests (an in-process listener).
func NewGRPC(target, clientID, clientSecret, stack string, opts ...grpc.DialOption) (*GRPC, error) {
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUserAgent("chabi-example/" + stack),
	}, opts...)
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("CHABI_GRPC_TARGET: %w", err)
	}
	return &GRPC{conn: conn, auth: chabipb.NewAuthServiceClient(conn), account: chabipb.NewAccountServiceClient(conn),
		basic: basicAuth(clientID, clientSecret)}, nil
}

func (c *GRPC) Name() string { return "grpc" }

// Close closes the channel.
func (c *GRPC) Close() error { return c.conn.Close() }

// outgoing is the context of one call: the 5 second deadline, the
// credentials and the browser's address as metadata, nothing else.
func outgoing(ctx context.Context, auth string, m ClientMeta) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	md := metadata.Pairs("authorization", auth)
	if m.ForwardedFor != "" {
		md.Set("x-forwarded-for", m.ForwardedFor)
	}
	return metadata.NewOutgoingContext(ctx, md), cancel
}

// call runs one RPC with its own deadline and turns its failure into an *Error.
func call[Req, Res any](ctx context.Context, auth string, m ClientMeta, rpc func(context.Context, Req, ...grpc.CallOption) (Res, error), req Req) (Res, error) {
	ctx, cancel := outgoing(ctx, auth, m)
	defer cancel()
	res, err := rpc(ctx, req)
	if err != nil {
		return res, grpcError(err)
	}
	return res, nil
}

// grpcError reads Chabi's error: a google.rpc.ErrorInfo detail whose domain
// is chabi, the code its reason, the details its metadata without
// request_id (CONTRACT.md section 8.4).
func grpcError(err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return Unavailable()
	}
	for _, d := range st.Details() {
		info, ok := d.(*errdetails.ErrorInfo)
		if !ok || info.GetDomain() != "chabi" || info.GetReason() == "" {
			continue
		}
		var details map[string]string
		for k, v := range info.GetMetadata() {
			if k == "request_id" {
				continue
			}
			if details == nil {
				details = map[string]string{}
			}
			details[k] = v
		}
		return FromChabi(info.GetReason(), st.Message(), details)
	}
	switch st.Code() {
	case codes.Unavailable, codes.DeadlineExceeded:
		// No answer from Chabi: refused, reset, or the deadline passed.
		return Unavailable()
	}
	return Upstream(fmt.Sprintf("Chabi answered %s without its error detail", st.Code()))
}

func tokensOf(t *chabipb.Tokens) (Tokens, error) {
	if t == nil {
		return Tokens{}, Upstream("Chabi's token answer is incomplete")
	}
	return complete(Tokens{AccessToken: t.GetAccessToken(), ExpiresIn: t.GetExpiresIn(), RefreshToken: t.GetRefreshToken(),
		RefreshExpiresIn: t.GetRefreshExpiresIn(), SessionID: t.GetSessionId()})
}

func (c *GRPC) Register(ctx context.Context, r Register) (User, error) {
	res, err := call(ctx, c.basic, MetaFrom(ctx), c.auth.Register,
		&chabipb.RegisterRequest{Email: r.Email, Password: r.Password, Name: r.Name})
	if err != nil {
		return User{}, err
	}
	u := res.GetUser()
	return User{ID: u.GetId(), Email: u.GetEmail(), Name: u.GetName()}, nil
}

func (c *GRPC) Login(ctx context.Context, email, password string, m ClientMeta) (Tokens, error) {
	res, err := call(ctx, c.basic, m, c.auth.Login, &chabipb.LoginRequest{Email: email, Password: password})
	if err != nil {
		return Tokens{}, err
	}
	return tokensOf(res.GetTokens())
}

func (c *GRPC) LoginMFA(ctx context.Context, mfaToken, code string, m ClientMeta) (Tokens, error) {
	res, err := call(ctx, c.basic, m, c.auth.LoginMFA, &chabipb.LoginMFARequest{MfaToken: mfaToken, MfaCode: code})
	if err != nil {
		return Tokens{}, err
	}
	return tokensOf(res.GetTokens())
}

func (c *GRPC) Refresh(ctx context.Context, refreshToken string, m ClientMeta) (Tokens, error) {
	res, err := call(ctx, c.basic, m, c.auth.Refresh, &chabipb.RefreshRequest{RefreshToken: refreshToken})
	if err != nil {
		return Tokens{}, err
	}
	return tokensOf(res.GetTokens())
}

func (c *GRPC) Logout(ctx context.Context, refreshToken string, m ClientMeta) error {
	_, err := call(ctx, c.basic, m, c.auth.Logout, &chabipb.LogoutRequest{RefreshToken: refreshToken})
	return err
}

func (c *GRPC) Introspect(ctx context.Context, token string) (Introspection, error) {
	res, err := call(ctx, c.basic, MetaFrom(ctx), c.auth.Introspect, &chabipb.IntrospectRequest{Token: token})
	if err != nil {
		return Introspection{}, err
	}
	return Introspection{Active: res.GetActive(), Sub: res.GetSubject(), Email: res.GetEmail(), Roles: res.GetRoles(),
		Permissions: res.GetPermissions(), SessionID: res.GetSessionId()}, nil
}

func (c *GRPC) Me(ctx context.Context, access string) (Profile, error) {
	res, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.GetMe, &chabipb.GetMeRequest{})
	if err != nil {
		return Profile{}, err
	}
	u := res.GetUser()
	if u == nil {
		return Profile{}, Upstream("Chabi's profile has no user")
	}
	return Profile{Sub: u.GetId(), Email: u.GetEmail(), Name: u.GetName(), Roles: res.GetRoles(), Permissions: res.GetPermissions()}, nil
}

func (c *GRPC) Sessions(ctx context.Context, access string) ([]Session, error) {
	res, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.ListMySessions, &chabipb.ListMySessionsRequest{Limit: 100})
	if err != nil {
		return nil, err
	}
	out := make([]Session, len(res.GetSessions()))
	for i, s := range res.GetSessions() {
		if !s.GetCreatedAt().IsValid() {
			return nil, Upstream("a session in Chabi's answer has no creation time")
		}
		out[i] = Session{ID: s.GetId(), IP: s.GetIp(), UserAgent: s.GetUserAgent(), CreatedAt: s.GetCreatedAt().AsTime()}
	}
	return out, nil
}

func (c *GRPC) RevokeSession(ctx context.Context, access, id string) error {
	_, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.RevokeMySession, &chabipb.RevokeMySessionRequest{SessionId: id})
	return err
}

func (c *GRPC) MFA(ctx context.Context, access string) (MFAStatus, error) {
	res, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.GetMyMFA, &chabipb.GetMyMFARequest{})
	if err != nil {
		return MFAStatus{}, err
	}
	return MFAStatus{Enabled: res.GetEnabled(), RecoveryCodesLeft: int(res.GetRecoveryCodesLeft())}, nil
}

func (c *GRPC) BeginTOTP(ctx context.Context, access, password string) (TOTPSetup, error) {
	res, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.BeginTOTP, &chabipb.BeginTOTPRequest{Password: password})
	if err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup{Secret: res.GetSecret(), OTPAuthURI: res.GetOtpauthUri()}, nil
}

func (c *GRPC) ConfirmTOTP(ctx context.Context, access, code string) ([]string, error) {
	res, err := call(ctx, bearer(access), MetaFrom(ctx), c.account.ConfirmTOTP, &chabipb.ConfirmTOTPRequest{MfaCode: code})
	if err != nil {
		return nil, err
	}
	return res.GetRecoveryCodes(), nil
}

// Compile-time check that GRPC implements Client.
var _ Client = (*GRPC)(nil)
