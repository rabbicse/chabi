package chabi

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// grpcSeen is one call the in-process fake Chabi received.
type grpcSeen struct {
	Method        string // "Login", "GetMe", ...
	Auth, XFF, UA string
	Cookie        string
	HasXFF        bool          // an x-forwarded-for entry was sent, even an empty one
	Deadline      time.Duration // time left when the call arrived; 0 without a deadline
	Req           any
}

// grpcFake is an in-process Chabi on a bufconn listener implementing the
// AuthService and AccountService methods the backend uses. answer decides
// every call: (response, nil) or (nil, status error).
type grpcFake struct {
	chabipb.UnimplementedAuthServiceServer
	chabipb.UnimplementedAccountServiceServer
	answer func(method string, req any) (any, error)
	mu     sync.Mutex
	got    []grpcSeen
	client *GRPC
}

func newGRPCFake(t *testing.T, answer func(method string, req any) (any, error)) *grpcFake {
	t.Helper()
	f := &grpcFake{answer: answer}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	chabipb.RegisterAuthServiceServer(srv, f)
	chabipb.RegisterAccountServiceServer(srv, f)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	c, err := NewGRPC("passthrough:///bufnet", "app-id", "app-secret", "vite-go",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	f.client = c
	return f
}

func (f *grpcFake) do(ctx context.Context, method string, req any) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	one := func(k string) string {
		if v := md.Get(k); len(v) > 0 {
			return strings.Join(v, ",")
		}
		return ""
	}
	s := grpcSeen{Method: method, Auth: one("authorization"), XFF: one("x-forwarded-for"), UA: one("user-agent"),
		Cookie: one("cookie"), HasXFF: len(md.Get("x-forwarded-for")) > 0, Req: req}
	if d, ok := ctx.Deadline(); ok {
		s.Deadline = time.Until(d)
	}
	f.mu.Lock()
	f.got = append(f.got, s)
	f.mu.Unlock()
	return f.answer(method, req)
}

func (f *grpcFake) last() grpcSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got[len(f.got)-1]
}

func answerAs[T any](r any, err error) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	return r.(T), nil
}

func (f *grpcFake) Register(ctx context.Context, r *chabipb.RegisterRequest) (*chabipb.RegisterResponse, error) {
	return answerAs[*chabipb.RegisterResponse](f.do(ctx, "Register", r))
}
func (f *grpcFake) Login(ctx context.Context, r *chabipb.LoginRequest) (*chabipb.LoginResponse, error) {
	return answerAs[*chabipb.LoginResponse](f.do(ctx, "Login", r))
}
func (f *grpcFake) LoginMFA(ctx context.Context, r *chabipb.LoginMFARequest) (*chabipb.LoginMFAResponse, error) {
	return answerAs[*chabipb.LoginMFAResponse](f.do(ctx, "LoginMFA", r))
}
func (f *grpcFake) Refresh(ctx context.Context, r *chabipb.RefreshRequest) (*chabipb.RefreshResponse, error) {
	return answerAs[*chabipb.RefreshResponse](f.do(ctx, "Refresh", r))
}
func (f *grpcFake) Logout(ctx context.Context, r *chabipb.LogoutRequest) (*chabipb.LogoutResponse, error) {
	return answerAs[*chabipb.LogoutResponse](f.do(ctx, "Logout", r))
}
func (f *grpcFake) Introspect(ctx context.Context, r *chabipb.IntrospectRequest) (*chabipb.IntrospectResponse, error) {
	return answerAs[*chabipb.IntrospectResponse](f.do(ctx, "Introspect", r))
}
func (f *grpcFake) GetMe(ctx context.Context, r *chabipb.GetMeRequest) (*chabipb.GetMeResponse, error) {
	return answerAs[*chabipb.GetMeResponse](f.do(ctx, "GetMe", r))
}
func (f *grpcFake) ListMySessions(ctx context.Context, r *chabipb.ListMySessionsRequest) (*chabipb.ListMySessionsResponse, error) {
	return answerAs[*chabipb.ListMySessionsResponse](f.do(ctx, "ListMySessions", r))
}
func (f *grpcFake) RevokeMySession(ctx context.Context, r *chabipb.RevokeMySessionRequest) (*chabipb.RevokeMySessionResponse, error) {
	return answerAs[*chabipb.RevokeMySessionResponse](f.do(ctx, "RevokeMySession", r))
}
func (f *grpcFake) GetMyMFA(ctx context.Context, r *chabipb.GetMyMFARequest) (*chabipb.GetMyMFAResponse, error) {
	return answerAs[*chabipb.GetMyMFAResponse](f.do(ctx, "GetMyMFA", r))
}
func (f *grpcFake) BeginTOTP(ctx context.Context, r *chabipb.BeginTOTPRequest) (*chabipb.BeginTOTPResponse, error) {
	return answerAs[*chabipb.BeginTOTPResponse](f.do(ctx, "BeginTOTP", r))
}
func (f *grpcFake) ConfirmTOTP(ctx context.Context, r *chabipb.ConfirmTOTPRequest) (*chabipb.ConfirmTOTPResponse, error) {
	return answerAs[*chabipb.ConfirmTOTPResponse](f.do(ctx, "ConfirmTOTP", r))
}

func pbTokens() *chabipb.Tokens {
	return &chabipb.Tokens{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 900, RefreshToken: "rt",
		RefreshExpiresIn: 2592000, SessionId: "sid-1"}
}

// successes answers every method with a valid response.
func successes(method string, _ any) (any, error) {
	switch method {
	case "Register":
		return &chabipb.RegisterResponse{User: &chabipb.User{Id: "u1"}}, nil
	case "Login":
		return &chabipb.LoginResponse{Tokens: pbTokens()}, nil
	case "LoginMFA":
		return &chabipb.LoginMFAResponse{Tokens: pbTokens()}, nil
	case "Refresh":
		return &chabipb.RefreshResponse{Tokens: pbTokens()}, nil
	case "Logout":
		return &chabipb.LogoutResponse{}, nil
	case "Introspect":
		return &chabipb.IntrospectResponse{Active: true, Subject: "u1", Email: "a@example.com", Roles: []string{"editor"},
			Permissions: []string{"notes:read"}, SessionId: "sid-1", ClientId: "app-id"}, nil
	case "GetMe":
		return &chabipb.GetMeResponse{User: &chabipb.User{Id: "u1", Email: "a@example.com", Name: "Ada"},
			Roles: []string{"reader"}, Permissions: []string{"notes:read"}}, nil
	case "ListMySessions":
		return &chabipb.ListMySessionsResponse{Sessions: []*chabipb.Session{{Id: "s1", Ip: "203.0.113.7", UserAgent: "grpc-go",
			CreatedAt: timestamppb.New(time.Date(2026, 12, 9, 8, 11, 12, 345e6, time.UTC))}}}, nil
	case "RevokeMySession":
		return &chabipb.RevokeMySessionResponse{}, nil
	case "GetMyMFA":
		return &chabipb.GetMyMFAResponse{Enabled: true, RecoveryCodesLeft: 7}, nil
	case "BeginTOTP":
		return &chabipb.BeginTOTPResponse{Secret: "SECRET", OtpauthUri: "otpauth://totp/x", ExpiresIn: 600}, nil
	case "ConfirmTOTP":
		return &chabipb.ConfirmTOTPResponse{RecoveryCodes: []string{"AAAA-BBBB-CCCC-DDDD"}}, nil
	}
	return nil, status.Error(codes.Unimplemented, method)
}

func TestGRPCAppCallsUseBasicMetadataAndForwardTheAddress(t *testing.T) {
	f := newGRPCFake(t, successes)
	c := f.client
	meta := ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"}
	ctx := WithMeta(context.Background(), meta)
	check := func(op string) {
		t.Helper()
		s := f.last()
		if s.Method != op {
			t.Errorf("called %s, want %s", s.Method, op)
		}
		if s.Auth != basic {
			t.Errorf("%s: authorization %q, want application Basic", op, s.Auth)
		}
		if s.XFF != meta.ForwardedFor {
			t.Errorf("%s: x-forwarded-for %q, want the browser's", op, s.XFF)
		}
		// The channel's user agent (CONTRACT.md section 4.4): grpc-go adds
		// its own after it.
		if !strings.HasPrefix(s.UA, "chabi-example/vite-go") {
			t.Errorf("%s: user-agent %q, want chabi-example/vite-go first", op, s.UA)
		}
		if s.Cookie != "" {
			t.Errorf("%s: forwarded a cookie", op)
		}
		// The client credentials go only in the authorization metadata, never
		// in the request's client_id / client_secret fields.
		if r, ok := s.Req.(interface {
			GetClientId() string
			GetClientSecret() string
		}); ok && (r.GetClientId() != "" || r.GetClientSecret() != "") {
			t.Errorf("%s: client credentials in the request message", op)
		}
		if s.Deadline <= 0 || s.Deadline > Timeout {
			t.Errorf("%s: %v left at arrival, want a deadline of at most %v", op, s.Deadline, Timeout)
		}
	}
	want := Tokens{AccessToken: "at", ExpiresIn: 900, RefreshToken: "rt", RefreshExpiresIn: 2592000, SessionID: "sid-1"}

	if tok, err := c.Login(ctx, "a@example.com", "pw", meta); err != nil || tok != want {
		t.Fatalf("Login = %+v, %v", tok, err)
	}
	check("Login")
	if r := f.last().Req.(*chabipb.LoginRequest); r.GetEmail() != "a@example.com" || r.GetPassword() != "pw" {
		t.Errorf("LoginRequest %v", r)
	}
	if tok, err := c.LoginMFA(ctx, "mt", "123456", meta); err != nil || tok != want {
		t.Fatalf("LoginMFA = %+v, %v", tok, err)
	}
	check("LoginMFA")
	if r := f.last().Req.(*chabipb.LoginMFARequest); r.GetMfaToken() != "mt" || r.GetMfaCode() != "123456" {
		t.Errorf("LoginMFARequest %v", r)
	}
	if tok, err := c.Refresh(ctx, "rt", meta); err != nil || tok != want {
		t.Fatalf("Refresh = %+v, %v", tok, err)
	}
	check("Refresh")
	if r := f.last().Req.(*chabipb.RefreshRequest); r.GetRefreshToken() != "rt" {
		t.Errorf("RefreshRequest %v", r)
	}
	if err := c.Logout(ctx, "rt", meta); err != nil {
		t.Fatal(err)
	}
	check("Logout")
	if r := f.last().Req.(*chabipb.LogoutRequest); r.GetRefreshToken() != "rt" {
		t.Errorf("LogoutRequest %v", r)
	}
	if u, err := c.Register(ctx, Register{Email: "a@example.com", Password: "pw", Name: "Ada"}); err != nil || u.ID != "u1" {
		t.Fatalf("Register = %+v, %v", u, err)
	}
	check("Register")
	if r := f.last().Req.(*chabipb.RegisterRequest); r.GetEmail() != "a@example.com" || r.GetPassword() != "pw" || r.GetName() != "Ada" {
		t.Errorf("RegisterRequest %v", r)
	}
	in, err := c.Introspect(ctx, "at")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.Sub != "u1" || in.Email != "a@example.com" || in.SessionID != "sid-1" ||
		len(in.Roles) != 1 || in.Roles[0] != "editor" || len(in.Permissions) != 1 || in.Permissions[0] != "notes:read" {
		t.Errorf("Introspect = %+v", in)
	}
	check("Introspect")
	if r := f.last().Req.(*chabipb.IntrospectRequest); r.GetToken() != "at" {
		t.Errorf("IntrospectRequest %v", r)
	}
}

func TestGRPCUserCallsUseBearerMetadata(t *testing.T) {
	f := newGRPCFake(t, successes)
	c := f.client
	ctx := WithMeta(context.Background(), ClientMeta{UserAgent: "Browser/1.0", ForwardedFor: "203.0.113.7"})
	check := func(op string) {
		t.Helper()
		s := f.last()
		if s.Method != op || s.Auth != "Bearer at" {
			t.Errorf("%s: called %s with authorization %q, want the user's bearer token", op, s.Method, s.Auth)
		}
		if s.XFF != "203.0.113.7" {
			t.Errorf("%s: address not forwarded", op)
		}
		if s.Deadline <= 0 || s.Deadline > Timeout {
			t.Errorf("%s: no deadline of at most %v", op, Timeout)
		}
	}
	p, err := c.Me(ctx, "at")
	if err != nil || p.Sub != "u1" || p.Email != "a@example.com" || p.Name != "Ada" || p.Roles[0] != "reader" || p.Permissions[0] != "notes:read" {
		t.Fatalf("Me = %+v, %v", p, err)
	}
	check("GetMe")
	ss, err := c.Sessions(ctx, "at")
	if err != nil || len(ss) != 1 || ss[0].ID != "s1" || ss[0].IP != "203.0.113.7" || ss[0].UserAgent != "grpc-go" ||
		!ss[0].CreatedAt.Equal(time.Date(2026, 12, 9, 8, 11, 12, 345e6, time.UTC)) {
		t.Fatalf("Sessions = %+v, %v", ss, err)
	}
	check("ListMySessions")
	if r := f.last().Req.(*chabipb.ListMySessionsRequest); r.GetLimit() != 100 {
		t.Errorf("ListMySessions limit %d, want 100", r.GetLimit())
	}
	if err := c.RevokeSession(ctx, "at", "s1"); err != nil {
		t.Fatal(err)
	}
	check("RevokeMySession")
	if r := f.last().Req.(*chabipb.RevokeMySessionRequest); r.GetSessionId() != "s1" {
		t.Errorf("RevokeMySessionRequest %v", r)
	}
	m, err := c.MFA(ctx, "at")
	if err != nil || !m.Enabled || m.RecoveryCodesLeft != 7 {
		t.Fatalf("MFA = %+v, %v", m, err)
	}
	check("GetMyMFA")
	ts, err := c.BeginTOTP(ctx, "at", "pw")
	if err != nil || ts.Secret != "SECRET" || ts.OTPAuthURI != "otpauth://totp/x" {
		t.Fatalf("BeginTOTP = %+v, %v", ts, err)
	}
	check("BeginTOTP")
	if r := f.last().Req.(*chabipb.BeginTOTPRequest); r.GetPassword() != "pw" {
		t.Errorf("BeginTOTPRequest %v", r)
	}
	codes, err := c.ConfirmTOTP(ctx, "at", "123456")
	if err != nil || len(codes) != 1 || codes[0] != "AAAA-BBBB-CCCC-DDDD" {
		t.Fatalf("ConfirmTOTP = %v, %v", codes, err)
	}
	check("ConfirmTOTP")
	if r := f.last().Req.(*chabipb.ConfirmTOTPRequest); r.GetMfaCode() != "123456" {
		t.Errorf("ConfirmTOTPRequest %v", r)
	}
}

func TestGRPCNoAddressSendsNoForwardedFor(t *testing.T) {
	f := newGRPCFake(t, successes)
	if _, err := f.client.MFA(context.Background(), "at"); err != nil {
		t.Fatal(err)
	}
	if f.last().HasXFF {
		t.Errorf("x-forwarded-for %q sent without an address", f.last().XFF)
	}
}

func chabiStatus(t *testing.T, c codes.Code, reason, domain string, md map[string]string) error {
	st, err := status.New(c, "m").WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: domain, Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return st.Err()
}

func TestGRPCErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		resp    any
		code    string
		status  int
		details map[string]string
	}{
		{"ErrorInfo reason and metadata, request_id dropped",
			chabiStatus(t, codes.FailedPrecondition, "account_locked", "chabi", map[string]string{"retry_after_seconds": "60", "request_id": "r"}),
			nil, "account_locked", 423, map[string]string{"retry_after_seconds": "60"}},
		{"only request_id is no details",
			chabiStatus(t, codes.Unauthenticated, "invalid_credentials", "chabi", map[string]string{"request_id": "r"}),
			nil, "invalid_credentials", 401, nil},
		{"internal_error is upstream_error without details",
			chabiStatus(t, codes.Internal, "internal_error", "chabi", map[string]string{"secret": "s"}),
			nil, "upstream_error", 502, nil},
		{"ErrorInfo of another domain",
			chabiStatus(t, codes.Unauthenticated, "invalid_credentials", "example.com", nil),
			nil, "upstream_error", 502, nil},
		{"Chabi's error wins over UNAVAILABLE",
			chabiStatus(t, codes.Unavailable, "rate_limited", "chabi", map[string]string{"retry_after_seconds": "3"}),
			nil, "rate_limited", 429, map[string]string{"retry_after_seconds": "3"}},
		{"UNAVAILABLE without detail", status.Error(codes.Unavailable, "proxy down"), nil, "chabi_unavailable", 503, nil},
		{"DEADLINE_EXCEEDED without detail", status.Error(codes.DeadlineExceeded, "slow"), nil, "chabi_unavailable", 503, nil},
		{"INTERNAL without detail", status.Error(codes.Internal, "x"), nil, "upstream_error", 502, nil},
		{"UNIMPLEMENTED", status.Error(codes.Unimplemented, "x"), nil, "upstream_error", 502, nil},
		{"tokens missing", nil, &chabipb.LoginResponse{}, "upstream_error", 502, nil},
		{"tokens incomplete", nil, &chabipb.LoginResponse{Tokens: &chabipb.Tokens{AccessToken: "at", ExpiresIn: 900}},
			"upstream_error", 502, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGRPCFake(t, func(string, any) (any, error) { return tc.resp, tc.err })
			_, err := f.client.Login(context.Background(), "a@example.com", "pw", ClientMeta{})
			e := asError(t, err)
			if e.Code != tc.code || e.Status != tc.status {
				t.Fatalf("got %s %d, want %s %d", e.Code, e.Status, tc.code, tc.status)
			}
			if len(e.Details) != len(tc.details) {
				t.Fatalf("details %v, want %v", e.Details, tc.details)
			}
			for k, v := range tc.details {
				if e.Details[k] != v {
					t.Errorf("details[%s] = %q, want %q", k, e.Details[k], v)
				}
			}
		})
	}
}

func TestGRPCSessionWithoutTimeIsUpstream(t *testing.T) {
	f := newGRPCFake(t, func(string, any) (any, error) {
		return &chabipb.ListMySessionsResponse{Sessions: []*chabipb.Session{{Id: "s1"}}}, nil
	})
	_, err := f.client.Sessions(context.Background(), "at")
	if e := asError(t, err); e.Code != "upstream_error" {
		t.Fatalf("got %s", e.Code)
	}
}

// A Chabi that never answers: the call ends at the 5 second deadline as
// chabi_unavailable (CONTRACT.md sections 4.8 and 8.2).
func TestGRPCSlowChabiIsUnavailableAtTheDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 5 second deadline")
	}
	f := newGRPCFake(t, func(string, any) (any, error) {
		time.Sleep(Timeout + time.Second)
		return &chabipb.GetMyMFAResponse{}, nil
	})
	start := time.Now()
	_, err := f.client.MFA(context.Background(), "at")
	if e := asError(t, err); e.Code != "chabi_unavailable" || e.Status != 503 {
		t.Fatalf("got %s %d", e.Code, e.Status)
	}
	if d := time.Since(start); d > Timeout+500*time.Millisecond {
		t.Errorf("took %v, want about %v", d, Timeout)
	}
}

func closedAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	return addr
}

func TestGRPCNoAnswerIsUnavailable(t *testing.T) {
	c, err := NewGRPC(closedAddr(t), "app-id", "app-secret", "vite-go")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Me(context.Background(), "at")
	if e := asError(t, err); e.Code != "chabi_unavailable" || e.Status != 503 {
		t.Fatalf("got %s %d", e.Code, e.Status)
	}
}
