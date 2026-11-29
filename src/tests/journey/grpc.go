package journey

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// GRPC runs the journey through the gRPC API, in plain text and without a
// proxy, then with t.GRPCDialOptions.
func GRPC(ctx context.Context, t Target) error {
	opts := append([]grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy()}, t.GRPCDialOptions...)
	conn, err := grpc.NewClient(t.GRPCAddr, opts...)
	if err != nil {
		return errors.New("cannot dial the gRPC address")
	}
	defer conn.Close()
	return run(ctx, "grpc", &grpcDriver{adminKey: t.AdminKey,
		tenants: chabipb.NewTenantServiceClient(conn), apps: chabipb.NewApplicationServiceClient(conn),
		auth: chabipb.NewAuthServiceClient(conn), account: chabipb.NewAccountServiceClient(conn),
		users: chabipb.NewUserServiceClient(conn), roles: chabipb.NewRoleServiceClient(conn)})
}

type grpcDriver struct {
	adminKey string
	tenants  chabipb.TenantServiceClient
	apps     chabipb.ApplicationServiceClient
	auth     chabipb.AuthServiceClient
	account  chabipb.AccountServiceClient
	users    chabipb.UserServiceClient
	roles    chabipb.RoleServiceClient
}

// as sends the bearer credential in the authorization metadata.
func as(ctx context.Context, bearer string) context.Context {
	if bearer == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
}

// fail turns a gRPC error into an *apiError when Chabi refused the call: its
// code and the reason in the ErrorInfo detail (docs/grpc.md). Any other error
// (unavailable, deadline) is kept apart, without the message.
func fail(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return errors.New("the call failed without a gRPC status")
	}
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetDomain() == "chabi" && info.GetReason() != "" {
			return &apiError{status: st.Code().String(), code: info.GetReason()}
		}
	}
	return fmt.Errorf("the call failed with gRPC code %s", st.Code())
}

func (d *grpcDriver) createTenant(ctx context.Context, slug string) (string, error) {
	res, err := d.tenants.CreateTenant(as(ctx, d.adminKey), &chabipb.CreateTenantRequest{Slug: slug, Name: "Journey " + slug})
	return res.GetTenant().GetId(), fail(err)
}

func (d *grpcDriver) createApplication(ctx context.Context, tenantID, name string) (application, error) {
	res, err := d.apps.CreateApplication(as(ctx, d.adminKey), &chabipb.CreateApplicationRequest{TenantId: tenantID, Name: name, Type: "confidential"})
	return application{clientID: res.GetApplication().GetClientId(), secret: res.GetClientSecret()}, fail(err)
}

func (d *grpcDriver) register(ctx context.Context, app application, email, password string) (string, error) {
	res, err := d.auth.Register(ctx, &chabipb.RegisterRequest{ClientId: app.clientID, ClientSecret: app.secret, Email: email, Password: password})
	return res.GetUser().GetId(), fail(err)
}

func (d *grpcDriver) login(ctx context.Context, app application, email, password string) (tokens, error) {
	res, err := d.auth.Login(ctx, &chabipb.LoginRequest{ClientId: app.clientID, ClientSecret: app.secret, Email: email, Password: password})
	return tokens{access: res.GetTokens().GetAccessToken(), refresh: res.GetTokens().GetRefreshToken()}, fail(err)
}

func (d *grpcDriver) profileEmail(ctx context.Context, access string) (string, error) {
	res, err := d.account.GetMe(as(ctx, access), &chabipb.GetMeRequest{})
	return res.GetUser().GetEmail(), fail(err)
}

func (d *grpcDriver) listUsers(ctx context.Context, access, tenantID string) ([]string, error) {
	res, err := d.users.ListUsers(as(ctx, access), &chabipb.ListUsersRequest{TenantId: tenantID, Limit: 100})
	emails := make([]string, 0, len(res.GetUsers()))
	for _, u := range res.GetUsers() {
		emails = append(emails, u.GetEmail())
	}
	return emails, fail(err)
}

func (d *grpcDriver) roleID(ctx context.Context, tenantID, name string) (string, error) {
	res, err := d.roles.ListRoles(as(ctx, d.adminKey), &chabipb.ListRolesRequest{TenantId: tenantID, Limit: 100})
	if err != nil {
		return "", fail(err)
	}
	for _, r := range res.GetRoles() {
		if r.GetName() == name {
			return r.GetId(), nil
		}
	}
	return "", errors.New("the tenant has no such role")
}

func (d *grpcDriver) assignRole(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := d.users.AssignUserRole(as(ctx, d.adminKey), &chabipb.AssignUserRoleRequest{TenantId: tenantID, UserId: userID, RoleId: roleID})
	return fail(err)
}

func (d *grpcDriver) unassignRole(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := d.users.UnassignUserRole(as(ctx, d.adminKey), &chabipb.UnassignUserRoleRequest{TenantId: tenantID, UserId: userID, RoleId: roleID})
	return fail(err)
}

func (d *grpcDriver) refresh(ctx context.Context, app application, refreshToken string) (tokens, error) {
	res, err := d.auth.Refresh(ctx, &chabipb.RefreshRequest{ClientId: app.clientID, ClientSecret: app.secret, RefreshToken: refreshToken})
	return tokens{access: res.GetTokens().GetAccessToken(), refresh: res.GetTokens().GetRefreshToken()}, fail(err)
}

func (d *grpcDriver) logout(ctx context.Context, access string) error {
	_, err := d.auth.Logout(as(ctx, access), &chabipb.LogoutRequest{})
	return fail(err)
}

// refusalStatus: docs/grpc.md maps forbidden to PERMISSION_DENIED and both
// refresh errors to UNAUTHENTICATED.
func (d *grpcDriver) refusalStatus(code string) string {
	if code == codeForbidden {
		return codes.PermissionDenied.String()
	}
	return codes.Unauthenticated.String()
}
