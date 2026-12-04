package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Known devices: the fields REST serves under /api/v1/users/me/devices and
// /api/v1/tenants/{tenant_id}/users/{id}/devices.

// signInMeta is a sign-in's Meta with what it says about its device.
func signInMeta(m service.Meta, deviceToken *string, remember *bool) service.Meta {
	m.DeviceToken = deref(deviceToken)
	m.RememberDevice = deref(remember)
	return m
}

func (r *resolver) MyDevices(ctx context.Context, args pageArgs) (*connection[device], error) {
	p, _, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, total, err := r.svc.ListDevices(ctx, p.TenantID, p.UserID, pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newDevice, total, pg), nil
}

func (r *resolver) RenameMyDevice(ctx context.Context, args struct {
	DeviceID graphql.ID
	Name     string
}) (*device, error) {
	p, m, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	d, err := r.svc.RenameDevice(ctx, p, string(args.DeviceID), args.Name, m)
	if err != nil {
		return nil, err
	}
	return newDevice(d), nil
}

func (r *resolver) RemoveMyDevice(ctx context.Context, args struct{ DeviceID graphql.ID }) (*bool, error) {
	p, m, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveDevice(ctx, p.TenantID, p.UserID, string(args.DeviceID), m))
}

func (r *resolver) ForgetRememberedDevices(ctx context.Context) (*bool, error) {
	p, m, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.ForgetRememberedDevices(ctx, p, m))
}

func (r *resolver) UserDevices(ctx context.Context, args struct {
	TenantID, UserID graphql.ID
	pageArgs
}) (*connection[device], error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, total, err := r.svc.ListDevices(ctx, tenantID, string(args.UserID), pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newDevice, total, pg), nil
}

func (r *resolver) RemoveUserDevice(ctx context.Context, args struct{ TenantID, UserID, DeviceID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveDevice(ctx, tenantID, string(args.UserID), string(args.DeviceID), m))
}
