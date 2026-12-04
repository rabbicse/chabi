package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Known devices: the caller's own (AccountService) and, for administrators,
// those of a tenant's users (DeviceService).

// signInMeta is a sign-in's Meta with what it says about its device.
func signInMeta(ctx context.Context, deviceToken string, remember bool) service.Meta {
	m := meta(ctx)
	m.DeviceToken, m.RememberDevice = deviceToken, remember
	return m
}

func (a *api) ListMyDevices(ctx context.Context, req *chabipb.ListMyDevicesRequest) (*chabipb.ListMyDevicesResponse, error) {
	p, _, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListDevices(ctx, p.TenantID, p.UserID, pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListMyDevicesResponse{Devices: each(list, deviceMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) RenameMyDevice(ctx context.Context, req *chabipb.RenameMyDeviceRequest) (*chabipb.RenameMyDeviceResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	d, err := a.svc.RenameDevice(ctx, p, req.GetDeviceId(), req.GetName(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.RenameMyDeviceResponse{Device: deviceMsg(d)}, nil
}

func (a *api) RemoveMyDevice(ctx context.Context, req *chabipb.RemoveMyDeviceRequest) (*chabipb.RemoveMyDeviceResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveDevice(ctx, p.TenantID, p.UserID, req.GetDeviceId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemoveMyDeviceResponse{}, nil
}

func (a *api) ForgetRememberedDevices(ctx context.Context, _ *chabipb.ForgetRememberedDevicesRequest) (*chabipb.ForgetRememberedDevicesResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.ForgetRememberedDevices(ctx, p, m); err != nil {
		return nil, err
	}
	return &chabipb.ForgetRememberedDevicesResponse{}, nil
}

func (a *api) ListUserDevices(ctx context.Context, req *chabipb.ListUserDevicesRequest) (*chabipb.ListUserDevicesResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListDevices(ctx, req.GetTenantId(), req.GetUserId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUserDevicesResponse{Devices: each(list, deviceMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) RemoveUserDevice(ctx context.Context, req *chabipb.RemoveUserDeviceRequest) (*chabipb.RemoveUserDeviceResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveDevice(ctx, req.GetTenantId(), req.GetUserId(), req.GetDeviceId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemoveUserDeviceResponse{}, nil
}
