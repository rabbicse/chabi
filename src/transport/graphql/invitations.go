package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Invitations: an administrator invites a person into a tenant, and the person
// accepts with a password or with OPAQUE (experimental, off by default, not
// independently reviewed). The administrators' fields go through
// resolver.tenantAdmin, as in resolvers_manage.go. The person's four are for an
// application, which REST serves under /api/v1/auth/: they are rate limited and
// authenticate the application as Register does, which is also what stops a
// disabled tenant or application.
//
// The token is a secret. Nothing here may log it or put it in an error;
// Handler.present takes it out of what the engine says about a document.

func (r *resolver) Invitations(ctx context.Context, args struct {
	TenantID graphql.ID
	Status   *string
	pageArgs
}) (*connection[invitation], error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, info, err := r.svc.ListInvitations(ctx, tenantID, deref(args.Status), pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newInvitation, info, pg), nil
}

func (r *resolver) Invitation(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*invitation, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	i, err := r.svc.GetInvitation(ctx, tenantID, string(args.ID))
	if err != nil {
		return nil, err
	}
	return newInvitation(i), nil
}

func (r *resolver) CreateInvitation(ctx context.Context, args struct {
	TenantID          graphql.ID
	Email             string
	Name              *string
	RoleIDs, GroupIDs *[]graphql.ID
	Fields            *fieldValues
	ExpiresInSeconds  *int32
	SendEmail         *bool
}) (*invitationWithToken, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	i, token, err := r.svc.CreateInvitation(ctx, tenantID, service.InvitationInput{Email: args.Email, Name: args.Name,
		RoleIDs: plainIDs(deref(args.RoleIDs)), GroupIDs: plainIDs(deref(args.GroupIDs)), Fields: deref(args.Fields),
		ExpiresIn: seconds(args.ExpiresInSeconds), SendEmail: args.SendEmail}, m)
	if err != nil {
		return nil, err
	}
	return &invitationWithToken{Invitation: newInvitation(i), Token: optional(token)}, nil
}

func (r *resolver) ResendInvitation(ctx context.Context, args struct {
	TenantID, ID     graphql.ID
	ExpiresInSeconds *int32
	SendEmail        *bool
}) (*invitationWithToken, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	i, token, err := r.svc.ResendInvitation(ctx, tenantID, string(args.ID),
		service.ResendInput{ExpiresIn: seconds(args.ExpiresInSeconds), SendEmail: args.SendEmail}, m)
	if err != nil {
		return nil, err
	}
	return &invitationWithToken{Invitation: newInvitation(i), Token: optional(token)}, nil
}

func (r *resolver) RevokeInvitation(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RevokeInvitation(ctx, tenantID, string(args.ID), m))
}

// InspectInvitation changes nothing, but is a mutation, so that no client or
// cache takes a request with a token for one that it may send as a GET.
func (r *resolver) InspectInvitation(ctx context.Context, args struct {
	clientArgs
	Token string
}) (*invitationInfo, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	i, err := r.svc.InspectInvitation(ctx, app, args.Token, c.meta)
	if err != nil {
		return nil, err
	}
	return &invitationInfo{TenantName: i.TenantName, Email: i.Email, Name: i.Name, ExpiresAt: ts(i.ExpiresAt)}, nil
}

// AcceptInvitation creates the user and answers as Register does.
func (r *resolver) AcceptInvitation(ctx context.Context, args struct {
	clientArgs
	Token, Password string
	Name            *string
	Fields          *fieldValues
}) (*user, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	u, err := r.svc.AcceptInvitation(ctx, app, service.AcceptInput{Token: args.Token, Password: args.Password, Name: args.Name, Fields: deref(args.Fields)}, c.meta)
	if err != nil {
		return nil, err
	}
	return newUser(u), nil
}

// StartOpaqueInvitation is the first request of accepting with OPAQUE. The
// invitation is not used up until the finish.
func (r *resolver) StartOpaqueInvitation(ctx context.Context, args struct {
	clientArgs
	Token               string
	Name                *string
	Fields              *fieldValues
	RegistrationRequest string
}) (*opaqueRegistration, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	request, err := opaqueBytes("registrationRequest", args.RegistrationRequest)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.OPAQUEInvitationStart(ctx, app, service.OPAQUEInvitationInput{Token: args.Token, Name: args.Name, Fields: deref(args.Fields)}, request, c.meta)
	if err != nil {
		return nil, err
	}
	return newOpaqueRegistration(reg), nil
}

// FinishOpaqueInvitation creates the user and answers as Register does.
func (r *resolver) FinishOpaqueInvitation(ctx context.Context, args struct {
	clientArgs
	Token, RegistrationID, Record string
}) (*user, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	record, err := opaqueBytes("record", args.Record)
	if err != nil {
		return nil, err
	}
	u, err := r.svc.OPAQUEInvitationFinish(ctx, app, args.Token, args.RegistrationID, record, c.meta)
	if err != nil {
		return nil, err
	}
	return newUser(u), nil
}

func plainIDs(ids []graphql.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

func seconds(n *int32) *int64 {
	if n == nil {
		return nil
	}
	v := int64(*n)
	return &v
}
