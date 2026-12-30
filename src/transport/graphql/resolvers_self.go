package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Self-service: the fields REST serves under /api/v1/users/me. They act on
// the user behind the bearer access token and on nobody else.

func (r *resolver) Me(ctx context.Context) (*profile, error) {
	p, _, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	pr, err := r.svc.GetProfile(ctx, p)
	if err != nil {
		return nil, err
	}
	return newProfile(pr), nil
}

// UpdateMe returns the user; its etag is the tag of the updated profile, the
// one the next ifMatch of updateMe compares.
func (r *resolver) UpdateMe(ctx context.Context, args struct {
	Name    *string
	Fields  *fieldValues
	IfMatch *string
}) (*user, error) {
	p, m, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IfMatch: args.IfMatch}).apply(&m); err != nil {
		return nil, err
	}
	pr, err := r.svc.UpdateProfile(ctx, p, service.ProfileInput{Name: args.Name, Fields: deref(args.Fields)}, m)
	if err != nil {
		return nil, err
	}
	u := newUser(pr.UserView)
	u.Etag = service.ProfileETag(pr)
	return u, nil
}

func (r *resolver) ChangePassword(ctx context.Context, args struct{ CurrentPassword, NewPassword string }) (*bool, error) {
	p, m, err := r.throttledUser(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.ChangePassword(ctx, p, args.CurrentPassword, args.NewPassword, m))
}

func (r *resolver) MySessions(ctx context.Context, args pageArgs) (*connection[session], error) {
	p, _, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, info, err := r.svc.ListSessions(ctx, p.TenantID, p.UserID, true, pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newSession, info, pg), nil
}

func (r *resolver) RevokeMySession(ctx context.Context, args struct{ SessionID graphql.ID }) (*bool, error) {
	p, m, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RevokeSession(ctx, p.TenantID, p.UserID, string(args.SessionID), m))
}
