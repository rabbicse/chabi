package mongostore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// TestMongoOldRecords covers an update in progress: records written by the
// previous version have none of the single sign-on fields.
func TestMongoOldRecords(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	at := func(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
	for _, x := range []struct {
		c   interface{ Name() string }
		doc bson.D
	}{
		{st.tenants, bson.D{{Key: "_id", Value: "t1"}, {Key: "slug", Value: "acme"}, {Key: "name", Value: "Acme"},
			{Key: "status", Value: "active"}, {Key: "created_at", Value: at(1000)}, {Key: "updated_at", Value: at(2000)}}},
		{st.applications, bson.D{{Key: "_id", Value: "a1"}, {Key: "tenant_id", Value: "t1"}, {Key: "name", Value: "Web"},
			{Key: "type", Value: "confidential"}, {Key: "client_id", Value: "app_1"}, {Key: "client_secret_hash", Value: "hash"},
			{Key: "redirect_uris", Value: bson.A{"https://a.test/cb"}}, {Key: "allowed_origins", Value: bson.A{}},
			{Key: "access_token_ttl", Value: int64(900)}, {Key: "refresh_token_ttl", Value: int64(3600)},
			{Key: "status", Value: "active"}, {Key: "created_at", Value: at(1000)}, {Key: "updated_at", Value: at(2000)}}},
		{st.sessions, bson.D{{Key: "_id", Value: "s1"}, {Key: "tenant_id", Value: "t1"}, {Key: "user_id", Value: "u1"},
			{Key: "application_id", Value: "a1"}, {Key: "ip", Value: "1.2.3.4"}, {Key: "user_agent", Value: "ua"},
			{Key: "created_at", Value: at(3000)}, {Key: "last_used_at", Value: at(4000)}, {Key: "expires_at", Value: at(5000)},
			{Key: "revoked_at", Value: nil}}},
	} {
		_, err := st.tenants.Database().Collection(x.c.Name()).InsertOne(ctx, x.doc)
		must(t, err)
	}

	tn, err := st.GetTenant(ctx, "t1")
	must(t, err)
	if tn.Slug != "acme" || tn.SSOApplicationID != "" || tn.MFARememberDays != 0 || !tn.UpdatedAt.Equal(at(2000)) {
		t.Errorf("tenant = %+v", tn)
	}
	a, err := st.GetApplication(ctx, "t1", "a1")
	must(t, err)
	if a.ClientID != "app_1" || a.RefreshTokenTTL != 3600 || a.SSOEnabled || a.TrackDevices {
		t.Errorf("application = %+v", a)
	}
	s, err := st.GetSession(ctx, "s1")
	must(t, err)
	if s.UserID != "u1" || !s.LastUsedAt.Equal(at(4000)) || s.SSOSessionID != "" || s.DeviceID != "" || !s.AuthTime.Equal(at(3000)) {
		t.Errorf("session = %+v, want no link and the creation time as its auth time", s)
	}
	list, _, err := st.ListSessions(ctx, "t1", store.SessionFilter{}, store.Page{Limit: 10})
	must(t, err)
	if len(list) != 1 || !list[0].AuthTime.Equal(at(3000)) {
		t.Errorf("listed sessions = %+v", list)
	}
}

func ssoSession(u *domain.User, a *domain.Application) *domain.SSOSession {
	return &domain.SSOSession{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID,
		TokenHash: security.NewID(), SecurityStamp: "stamp", AuthTime: now, CreatedAt: now, LastUsedAt: now,
		ExpiresAt: now.Add(time.Hour)}
}

// TestMongoSSOCheckIsLinearizable: with any other read, a primary that has
// just been replaced could miss an end that had already finished.
func TestMongoSSOCheckIsLinearizable(t *testing.T) {
	var armed atomic.Bool
	var reads, strong atomic.Int32
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if armed.Load() && collection == "sso_sessions" {
			reads.Add(1)
			if command == "find" && linearizable(full) {
				strong.Add(1)
			}
		}
	})
	p := addPeople(t, st)
	x := ssoSession(p.user, p.app)
	must(t, st.CreateSSOSession(t.Context(), x))
	armed.Store(true)
	must(t, st.CheckSSOSession(t.Context(), p.tenant.ID, p.user.ID, x.ID))
	if reads.Load() != 1 || strong.Load() != 1 {
		t.Fatalf("CheckSSOSession sent %d commands, %d of them linearizable finds; want 1 of each", reads.Load(), strong.Load())
	}
}

// TestMongoEndsManySSOSessions: MongoDB ends and revokes in groups, which must
// add up to everything that matches.
func TestMongoEndsManySSOSessions(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	keepUser := addUser(t, st, p.tenant.ID)
	keep := ssoSession(keepUser, p.app)
	must(t, st.CreateSSOSession(t.Context(), keep))
	keepSession := session(keepUser, p.app)
	keepSession.SSOSessionID = keep.ID
	must(t, st.CreateSession(t.Context(), keepSession))

	const n = 2*batchSize + 1
	var shared, sessions []any
	for range n {
		x := ssoSession(p.user, p.app)
		s := session(p.user, p.app)
		s.SSOSessionID = x.ID
		shared, sessions = append(shared, (*ssoSessionDoc)(x)), append(sessions, (*sessionDoc)(s))
	}
	_, err := st.ssoSessions.InsertMany(t.Context(), shared)
	must(t, err)
	_, err = st.sessions.InsertMany(t.Context(), sessions)
	must(t, err)

	filter := store.SSOFilter{UserID: p.user.ID}
	if got, err := st.EndSSOSessions(t.Context(), p.tenant.ID, filter, now); err != nil || got != n {
		t.Fatalf("ended %d, %v; want %d", got, err, n)
	}
	if got, err := st.RevokeSSOSessions(t.Context(), p.tenant.ID, filter, now); err != nil || got != n {
		t.Fatalf("revoked %d, %v; want %d", got, err, n)
	}
	if left := count(t, st.ssoSessions, bson.D{eq("ended_at", nil)}); left != 1 {
		t.Errorf("%d shared sign-ins have not ended, want 1", left)
	}
	if left := count(t, st.sessions, bson.D{eq("revoked_at", nil)}); left != 1 {
		t.Errorf("%d sessions are not revoked, want 1", left)
	}
	must(t, st.CheckSSOSession(t.Context(), p.tenant.ID, keepUser.ID, keep.ID))
}

// TestMongoSSOSessionOnAUserBeingDeleted checks that a shared sign-in cannot
// start once deleting its user or sign-in app has begun.
func TestMongoSSOSessionOnAUserBeingDeleted(t *testing.T) {
	for name, close := range map[string]func(p people) parent{
		"user":        func(p people) parent { return parent{nil, owned(p.tenant.ID, p.user.ID)} },
		"application": func(p people) parent { return parent{nil, owned(p.tenant.ID, p.app.ID)} },
	} {
		t.Run(name, func(t *testing.T) {
			st := newStore(t)
			p := addPeople(t, st)
			c := map[string]*mongo.Collection{"user": st.users, "application": st.applications}[name]
			_, err := closeRecords(t.Context(), c, close(p).filter)
			must(t, err)
			if err := st.CreateSSOSession(t.Context(), ssoSession(p.user, p.app)); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("got %v, want ErrNotFound", err)
			}
			if n := count(t, st.ssoSessions, bson.D{}); n != 0 {
				t.Errorf("%d shared sign-ins were left behind", n)
			}
		})
	}
}

// TestMongoCleanupKeepsARenewedSignIn renews a shared sign-in after cleanup
// has found it expired and checked for links, but before it deletes it.
func TestMongoCleanupKeepsARenewedSignIn(t *testing.T) {
	var renew atomic.Pointer[func()]
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if collection == "sessions" && command == "find" {
			if filter, ok := full.Lookup("filter").DocumentOK(); ok {
				if _, err := filter.LookupErr("sso_session_id"); err == nil {
					if f := renew.Swap(nil); f != nil {
						(*f)()
					}
				}
			}
		}
	})
	p := addPeople(t, st)
	x := ssoSession(p.user, p.app)
	x.ExpiresAt = now.Add(-time.Hour)
	must(t, st.CreateSSOSession(t.Context(), x))
	gone := ssoSession(p.user, p.app)
	gone.ExpiresAt = now.Add(-time.Hour)
	must(t, st.CreateSSOSession(t.Context(), gone))

	renewed := false
	f := func() {
		y := *x
		y.TokenHash, y.ExpiresAt = "renewed", now.Add(time.Hour)
		must(t, st.RenewSSOSession(context.Background(), &y, x.TokenHash))
		renewed = true
	}
	renew.Store(&f)
	n, err := st.DeleteExpired(t.Context(), now)
	must(t, err)
	if !renewed {
		t.Fatal("cleanup never looked for linked sessions")
	}
	if _, err := st.GetSSOSession(t.Context(), p.tenant.ID, x.ID); err != nil {
		t.Errorf("cleanup deleted the renewed shared sign-in: %v", err)
	}
	if _, err := st.GetSSOSession(t.Context(), p.tenant.ID, gone.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("cleanup kept an expired shared sign-in: %v", err)
	}
	if n != 1 {
		t.Errorf("cleanup deleted %d records, want 1", n)
	}
}
