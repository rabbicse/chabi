package mongostore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

var dbSeq atomic.Int64

// testDSN returns CHABI_TEST_MONGODB_DSN with a new database name. The variable
// must name a replica set and have a database name, such as
// mongodb://127.0.0.1:27017/chabi?replicaSet=rs0.
func testDSN(t *testing.T) (dsn, db string) {
	t.Helper()
	dsn = os.Getenv("CHABI_TEST_MONGODB_DSN")
	if dsn == "" {
		if os.Getenv("CHABI_TEST_REQUIRE_SERVICES") == "1" {
			t.Fatal("CHABI_TEST_MONGODB_DSN is not set, but CHABI_TEST_REQUIRE_SERVICES=1 requires this service")
		}
		t.Skip("set CHABI_TEST_MONGODB_DSN to run this test")
	}
	old, err := databaseName(dsn)
	if err != nil {
		t.Fatal("CHABI_TEST_MONGODB_DSN has no database name")
	}
	db = fmt.Sprintf("chabi_test_%d_%d", os.Getpid(), dbSeq.Add(1))
	base, query, _ := strings.Cut(dsn, "?")
	return strings.TrimSuffix(base, old) + db + "?" + query, db
}

// unmigrated opens a new, empty database and drops it when the test ends.
// Before each command is sent, it calls the hooks with the command's name, its
// collection and the command itself.
func unmigrated(t *testing.T, hooks ...func(command, collection string, full bson.Raw)) *Store {
	t.Helper()
	dsn, _ := testDSN(t)
	opts, db, err := clientOptions(dsn, 50)
	must(t, err)
	opts.SetMonitor(&event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
		collection, _ := e.Command.Lookup(e.CommandName).StringValueOK()
		for _, hook := range hooks {
			hook(e.CommandName, collection, e.Command)
		}
	}})
	st, err := connect(t.Context(), opts, db)
	must(t, err)
	t.Cleanup(func() {
		if err := st.tenants.Database().Drop(context.Background()); err != nil {
			t.Errorf("drop test database: %v", err)
		}
		st.Close()
	})
	return st
}

func newStore(t *testing.T, hooks ...func(command, collection string, full bson.Raw)) *Store {
	t.Helper()
	st := unmigrated(t, hooks...)
	created, err := st.Migrate(t.Context())
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(created) == 0 {
		t.Fatal("no indexes were created in an empty database")
	}
	if again, err := st.Migrate(t.Context()); err != nil || len(again) != 0 {
		t.Fatalf("migrating again: created=%v err=%v", again, err)
	}
	return st
}

func TestMongoConformance(t *testing.T) {
	testDSN(t)
	storetest.Run(t, func(t *testing.T) store.Store { return newStore(t) })
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// people is a tenant with one application and one user.
type people struct {
	tenant *domain.Tenant
	app    *domain.Application
	user   *domain.User
}

var now = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func addUser(t *testing.T, st *Store, tenantID string) *domain.User {
	t.Helper()
	u := &domain.User{ID: security.NewID(), TenantID: tenantID, Email: security.NewID() + "@example.com",
		Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateUser(t.Context(), u))
	return u
}

func addApp(t *testing.T, st *Store, tenantID string) *domain.Application {
	t.Helper()
	a := &domain.Application{ID: security.NewID(), TenantID: tenantID, Name: security.NewID(), ClientID: security.NewID(),
		Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateApplication(t.Context(), a))
	return a
}

func addPeople(t *testing.T, st *Store) people {
	t.Helper()
	tn := &domain.Tenant{ID: security.NewID(), Slug: security.NewID(), Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
	must(t, st.CreateTenant(t.Context(), tn))
	return people{tn, addApp(t, st, tn.ID), addUser(t, st, tn.ID)}
}

func session(u *domain.User, a *domain.Application) *domain.Session {
	return &domain.Session{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: a.ID,
		CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(time.Hour)}
}

func device(u *domain.User) *domain.Device {
	return &domain.Device{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, Name: "d", CreatedAt: now,
		LastSeenAt: now, TokenHash: security.NewID()}
}

func refreshToken(s *domain.Session) *domain.RefreshToken {
	return &domain.RefreshToken{ID: security.NewID(), SessionID: s.ID, TokenHash: security.NewID(), CreatedAt: now, ExpiresAt: s.ExpiresAt}
}

func code(s *domain.Session) *domain.AuthorizationCode {
	return &domain.AuthorizationCode{ID: security.NewID(), CodeHash: security.NewID(), TenantID: s.TenantID,
		ApplicationID: s.ApplicationID, UserID: s.UserID, SessionID: s.ID, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
}

func count(t *testing.T, c *mongo.Collection, filter bson.D) int64 {
	t.Helper()
	n, err := c.CountDocuments(t.Context(), filter)
	must(t, err)
	return n
}

func linearizable(command bson.Raw) bool {
	level, _ := command.Lookup("readConcern", "level").StringValueOK()
	return level == "linearizable"
}

// TestMongoNothingOutlivesItsParent creates records while their parent is being
// deleted. MongoDB has no foreign keys, so only the store can stop a session
// from outliving its user or application. Creating must either finish first,
// and be deleted with the parent, or fail with ErrNotFound.
func TestMongoNothingOutlivesItsParent(t *testing.T) {
	// step is what the next matching command waits for, once.
	type step struct {
		command, collection string
		do                  func()
	}
	var next atomic.Pointer[step]
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if command == "find" && !linearizable(full) {
			return // only the check after the insert guarantees anything
		}
		if x := next.Load(); x != nil && x.command == command && x.collection == collection && next.CompareAndSwap(x, nil) {
			x.do()
		}
	})
	p := addPeople(t, st)
	tenant := p.tenant.ID

	// Each case's collection and its parent's.
	children := map[string][2]string{
		"session and application":           {"sessions", "applications"},
		"session and user":                  {"sessions", "users"},
		"refresh token and user":            {"refresh_tokens", "sessions"},
		"refresh token and expired session": {"refresh_tokens", "sessions"},
		"code and application":              {"authorization_codes", "sessions"},
		"verification token and user":       {"verification_tokens", "users"},
		"legacy credential and user":        {"legacy_credentials", "users"},
		"device and user":                   {"devices", "users"},
		"session and device":                {"sessions", "devices"},
		"passkey and user":                  {"passkeys", "users"},
		"delivery and endpoint":             {"webhook_deliveries", "webhook_endpoints"},
		"delivery by fan-out and endpoint":  {"webhook_deliveries", "webhook_endpoints"},
	}
	cases := map[string]func(t *testing.T) (remove, create func(context.Context) error, left func() int64){
		"session and application": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			a := addApp(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteApplication(ctx, tenant, a.ID) },
				func(ctx context.Context) error { return st.CreateSession(ctx, session(p.user, a)) },
				func() int64 { return count(t, st.sessions, bson.D{eq("application_id", a.ID)}) }
		},
		"session and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error { return st.CreateSession(ctx, session(u, p.app)) },
				func() int64 { return count(t, st.sessions, bson.D{eq("user_id", u.ID)}) }
		},
		"refresh token and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			s := session(u, p.app)
			must(t, st.CreateSession(t.Context(), s))
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error { return st.CreateRefreshToken(ctx, refreshToken(s)) },
				func() int64 { return count(t, st.refreshTokens, bson.D{eq("session_id", s.ID)}) }
		},
		"refresh token and expired session": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			s := session(p.user, p.app)
			s.ExpiresAt = now.Add(-time.Hour)
			must(t, st.CreateSession(t.Context(), s))
			return func(ctx context.Context) error { _, err := st.DeleteExpired(ctx, now); return err },
				func(ctx context.Context) error {
					tok := refreshToken(s)
					tok.ExpiresAt = now.Add(time.Hour) // only deleted with its session
					return st.CreateRefreshToken(ctx, tok)
				},
				func() int64 { return count(t, st.refreshTokens, bson.D{eq("session_id", s.ID)}) }
		},
		"code and application": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			a := addApp(t, st, tenant)
			s := session(p.user, a)
			must(t, st.CreateSession(t.Context(), s))
			return func(ctx context.Context) error { return st.DeleteApplication(ctx, tenant, a.ID) },
				func(ctx context.Context) error { return st.CreateAuthorizationCode(ctx, code(s)) },
				func() int64 { return count(t, st.codes, bson.D{eq("application_id", a.ID)}) }
		},
		"verification token and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error {
					return st.CreateVerificationToken(ctx, &domain.VerificationToken{ID: security.NewID(), TenantID: tenant, UserID: u.ID,
						Purpose: domain.PurposePasswordReset, TokenHash: security.NewID(), CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
				},
				func() int64 { return count(t, st.verificationTokens, bson.D{eq("user_id", u.ID)}) }
		},
		"legacy credential and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error {
					err := st.CreateLegacyCredential(ctx, &domain.LegacyCredential{UserID: u.ID, TenantID: tenant,
						Username: u.ID, Salt: []byte{1}, Verifier: []byte{2}, CreatedAt: now})
					if errors.Is(err, domain.ErrConflict) {
						return nil // another goroutine added the user's only one
					}
					return err
				},
				func() int64 { return count(t, st.legacyCredentials, bson.D{eq("_id", u.ID)}) }
		},
		"device and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error { return st.CreateDevice(ctx, device(u)) },
				func() int64 { return count(t, st.devices, bson.D{eq("user_id", u.ID)}) }
		},
		"passkey and user": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			u := addUser(t, st, tenant)
			return func(ctx context.Context) error { return st.DeleteUser(ctx, tenant, u.ID) },
				func(ctx context.Context) error {
					return st.CreatePasskey(ctx, passkey(u, "example.com", []byte(security.NewID())))
				},
				func() int64 { return count(t, st.passkeys, bson.D{eq("user_id", u.ID)}) }
		},
		"delivery and endpoint": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			e := webhookEndpoint(tenant)
			must(t, st.CreateWebhookEndpoint(t.Context(), e))
			return func(ctx context.Context) error { return st.DeleteWebhookEndpoint(ctx, tenant, e.ID) },
				func(ctx context.Context) error { return st.CreateWebhookDelivery(ctx, webhookDelivery(e)) },
				func() int64 { return count(t, st.webhookDeliveries, bson.D{eq("endpoint_id", e.ID)}) }
		},
		"delivery by fan-out and endpoint": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			e := webhookEndpoint(tenant)
			must(t, st.CreateWebhookEndpoint(t.Context(), e))
			return func(ctx context.Context) error { return st.DeleteWebhookEndpoint(ctx, tenant, e.ID) },
				func(ctx context.Context) error {
					_, o := webhookRow(tenant)
					o.LeaseToken = "fan"
					if err := insert(ctx, st.webhookOutbox, (*webhookEventDoc)(o)); err != nil {
						return err
					}
					d := webhookDelivery(e)
					if err := st.FanOutWebhookEvent(ctx, o.ID, "fan", []*domain.WebhookDelivery{d}); err != nil {
						return err
					}
					// A fan-out skips a delivery without an error: look for it,
					// to report ErrNotFound as the other cases do.
					_, err := st.GetWebhookDelivery(ctx, tenant, e.ID, d.ID)
					return err
				},
				func() int64 { return count(t, st.webhookDeliveries, bson.D{eq("endpoint_id", e.ID)}) }
		},
		// A device's sessions are revoked, not deleted, so only an active one
		// would outlive it.
		"session and device": func(t *testing.T) (func(context.Context) error, func(context.Context) error, func() int64) {
			d := device(p.user)
			must(t, st.CreateDevice(t.Context(), d))
			return func(ctx context.Context) error {
					_, err := st.DeleteDevice(ctx, tenant, p.user.ID, d.ID, now)
					return err
				},
				func(ctx context.Context) error {
					s := session(p.user, p.app)
					s.DeviceID = d.ID
					return st.CreateSession(ctx, s)
				},
				func() int64 { return count(t, st.sessions, bson.D{eq("device_id", d.ID), eq("revoked_at", nil)}) }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			for range 5 {
				remove, create, left := setup(t)
				race(t, remove, create)
				if n := left(); n != 0 {
					t.Fatalf("at random times: %d records outlived their parent", n)
				}
			}

			// Run one in the middle of the other.
			for _, x := range []struct {
				name, command, collection string
				outer                     bool // whether create is the one interrupted
			}{
				{"delete just before the insert", "insert", children[name][0], true},
				{"delete just after the insert", "find", children[name][1], true},
				{"insert just before the parent is deleted", "delete", children[name][1], false},
			} {
				remove, create, left := setup(t)
				outer, inner := remove, create
				if x.outer {
					outer, inner = create, remove
				}
				var innerErr error
				ran := false
				next.Store(&step{x.command, x.collection, func() {
					ran = true
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					innerErr = inner(ctx)
				}})
				outerErr := outer(t.Context())
				next.Store(nil)
				if !ran {
					t.Fatalf("%s: there was no %s on %s", x.name, x.command, x.collection)
				}
				createErr, removeErr := innerErr, outerErr
				if x.outer {
					createErr, removeErr = outerErr, innerErr
				}
				if removeErr != nil {
					t.Errorf("%s: delete: %v", x.name, removeErr)
				}
				if !errors.Is(createErr, domain.ErrNotFound) {
					t.Errorf("%s: create: got %v, want ErrNotFound", x.name, createErr)
				}
				if n := left(); n != 0 {
					t.Errorf("%s: %d records outlived their parent", x.name, n)
				}
			}
		})
	}
}

// race creates records from several goroutines during one delete.
func race(t *testing.T, remove, create func(context.Context) error) {
	t.Helper()
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * time.Millisecond / 2)
			if err := create(context.Background()); err != nil && !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("create: %v", err)
			}
		}()
	}
	if err := remove(t.Context()); err != nil {
		t.Errorf("delete: %v", err)
	}
	wg.Wait()
}

// TestMongoDeletesAreAllOrNothing checks, before each step of deleting a user,
// that the user and what is only useful with them exist together.
func TestMongoDeletesAreAllOrNothing(t *testing.T) {
	var st *Store
	var p people
	var armed atomic.Bool
	checks, commits := 0, 0
	st = newStore(t, func(command, _ string, _ bson.Raw) {
		if (command != "delete" && command != "commitTransaction") || !armed.CompareAndSwap(true, false) {
			return
		}
		checks++
		if command == "commitTransaction" {
			commits++
		}
		if u, c, v := count(t, st.users, bson.D{}), count(t, st.legacyCredentials, bson.D{}), count(t, st.verificationTokens, bson.D{}); u != c || u != v {
			t.Errorf("before %s: %d users, %d credentials, %d verification tokens", command, u, c, v)
		}
		armed.Store(true)
	})
	p = addPeople(t, st)
	must(t, st.CreateLegacyCredential(t.Context(), &domain.LegacyCredential{UserID: p.user.ID, TenantID: p.tenant.ID, Username: "ada", CreatedAt: now}))
	must(t, st.CreateVerificationToken(t.Context(), &domain.VerificationToken{ID: security.NewID(), TenantID: p.tenant.ID, UserID: p.user.ID, TokenHash: "h", CreatedAt: now, ExpiresAt: now}))
	armed.Store(true)
	must(t, st.DeleteUser(t.Context(), p.tenant.ID, p.user.ID))
	armed.Store(false)
	if checks < 3 || commits == 0 {
		t.Errorf("only %d steps and %d commits were checked", checks, commits)
	}
	if c, v := count(t, st.legacyCredentials, bson.D{}), count(t, st.verificationTokens, bson.D{}); c != 0 || v != 0 {
		t.Errorf("%d credentials and %d verification tokens are left", c, v)
	}
}

// TestMongoRequestsHoldNoLocks checks that sign-ins, refreshes and signing out
// everywhere use no transactions, and that each new record's parent is checked
// with a linearizable read.
//
// If a request is cancelled, or Chabi stops, at the wrong moment, the server
// can keep a transaction and its locks for a minute. For a sign-in, that would
// lock out the user. And any other read could be answered by an old primary
// that has not yet learned that it was replaced, and that the parent is closed.
func TestMongoRequestsHoldNoLocks(t *testing.T) {
	var mu sync.Mutex
	checked := map[string]string{}
	var watching atomic.Bool
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if !watching.Load() {
			return
		}
		if _, err := full.LookupErr("startTransaction"); err == nil {
			t.Errorf("%s on %s started a transaction", command, collection)
		}
		if command == "find" {
			level, _ := full.Lookup("readConcern", "level").StringValueOK()
			mu.Lock()
			checked[collection] = level
			mu.Unlock()
		}
	})
	p := addPeople(t, st)
	expect := func(what string, want map[string]string, do func() error) {
		t.Helper()
		clear(checked)
		watching.Store(true)
		err := do()
		watching.Store(false)
		must(t, err)
		if fmt.Sprint(checked) != fmt.Sprint(want) {
			t.Errorf("%s: read concerns %v, want %v", what, checked, want)
		}
	}
	const strict = "linearizable"
	ctx := t.Context()
	s := session(p.user, p.app)
	tok := refreshToken(s)
	expect("sign-in", map[string]string{"users": strict, "applications": strict}, func() error { return st.CreateSession(ctx, s) })
	expect("new refresh token", map[string]string{"sessions": strict}, func() error { return st.CreateRefreshToken(ctx, tok) })
	expect("new code", map[string]string{"sessions": strict}, func() error { return st.CreateAuthorizationCode(ctx, code(s)) })
	expect("use refresh token", map[string]string{}, func() error { _, _, err := st.ConsumeRefreshToken(ctx, tok.TokenHash, now); return err })
	expect("extend session", map[string]string{}, func() error { return st.TouchSession(ctx, s.ID, now, now) })
	expect("new verification token", map[string]string{"users": strict}, func() error {
		return st.CreateVerificationToken(ctx, &domain.VerificationToken{ID: "v", TenantID: p.tenant.ID, UserID: p.user.ID, TokenHash: "v", CreatedAt: now, ExpiresAt: now})
	})
	expect("new legacy credential", map[string]string{"users": strict}, func() error {
		return st.CreateLegacyCredential(ctx, &domain.LegacyCredential{UserID: p.user.ID, TenantID: p.tenant.ID, Username: "ada", CreatedAt: now})
	})
	expect("sign out everywhere", map[string]string{"sessions": "majority"}, func() error {
		_, err := st.RevokeUserSessions(ctx, p.tenant.ID, p.user.ID, "", now)
		return err
	})
}

// TestMongoFailedInsertRemovesNothing: a record that conflicts with an existing
// one must not be removed as if it had just been added.
func TestMongoFailedInsertRemovesNothing(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	s := session(p.user, p.app)
	must(t, st.CreateSession(t.Context(), s))
	clash := *s
	clash.UserID = addUser(t, st, p.tenant.ID).ID
	if err := st.CreateSession(t.Context(), &clash); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("reusing an ID: got %v, want ErrConflict", err)
	}
	if got, err := st.GetSession(t.Context(), s.ID); err != nil || got.UserID != p.user.ID {
		t.Errorf("the first session was changed: %+v, %v", got, err)
	}
}

// TestMongoCancelledInsert cancels a request after its record is saved but
// before the parent is checked. The caller gets an error, so nothing may be left.
func TestMongoCancelledInsert(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var armed atomic.Bool
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if armed.Load() && command == "find" && collection == "users" && linearizable(full) {
			cancel()
		}
	})
	p := addPeople(t, st)
	armed.Store(true)
	if err := st.CreateSession(ctx, session(p.user, p.app)); err == nil {
		t.Fatal("the request was not cancelled")
	}
	if n := count(t, st.sessions, bson.D{}); n != 0 {
		t.Errorf("%d sessions were left behind", n)
	}
}

// TestMongoKeepsAnExtendedSession extends a session after cleanup has found it
// but before cleanup closes it. The session is in use, so it must be kept.
func TestMongoKeepsAnExtendedSession(t *testing.T) {
	var st *Store
	var id atomic.Value
	st = newStore(t, func(command, collection string, _ bson.Raw) {
		if command == "update" && collection == "sessions" {
			if v, _ := id.Swap("").(string); v != "" {
				if err := st.TouchSession(context.Background(), v, now, now.Add(time.Hour)); err != nil {
					t.Errorf("extend: %v", err)
				}
			}
		}
	})
	p := addPeople(t, st)
	s := session(p.user, p.app)
	s.ExpiresAt = now.Add(-time.Hour)
	must(t, st.CreateSession(t.Context(), s))
	tok := refreshToken(s)
	tok.ExpiresAt = now.Add(time.Hour)
	must(t, st.CreateRefreshToken(t.Context(), tok))
	id.Store(s.ID)
	if n, err := st.DeleteExpired(t.Context(), now); err != nil || n != 0 {
		t.Errorf("deleted %d records, err=%v; want 0", n, err)
	}
	if _, err := st.GetSession(t.Context(), s.ID); err != nil {
		t.Errorf("the session was deleted: %v", err)
	}
	if _, err := st.GetRefreshTokenByHash(t.Context(), tok.TokenHash); err != nil {
		t.Errorf("its refresh token was deleted: %v", err)
	}
	must(t, st.CreateRefreshToken(t.Context(), refreshToken(s))) // and it is still open
}

// TestMongoCancelledDelete cancels a request during its transaction, which must
// still finish: a cancelled one can stay open on the server, holding its locks.
func TestMongoCancelledDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	st := newStore(t, func(command, collection string, _ bson.Raw) {
		if command == "delete" && collection == "users" {
			cancel()
		}
	})
	p := addPeople(t, st)
	if err := st.DeleteUser(ctx, p.tenant.ID, p.user.ID); err != nil {
		t.Errorf("the transaction was cancelled: %v", err)
	}
	if _, err := st.GetUser(t.Context(), p.tenant.ID, p.user.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("the user is still there: %v", err)
	}
	if err := st.DeleteApplication(ctx, p.tenant.ID, p.app.ID); err == nil {
		t.Error("a delete started although its request was already cancelled")
	}
	// The request can also be cancelled after its records are closed, just
	// before the transaction. Then the transaction must not start.
	err := st.transact(ctx, func(context.Context) error {
		t.Error("a transaction started although its request was already cancelled")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}

// TestMongoParentsMustMatch checks that a record cannot join parents that do
// not belong together.
func TestMongoParentsMustMatch(t *testing.T) {
	st := newStore(t)
	a, b := addPeople(t, st), addPeople(t, st)
	ctx := t.Context()
	s := session(a.user, a.app)
	must(t, st.CreateSession(ctx, s))
	expect := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", what, err)
		}
	}
	expect("session with another tenant's application", st.CreateSession(ctx, session(a.user, b.app)))
	expect("session with another tenant's user", st.CreateSession(ctx, session(
		&domain.User{ID: b.user.ID, TenantID: a.tenant.ID}, a.app)))
	for what, change := range map[string]func(*domain.AuthorizationCode){
		"code for another user's session":        func(c *domain.AuthorizationCode) { c.UserID = addUser(t, st, a.tenant.ID).ID },
		"code for another application's session": func(c *domain.AuthorizationCode) { c.ApplicationID = addApp(t, st, a.tenant.ID).ID },
		"code for another tenant's session":      func(c *domain.AuthorizationCode) { c.TenantID = b.tenant.ID },
	} {
		c := code(s)
		change(c)
		expect(what, st.CreateAuthorizationCode(ctx, c))
	}
	expect("verification token for another tenant's user", st.CreateVerificationToken(ctx, &domain.VerificationToken{
		ID: "v", TenantID: b.tenant.ID, UserID: a.user.ID, TokenHash: "v", CreatedAt: now, ExpiresAt: now}))
	if n := count(t, st.sessions, bson.D{}) + count(t, st.codes, bson.D{}) + count(t, st.verificationTokens, bson.D{}); n != 1 {
		t.Errorf("%d records, want only the first session", n)
	}
}

// TestMongoMFAOnAUserBeingDeleted checks that MFA setup cannot start once
// deleting the user has begun.
func TestMongoMFAOnAUserBeingDeleted(t *testing.T) {
	st := newStore(t)
	u := addPeople(t, st).user
	_, err := closeRecords(t.Context(), st.users, owned(u.TenantID, u.ID))
	must(t, err)
	err = st.CreateMFA(t.Context(), &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: u.TenantID, CreatedAt: now})
	if !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
	if n := count(t, st.users, bson.D{eq("_id", u.ID), eq("mfa", bson.D{eq("$ne", nil)})}); n != 0 {
		t.Error("an MFA record was added")
	}
}

// TestMongoBusyApplication checks that many sign-ins at once all succeed.
func TestMongoBusyApplication(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	const logins = 200
	errs := make(chan error, logins)
	for range logins {
		go func() { errs <- st.CreateSession(context.Background(), session(p.user, p.app)) }()
	}
	for range logins {
		if err := <-errs; err != nil {
			t.Errorf("sign-in failed: %v", err)
		}
	}
	if n := count(t, st.sessions, bson.D{}); n != logins {
		t.Errorf("%d sessions, want %d", n, logins)
	}
}

// TestMongoBusyRecordsCannotBlockDeletes checks that constant traffic cannot
// stop an application or user from being deleted, or a user from being signed
// out. If it could, someone under attack would be unable to stop it.
func TestMongoBusyRecordsCannotBlockDeletes(t *testing.T) {
	st := newStore(t)
	signIn := func(p people) func(int) func(context.Context) error {
		return func(int) func(context.Context) error {
			return func(ctx context.Context) error { return st.CreateSession(ctx, session(p.user, p.app)) }
		}
	}
	refresh := func(p people) func(int) func(context.Context) error {
		return func(int) func(context.Context) error {
			s := session(p.user, p.app)
			must(t, st.CreateSession(t.Context(), s))
			return func(ctx context.Context) error { return st.CreateRefreshToken(ctx, refreshToken(s)) }
		}
	}
	for _, c := range []struct {
		name    string
		traffic func(people) func(worker int) func(context.Context) error
		act     func(ctx context.Context, p people) error
	}{
		{"delete application during sign-ins", signIn, func(ctx context.Context, p people) error {
			return st.DeleteApplication(ctx, p.tenant.ID, p.app.ID)
		}},
		{"delete user during sign-ins", signIn, func(ctx context.Context, p people) error {
			return st.DeleteUser(ctx, p.tenant.ID, p.user.ID)
		}},
		{"delete user during refreshes", refresh, func(ctx context.Context, p people) error {
			return st.DeleteUser(ctx, p.tenant.ID, p.user.ID)
		}},
		{"sign out everywhere during refreshes", refresh, func(ctx context.Context, p people) error {
			n, err := st.RevokeUserSessions(ctx, p.tenant.ID, p.user.ID, "", now)
			if err == nil && n != 40 {
				err = fmt.Errorf("revoked %d sessions, want 40", n)
			}
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := addPeople(t, st)
			start := c.traffic(p)
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			defer wg.Wait()
			defer cancel()
			var done atomic.Int64
			for w := range 40 {
				create := start(w)
				wg.Add(1)
				go func() {
					defer wg.Done()
					for ctx.Err() == nil {
						// Keep going after ErrNotFound, as an attacker would.
						if err := create(ctx); err == nil {
							done.Add(1)
						} else if ctx.Err() == nil && !errors.Is(err, domain.ErrNotFound) {
							t.Errorf("traffic: %v", err)
						}
					}
				}()
			}
			for done.Load() < 40 {
				time.Sleep(10 * time.Millisecond)
			}
			actCtx, stop := context.WithTimeout(t.Context(), 8*time.Second)
			defer stop()
			begin := time.Now()
			if err := c.act(actCtx, p); err != nil {
				t.Errorf("blocked for %v: %v", time.Since(begin).Round(time.Millisecond), err)
			}
			t.Logf("took %v", time.Since(begin).Round(time.Millisecond))
		})
	}
}

// TestMongoDeletesManySessions covers parents with more sessions than one
// transaction removes, and checks that another tenant cannot trigger it.
func TestMongoDeletesManySessions(t *testing.T) {
	st := newStore(t)
	p, other := addPeople(t, st), addPeople(t, st)
	keep := session(addUser(t, st, p.tenant.ID), p.app)
	must(t, st.CreateSession(t.Context(), keep))
	fill := func() {
		var sessions, tokens, codes []any
		for range 2*batchSize + 1 {
			s := session(p.user, p.app)
			sessions = append(sessions, (*sessionDoc)(s))
			tokens = append(tokens, (*refreshTokenDoc)(refreshToken(s)))
			codes = append(codes, (*codeDoc)(code(s)))
		}
		for c, docs := range map[*mongo.Collection][]any{st.sessions: sessions, st.refreshTokens: tokens, st.codes: codes} {
			_, err := c.InsertMany(t.Context(), docs)
			must(t, err)
		}
	}
	fill()
	before := count(t, st.sessions, bson.D{})
	for name, err := range map[string]error{
		"user":        st.DeleteUser(t.Context(), other.tenant.ID, p.user.ID),
		"application": st.DeleteApplication(t.Context(), other.tenant.ID, p.app.ID),
	} {
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("deleting another tenant's %s: %v", name, err)
		}
	}
	if after := count(t, st.sessions, bson.D{}); after != before {
		t.Fatalf("another tenant deleted %d sessions", before-after)
	}

	must(t, st.DeleteUser(t.Context(), p.tenant.ID, p.user.ID))
	if _, err := st.GetSession(t.Context(), keep.ID); err != nil {
		t.Errorf("another user's session was deleted: %v", err)
	}
	if s, r, c := count(t, st.sessions, bson.D{}), count(t, st.refreshTokens, bson.D{}), count(t, st.codes, bson.D{}); s != 1 || r != 0 || c != 0 {
		t.Errorf("after deleting the user: %d sessions, %d refresh tokens, %d codes; want 1, 0, 0", s, r, c)
	}

	p.user = addUser(t, st, p.tenant.ID)
	fill()
	must(t, st.DeleteApplication(t.Context(), p.tenant.ID, p.app.ID))
	for name, c := range map[string]*mongo.Collection{"sessions": st.sessions, "refresh tokens": st.refreshTokens, "codes": st.codes} {
		if n := count(t, c, bson.D{}); n != 0 {
			t.Errorf("after deleting the application: %d %s", n, name)
		}
	}
}

// TestMongoChecksIndexes: without its unique indexes MongoDB would accept two
// users with one email address, so Chabi must not run without them.
func TestMongoChecksIndexes(t *testing.T) {
	st := unmigrated(t)
	if err := st.CheckSchema(t.Context()); err == nil {
		t.Error("an empty database was accepted")
	}
	_, err := st.Migrate(t.Context())
	must(t, err)
	must(t, st.CheckSchema(t.Context()))

	must(t, st.users.Indexes().DropOne(t.Context(), "tenant_id_1_email_1"))
	if err := st.CheckSchema(t.Context()); err == nil || !strings.Contains(err.Error(), "users.tenant_id_1_email_1") {
		t.Errorf("missing unique index: got %v", err)
	}
	// The right name is not enough: this one allows duplicates.
	_, err = st.users.Indexes().CreateOne(t.Context(), mongo.IndexModel{Keys: bson.D{eq("tenant_id", 1), eq("email", 1)}})
	must(t, err)
	if err := st.CheckSchema(t.Context()); err == nil {
		t.Error("an index that is not unique was accepted")
	}
	if _, err := st.Migrate(t.Context()); err == nil {
		t.Error("migrating reported success although the index is not unique")
	}
	must(t, st.users.Indexes().DropOne(t.Context(), "tenant_id_1_email_1"))
	created, err := st.Migrate(t.Context())
	if err != nil || fmt.Sprint(created) != "[users.tenant_id_1_email_1]" {
		t.Errorf("restoring the index: created=%v err=%v", created, err)
	}
	must(t, st.CheckSchema(t.Context()))
}

// TestMongoRefusesChangedIndexes: the right name, keys and uniqueness are not
// enough, because other options can allow duplicates, delete records, or change
// which text counts as equal. Chabi must name the option and leave the index alone.
func TestMongoRefusesChangedIndexes(t *testing.T) {
	st := unmigrated(t)
	_, err := st.Migrate(t.Context())
	must(t, err)
	email, unique := asc("tenant_id", "email"), eq("unique", true)
	for _, tc := range []struct {
		option string
		c      *mongo.Collection
		name   string
		keys   bson.D
		opts   bson.D
	}{
		{"partialFilterExpression", st.users, "tenant_id_1_email_1", email, bson.D{unique, eq("partialFilterExpression", bson.D{eq("status", "disabled")})}},
		{"collation", st.users, "tenant_id_1_email_1", email, bson.D{unique, eq("collation", bson.D{eq("locale", "en"), eq("strength", 2)})}},
		{"sparse", st.users, "tenant_id_1_email_1", email, bson.D{unique, eq("sparse", true)}},
		{"hidden", st.users, "tenant_id_1_email_1", email, bson.D{unique, eq("hidden", true)}},
		{"unique", st.users, "tenant_id_1_email_1", email, nil},
		{"key", st.users, "tenant_id_1_email_1", asc("email"), bson.D{unique}},
		{"unique", st.sessions, "application_id_1", asc("application_id"), bson.D{unique}},
		{"expireAfterSeconds", st.sessions, "expires_at_1", asc("expires_at"), bson.D{eq("expireAfterSeconds", 3600)}},
		// Zero is not "off": records are deleted as soon as they expire.
		{"expireAfterSeconds", st.sessions, "expires_at_1", asc("expires_at"), bson.D{eq("expireAfterSeconds", 0)}},
	} {
		t.Run(tc.c.Name()+" "+tc.option, func(t *testing.T) {
			fullName := tc.c.Name() + "." + tc.name
			must(t, tc.c.Indexes().DropOne(t.Context(), tc.name))
			createIndex(t, tc.c, append(bson.D{eq("name", tc.name), eq("key", tc.keys)}, tc.opts...))
			before := indexesOf(t, tc.c)

			want := fullName + " (" + tc.option + ")"
			if err := st.CheckSchema(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("CheckSchema: got %v, want an error with %q", err, want)
			}
			created, err := st.Migrate(t.Context())
			if err == nil || !strings.Contains(err.Error(), want) || len(created) != 0 {
				t.Errorf("Migrate: created=%v err=%v, want an error with %q", created, err, want)
			}
			if after := indexesOf(t, tc.c); after != before {
				t.Errorf("Migrate changed the indexes\nfrom %s\n  to %s", before, after)
			}

			must(t, tc.c.Indexes().DropOne(t.Context(), tc.name))
			created, err = st.Migrate(t.Context())
			if err != nil || fmt.Sprint(created) != "["+fullName+"]" {
				t.Errorf("restoring the index: created=%v err=%v", created, err)
			}
			must(t, st.CheckSchema(t.Context()))
		})
	}

	t.Run("options that are off", func(t *testing.T) {
		must(t, st.users.Indexes().DropOne(t.Context(), "tenant_id_1_email_1"))
		createIndex(t, st.users, bson.D{eq("name", "tenant_id_1_email_1"), eq("key", email), unique,
			eq("sparse", false), eq("hidden", false)})
		must(t, st.CheckSchema(t.Context()))
		created, err := st.Migrate(t.Context())
		if err != nil || len(created) != 0 {
			t.Errorf("Migrate: created=%v err=%v", created, err)
		}
	})
}

// TestMongoRefusesCollectionCollation: new indexes take on their collection's
// collation, so Migrate must also check the indexes that it creates.
func TestMongoRefusesCollectionCollation(t *testing.T) {
	st := unmigrated(t)
	must(t, st.users.Database().CreateCollection(t.Context(), st.users.Name(),
		options.CreateCollection().SetCollation(&options.Collation{Locale: "en", Strength: 2})))
	for range 2 { // the second time, the indexes already exist
		_, err := st.Migrate(t.Context())
		if err == nil || !strings.Contains(err.Error(), "users.tenant_id_1_email_1 (collation)") {
			t.Errorf("Migrate: got %v", err)
		}
	}
}

// createIndex sends the options exactly as they are, unlike the driver's helper.
func createIndex(t *testing.T, c *mongo.Collection, index bson.D) {
	t.Helper()
	must(t, c.Database().RunCommand(t.Context(), bson.D{eq("createIndexes", c.Name()), eq("indexes", bson.A{index})}).Err())
}

// indexesOf returns every index of a collection, with all of its options.
func indexesOf(t *testing.T, c *mongo.Collection) string {
	t.Helper()
	cur, err := c.Indexes().List(t.Context())
	must(t, err)
	var docs []bson.D
	must(t, cur.All(t.Context(), &docs))
	return fmt.Sprint(docs)
}

func TestMongoConcurrentMigration(t *testing.T) {
	st := unmigrated(t)
	errs := make(chan error, 5)
	for range cap(errs) {
		go func() { _, err := st.Migrate(context.Background()); errs <- err }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Errorf("concurrent migration: %v", err)
		}
	}
	must(t, st.CheckSchema(t.Context()))
}

// TestMongoText checks values that mean something to MongoDB, and text that is
// not valid. Values must never be read as operators, fields or patterns.
func TestMongoText(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	for _, email := range []string{"$email", "$$root", `{"$gt":""}`, "a.*b", "nul\x00byte", "[x]^"} {
		u := &domain.User{ID: security.NewID(), TenantID: p.tenant.ID, Email: email, Name: email, Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}
		must(t, st.CreateUser(t.Context(), u))
		u.Name += "!"
		must(t, st.UpdateUser(t.Context(), u, time.Time{}))
		got, err := st.GetUserByEmail(t.Context(), p.tenant.ID, email)
		if err != nil || got.ID != u.ID || got.Name != email+"!" {
			t.Errorf("%q: got %+v, %v", email, got, err)
		}
		list, total, err := st.ListUsers(t.Context(), p.tenant.ID, store.UserFilter{Email: email}, store.Page{Limit: 10})
		if err != nil || total != 1 || list[0].ID != u.ID {
			t.Errorf("filtering by %q found %d users, %v; want 1", email, total, err)
		}
	}

	bad := "bad \xff byte"
	u := addUser(t, st, p.tenant.ID)
	u.Name = bad
	if err := st.UpdateUser(t.Context(), u, time.Time{}); !errors.Is(err, domain.ErrUnstorable) {
		t.Errorf("updating to invalid UTF-8: got %v, want ErrUnstorable", err)
	}
	u.ID = security.NewID()
	if err := st.CreateUser(t.Context(), u); !errors.Is(err, domain.ErrUnstorable) {
		t.Errorf("inserting invalid UTF-8: got %v, want ErrUnstorable", err)
	}
	a := *p.app
	a.RedirectURIs = []string{"https://ok.test", bad}
	if err := st.UpdateApplication(t.Context(), &a, time.Time{}); !errors.Is(err, domain.ErrUnstorable) {
		t.Errorf("invalid UTF-8 in a list: got %v, want ErrUnstorable", err)
	}
	if err := st.AppendAuditEvent(t.Context(), &domain.AuditEvent{ID: "e", TenantID: p.tenant.ID, Metadata: map[string]string{"k": bad}}); !errors.Is(err, domain.ErrUnstorable) {
		t.Errorf("invalid UTF-8 in a map: got %v, want ErrUnstorable", err)
	}
	if _, err := st.GetUserByEmail(t.Context(), p.tenant.ID, bad); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("looking up invalid UTF-8: got %v, want ErrNotFound", err)
	}
	if _, total, err := st.ListUsers(t.Context(), p.tenant.ID, store.UserFilter{Email: bad}, store.Page{}); total != 0 || (err != nil && !errors.Is(err, domain.ErrUnstorable)) {
		t.Errorf("filtering by invalid UTF-8: %d users, %v", total, err)
	}
}

// TestMongoSurvivesFailover makes the primary step down, twice, while requests
// keep arriving. Callers must not see errors, nothing that was acknowledged may
// be lost, and each refresh token may still be used only once.
func TestMongoSurvivesFailover(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var rounds atomic.Int64
	for range 8 {
		u := addUser(t, st, p.tenant.ID)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := context.Background()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := session(u, p.app)
				tok := refreshToken(s)
				if err := errors.Join(st.CreateSession(ctx, s), st.CreateRefreshToken(ctx, tok)); err != nil {
					t.Errorf("sign in: %v", err)
					return
				}
				if _, reused, err := st.ConsumeRefreshToken(ctx, tok.TokenHash, now); err != nil || reused {
					t.Errorf("first use of a refresh token: reused=%v err=%v", reused, err)
					return
				}
				if _, reused, err := st.ConsumeRefreshToken(ctx, tok.TokenHash, now); err != nil || !reused {
					t.Errorf("second use of a refresh token: reused=%v err=%v", reused, err)
					return
				}
				if n, err := st.RevokeUserSessions(ctx, p.tenant.ID, u.ID, "", now); err != nil || n != 1 {
					t.Errorf("sign out everywhere: revoked %d, err=%v; want 1", n, err)
					return
				}
				got, err := st.GetSession(ctx, s.ID)
				if err != nil || got.RevokedAt == nil {
					t.Errorf("an acknowledged revocation was lost: %+v, %v", got, err)
					return
				}
				rounds.Add(1)
			}
		}()
	}
	for range 2 {
		time.Sleep(time.Second)
		before := stepDown(t, st)
		after := awaitNewPrimary(t, st, before)
		t.Logf("primary: %s, then %s; %d rounds so far", before.Primary, after.Primary, rounds.Load())
	}
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()
	// The next test in the package must not start in the middle of an election.
	waitForSettledReplicaSet(t, st.client)
	if n := count(t, st.sessions, bson.D{eq("revoked_at", nil)}); n != 0 {
		t.Errorf("%d sessions are not revoked", n)
	}
	if n := count(t, st.sessions, bson.D{}); n != rounds.Load() && !t.Failed() {
		t.Errorf("%d sessions after %d rounds", n, rounds.Load())
	}
}

// waitForSettledReplicaSet returns once the set has had one primary, with every
// member healthy, for settleFor in a row and accepts a majority write. A test
// that forces elections calls it before returning, so that a late election
// cannot land in the next test. settleFor is longer than the default election
// timeout (10 s), so a member that missed heartbeats has had time to call its
// election. It does not retry anything the store does.
func waitForSettledReplicaSet(t *testing.T, client *mongo.Client) {
	t.Helper()
	const settleFor = 12 * time.Second
	start, terms := time.Now(), 0
	admin := client.Database("admin")
	var stableSince time.Time
	var stableTerm bson.ObjectID
	last := "no answer yet"
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		var hello struct {
			Primary bool          `bson:"isWritablePrimary"`
			Term    bson.ObjectID `bson:"electionId"`
		}
		var status struct {
			Members []struct {
				Name  string `bson:"name"`
				State string `bson:"stateStr"`
				OK    int    `bson:"health"`
			} `bson:"members"`
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := admin.RunCommand(ctx, bson.D{eq("hello", 1)}).Decode(&hello)
		if err == nil {
			err = admin.RunCommand(ctx, bson.D{eq("replSetGetStatus", 1)}).Decode(&status)
		}
		if err == nil && hello.Primary {
			_, err = client.Database("chabi_test_settle").Collection("x").InsertOne(ctx, bson.D{eq("_id", time.Now().UnixNano())})
		}
		cancel()
		primaries, healthy := 0, err == nil && hello.Primary
		for _, m := range status.Members {
			if m.State == "PRIMARY" {
				primaries++
			} else if m.State != "SECONDARY" {
				healthy = false
			}
			if m.OK != 1 {
				healthy = false
			}
		}
		if !healthy || primaries != 1 {
			last = fmt.Sprintf("primary=%v primaries=%d members=%+v err=%v", hello.Primary, primaries, status.Members, err)
			stableSince = time.Time{}
			continue
		}
		if stableSince.IsZero() || hello.Term != stableTerm {
			stableSince, stableTerm = time.Now(), hello.Term
			terms++
		}
		if time.Since(stableSince) >= settleFor {
			client.Database("chabi_test_settle").Drop(t.Context())
			t.Logf("replica set settled after %s, %d election terms seen", time.Since(start).Round(time.Second), terms)
			return
		}
	}
	t.Fatalf("the replica set did not settle: %s", last)
}

// primaryTerm is what hello answers about the primary: its address and the
// election that made it primary.
type primaryTerm struct {
	Primary string `bson:"primary"`
	Term    struct {
		ID bson.ObjectID `bson:"electionId"`
	} `bson:",inline"`
}

// stepDown makes the primary step down and returns what hello answered just
// before. It does not wait for the election that follows.
func stepDown(t *testing.T, st *Store) primaryTerm {
	t.Helper()
	admin := st.client.Database("admin")
	var before primaryTerm
	must(t, admin.RunCommand(t.Context(), bson.D{eq("hello", 1)}).Decode(&before))
	// force lets a one-member set step down too. It is elected again later.
	if err := admin.RunCommand(t.Context(), bson.D{eq("replSetStepDown", 3), eq("secondaryCatchUpPeriodSecs", 1), eq("force", true)}).Err(); err != nil && !mongo.IsNetworkError(err) {
		t.Fatalf("step down: %v", err)
	}
	return before
}

// failoverWait is how long a test waits for a new primary after a step-down.
const failoverWait = 30 * time.Second

// awaitNewPrimary waits until a primary of a later election than before
// answers, and returns what hello answered then.
func awaitNewPrimary(t *testing.T, st *Store, before primaryTerm) primaryTerm {
	t.Helper()
	admin := st.client.Database("admin")
	var after primaryTerm
	for deadline := time.Now().Add(failoverWait); ; time.Sleep(50 * time.Millisecond) {
		if err := admin.RunCommand(t.Context(), bson.D{eq("hello", 1)}).Decode(&after); err == nil && after.Term.ID != before.Term.ID {
			return after
		}
		if time.Now().After(deadline) {
			t.Fatal("no new primary was elected")
		}
	}
}

// TestMongoSafetySettingsCannotBeChanged checks the commands that are sent when
// the DSN asks for weaker guarantees.
func TestMongoSafetySettingsCannotBeChanged(t *testing.T) {
	dsn, _ := testDSN(t)
	opts, _, err := clientOptions(dsn+"&w=1&journal=false&retryWrites=false&readConcernLevel=local&readPreference=secondary", 10)
	must(t, err)
	var mu sync.Mutex
	sent := map[string]bson.Raw{}
	opts.SetMonitor(&event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
		mu.Lock()
		defer mu.Unlock()
		sent[e.CommandName] = append(bson.Raw{}, e.Command...)
	}})
	client, err := mongo.Connect(opts)
	must(t, err)
	db := client.Database("chabi_test_settings")
	defer client.Disconnect(context.Background())
	defer db.Drop(context.Background())
	_, err = db.Collection("x").InsertOne(t.Context(), bson.D{eq("_id", 1)})
	must(t, err)
	must(t, db.Collection("x").FindOne(t.Context(), bson.D{}).Err())

	mu.Lock()
	defer mu.Unlock()
	if w := sent["insert"].Lookup("writeConcern", "w").String(); w != `"majority"` {
		t.Errorf("write concern %s, want majority", w)
	}
	if j := sent["insert"].Lookup("writeConcern", "j").String(); j != "true" {
		t.Errorf("journal %q, want true", j)
	}
	if _, err := sent["insert"].LookupErr("txnNumber"); err != nil {
		t.Error("writes are not retryable")
	}
	if l := sent["find"].Lookup("readConcern", "level").String(); l != `"majority"` {
		t.Errorf("read concern %s, want majority", l)
	}
	if v, err := sent["find"].LookupErr("$readPreference"); err == nil && v.Document().Lookup("mode").StringValue() != "primary" {
		t.Errorf("reads go to %v, want the primary", v)
	}
}

func TestMongoClientOptions(t *testing.T) {
	opts, db, err := clientOptions("mongodb://u:p%2Fw@a:1,b:2/chabi?replicaSet=rs0", 7)
	must(t, err)
	if db != "chabi" || *opts.MaxPoolSize != 7 || *opts.Timeout != defaultTimeout || len(opts.Hosts) != 2 {
		t.Errorf("database %q, options %+v", db, opts)
	}
	if opts, _, err := clientOptions("mongodb://a/chabi?timeoutMS=2000", 7); err != nil || *opts.Timeout != 2*time.Second {
		t.Errorf("timeoutMS was not kept: %v", err)
	}
	for _, dsn := range []string{
		"", "postgres://u:hunter2@a/chabi", "mongodb://u:hunter2@a", "mongodb://u:hunter2@a/", "mongodb://u:hunter2@a/?x=/y",
		"mongodb://u:hunter2@hunter2@a/chabi", "mongodb://u:hunter2%zz@a/chabi", "mongodb://u:hunter2@a/chabi?timeoutMS=hunter2",
		"mongodb://u:hunter2@a/a.b", "mongodb://u:hunter2@a/chabi?w=0&authMechanism=hunter2",
	} {
		_, _, err := clientOptions(dsn, 7)
		if err == nil {
			t.Errorf("%q was accepted", dsn)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error shows part of the DSN: %v", err)
		}
	}
}

func TestMongoNeedsAReplicaSet(t *testing.T) {
	for name, c := range map[string]struct {
		hello hello
		ok    bool
	}{
		"replica set":     {hello{SetName: "rs0"}, true},
		"standalone":      {hello{}, false},
		"sharded cluster": {hello{Msg: "isdbgrid"}, false},
	} {
		if err := c.hello.check(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestMongoUnreachable checks that requests fail in a bounded time, without
// showing the password, when no server answers.
func TestMongoUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	begin := time.Now()
	_, err := Open(ctx, "mongodb://u:hunter2@127.0.0.1:1/chabi?replicaSet=rs0", 5)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("got %v", err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("opening took %v with a 1 s limit", d)
	}
}
