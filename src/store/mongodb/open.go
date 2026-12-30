// Package mongostore lets Chabi keep its data in MongoDB.
//
// It is a module of its own so that the MongoDB driver stays out of Chabi's
// dependency-free core. A binary links it by passing Extension to server.Main:
//
//	server.Main(os.Args[1:], version, os.Stdout, os.Stderr, mongostore.Extension())
//
// It needs a replica set, because it uses transactions. Standalone servers and
// sharded clusters are refused.
package mongostore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/server"
)

// Extension adds MongoDB. It is used only if CHABI_DB_DRIVER is mongodb. Of the
// connection pool settings, only CHABI_DB_MAX_OPEN_CONNS applies.
func Extension() server.Extension {
	return server.Extension{Name: "mongodb", Database: func(ctx context.Context, cfg *config.Config) (server.Database, error) {
		st, err := Open(ctx, cfg.DBDSN, cfg.DBMaxOpenConns)
		if err != nil {
			return nil, err // not st, which would be a nil inside a Database
		}
		return st, nil
	}}
}

// defaultTimeout limits each operation, including its retries, when neither the
// caller nor timeoutMS in the DSN sets a limit. It is longer than electing a
// new primary normally takes, so requests wait for one instead of failing.
const defaultTimeout = 15 * time.Second

// Store implements store.Store.
type Store struct {
	client *mongo.Client

	tenants, applications, users, permissions, roles      *mongo.Collection
	sessions, refreshTokens, verificationTokens, codes    *mongo.Collection
	legacyCredentials, auditEvents, ssoSessions           *mongo.Collection
	opaqueLogins, devices, idempotencyKeys, dpopProofs    *mongo.Collection
	webauthnCredentials, webauthnChallenges, passkeys     *mongo.Collection
	identityProviders, externalIdentities, externalLogins *mongo.Collection
	webhookEndpoints, webhookOutbox, webhookDeliveries    *mongo.Collection
	groups, userFields, invitations                       *mongo.Collection

	log *slog.Logger // nil means slog.Default(); see SetLogger
}

// Open connects to the replica set and database named by dsn, such as
// mongodb://host1,host2/chabi?replicaSet=rs0. Errors never include the DSN.
func Open(ctx context.Context, dsn string, maxConns int) (*Store, error) {
	opts, name, err := clientOptions(dsn, maxConns)
	if err != nil {
		return nil, err
	}
	return connect(ctx, opts, name)
}

func connect(ctx context.Context, opts *options.ClientOptions, name string) (*Store, error) {
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, errInvalidDSN // the driver's error can contain parts of the DSN
	}
	var h hello
	err = client.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&h)
	if err == nil {
		err = h.check()
	}
	if err != nil {
		_ = client.Disconnect(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("connect to MongoDB: %w", err)
	}
	db := client.Database(name)
	return &Store{
		client:              client,
		tenants:             db.Collection("tenants"),
		applications:        db.Collection("applications"),
		users:               db.Collection("users"),
		permissions:         db.Collection("permissions"),
		roles:               db.Collection("roles"),
		groups:              db.Collection("user_groups"),
		userFields:          db.Collection("user_fields"),
		invitations:         db.Collection("invitations"),
		sessions:            db.Collection("sessions"),
		refreshTokens:       db.Collection("refresh_tokens"),
		verificationTokens:  db.Collection("verification_tokens"),
		codes:               db.Collection("authorization_codes"),
		legacyCredentials:   db.Collection("legacy_credentials"),
		auditEvents:         db.Collection("audit_events"),
		ssoSessions:         db.Collection("sso_sessions"),
		opaqueLogins:        db.Collection("opaque_logins"),
		webauthnCredentials: db.Collection("webauthn_credentials"),
		webauthnChallenges:  db.Collection("webauthn_challenges"),
		passkeys:            db.Collection("passkeys"),
		identityProviders:   db.Collection("identity_providers"),
		externalIdentities:  db.Collection("external_identities"),
		externalLogins:      db.Collection("external_logins"),
		devices:             db.Collection("devices"),
		idempotencyKeys:     db.Collection("idempotency_keys"),
		webhookEndpoints:    db.Collection("webhook_endpoints"),
		webhookOutbox:       db.Collection("webhook_outbox"),
		webhookDeliveries:   db.Collection("webhook_deliveries"),
		dpopProofs:          db.Collection("dpop_proofs"),
	}, nil
}

// hello is the part of the server's description of itself that Chabi needs.
type hello struct {
	SetName string `bson:"setName"`
	Msg     string `bson:"msg"`
}

func (h hello) check() error {
	if h.SetName == "" {
		return errors.New("the server is not part of a replica set, which Chabi needs for transactions (sharded clusters are not supported)")
	}
	return nil
}

var errInvalidDSN = errors.New("CHABI_DB_DSN is not a valid MongoDB connection string")

// clientOptions returns the driver's options and the database name.
func clientOptions(dsn string, maxConns int) (*options.ClientOptions, string, error) {
	name, err := databaseName(dsn)
	if err != nil {
		return nil, "", err
	}
	opts := options.Client().ApplyURI(dsn)
	if opts.Validate() != nil {
		return nil, "", errInvalidDSN // its error can contain parts of the DSN
	}
	if opts.Timeout == nil {
		opts.SetTimeout(defaultTimeout)
	}
	// These are set after the DSN is read so that it cannot weaken them. A
	// write that Chabi reports as done has reached most members, so it
	// survives a failover, and reads never return data that could be undone.
	// The driver retries a write after a failover without doing it twice.
	journal := true
	opts.SetWriteConcern(&writeconcern.WriteConcern{W: "majority", Journal: &journal}).
		SetReadConcern(readconcern.Majority()).
		SetReadPreference(readpref.Primary()).
		SetRetryWrites(true).
		SetRetryReads(true).
		SetAppName("chabi").
		SetMaxPoolSize(uint64(max(1, maxConns)))
	return opts, name, nil
}

// databaseName returns the database in a MongoDB connection string.
func databaseName(dsn string) (string, error) {
	scheme, rest, ok := strings.Cut(dsn, "://")
	if !ok || (scheme != "mongodb" && scheme != "mongodb+srv") {
		return "", errInvalidDSN
	}
	rest, _, _ = strings.Cut(rest, "?")
	_, name, _ := strings.Cut(rest[strings.LastIndexByte(rest, '@')+1:], "/")
	if name == "" {
		return "", errors.New("CHABI_DB_DSN must include the database name, as in mongodb://host/chabi?replicaSet=rs0")
	}
	if strings.ContainsAny(name, "/\\. \"$*<>:|?%") {
		return "", errors.New("the database name in CHABI_DB_DSN contains a character that is not allowed")
	}
	return name, nil
}

// SetLogger replaces slog.Default() as the logger. It must be called at most once,
// before the store is used: nothing protects it from calls at the same time. The
// server does so (see server.Database).
func (s *Store) SetLogger(log *slog.Logger) { s.log = log }

func (s *Store) logger() *slog.Logger {
	if s.log == nil {
		return slog.Default()
	}
	return s.log
}

func (s *Store) Ping(ctx context.Context) error { return s.client.Ping(ctx, readpref.Primary()) }

func (s *Store) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.client.Disconnect(ctx)
}
