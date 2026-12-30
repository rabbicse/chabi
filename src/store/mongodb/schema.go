package mongostore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type index struct {
	c      *mongo.Collection
	keys   bson.D
	unique bool
}

// name is the one MongoDB would choose, such as "tenant_id_1_email_1".
func (x index) name() string {
	var parts []string
	for _, k := range x.keys {
		parts = append(parts, fmt.Sprintf("%s_%v", k.Key, k.Value))
	}
	return strings.Join(parts, "_")
}

// fullName is the name shown in logs and errors, such as
// "users.tenant_id_1_email_1".
func (x index) fullName() string { return x.c.Name() + "." + x.name() }

func asc(fields ...string) bson.D {
	var keys bson.D
	for _, f := range fields {
		keys = append(keys, bson.E{Key: f, Value: int32(1)})
	}
	return keys
}

// newest returns the keys for listing a tenant's records, newest first.
func newest(fields ...string) bson.D {
	return append(asc(fields...), bson.E{Key: "created_at", Value: int32(-1)}, bson.E{Key: "_id", Value: int32(1)})
}

// indexes is the whole schema. The unique ones are what stops two users from
// having the same email address, and so on.
func (s *Store) indexes() []index {
	return []index{
		{s.tenants, asc("slug"), true},
		{s.applications, asc("client_id"), true},
		{s.applications, asc("tenant_id", "name"), true},
		{s.applications, asc("roles.role_id"), false},
		{s.users, asc("tenant_id", "email"), true},
		{s.users, newest("tenant_id"), false},
		{s.users, asc("roles.role_id"), false},
		{s.users, newest("tenant_id", "groups.group_id"), false},
		{s.permissions, asc("tenant_id", "name"), true},
		{s.roles, asc("tenant_id", "name"), true},
		{s.roles, asc("permission_ids"), false},
		{s.groups, asc("tenant_id", "name"), true},
		{s.groups, asc("tenant_id", "slot"), true},
		{s.groups, asc("roles.role_id"), false},
		{s.userFields, asc("tenant_id", "name"), true},
		{s.invitations, asc("token_hash"), true},
		{s.invitations, asc("tenant_id", "open_key"), true},
		{s.invitations, newest("tenant_id"), false},
		{s.invitations, asc("delete_at"), false},
		{s.invitations, asc("status", "expires_at"), false},
		{s.sessions, newest("tenant_id"), false},
		{s.sessions, newest("tenant_id", "user_id"), false},
		{s.sessions, asc("application_id"), false},
		{s.sessions, asc("expires_at"), false},
		{s.sessions, asc("sso_session_id"), false},
		{s.sessions, asc("device_id"), false},
		{s.refreshTokens, asc("token_hash"), true},
		{s.refreshTokens, asc("session_id"), false},
		{s.refreshTokens, asc("expires_at"), false},
		{s.verificationTokens, asc("token_hash"), true},
		{s.verificationTokens, asc("user_id"), false},
		{s.verificationTokens, asc("expires_at"), false},
		{s.codes, asc("code_hash"), true},
		{s.codes, asc("session_id"), false},
		{s.codes, asc("expires_at"), false},
		{s.legacyCredentials, asc("tenant_id", "username"), true},
		{s.auditEvents, newest("tenant_id"), false},
		{s.auditEvents, newest("tenant_id", "type"), false},
		{s.ssoSessions, asc("token_hash"), true},
		{s.ssoSessions, asc("tenant_id", "user_id"), false},
		{s.ssoSessions, asc("application_id"), false},
		{s.ssoSessions, asc("expires_at"), false},
		{s.opaqueLogins, asc("expires_at"), false},
		{s.webauthnCredentials, asc("rp_id", "credential_id"), true},
		{s.webauthnCredentials, asc("tenant_id", "user_id"), false},
		{s.webauthnChallenges, asc("expires_at"), false},
		{s.passkeys, asc("rp_id", "credential_id"), true},
		{s.passkeys, asc("tenant_id", "user_id"), false},
		{s.identityProviders, asc("tenant_id", "provider"), true},
		{s.externalIdentities, asc("tenant_id", "provider", "subject"), true},
		{s.externalIdentities, asc("tenant_id", "user_id", "provider"), true},
		{s.externalLogins, asc("expires_at"), false},
		{s.devices, asc("token_hash"), true},
		{s.devices, newest("tenant_id", "user_id"), false},
		{s.idempotencyKeys, asc("expires_at"), false},
		{s.webhookEndpoints, newest("tenant_id"), false},
		{s.webhookOutbox, asc("created_at", "_id"), false},
		{s.webhookOutbox, asc("expires_at"), false},
		{s.webhookDeliveries, asc("state", "next_attempt_at", "_id"), false},
		{s.webhookDeliveries, newest("endpoint_id"), false},
		{s.webhookDeliveries, asc("endpoint_id", "state", "next_attempt_at", "_id"), false},
		{s.webhookDeliveries, asc("expires_at"), false},
		{s.dpopProofs, asc("expires_at"), false},
	}
}

// spec is an index as the server describes it. The driver's own type leaves out
// some options, such as partialFilterExpression and collation.
type spec struct {
	Name    string   `bson:"name"`
	Key     bson.Raw `bson:"key"`
	Unique  bool     `bson:"unique"`
	Version int      `bson:"v"`       // the storage format; any will do
	Options bson.M   `bson:",inline"` // everything else
}

// difference returns the first thing about have that is not what Chabi needs,
// such as "collation", or "" if there is none. Chabi sets no options other than
// unique, so it refuses all others, including any that MongoDB adds in future,
// unless they are off.
func (x index) difference(have spec) (string, error) {
	keys, err := bson.Marshal(x.keys)
	if err != nil {
		return "", err
	}
	switch {
	case !bytes.Equal(have.Key, keys):
		return "key", nil
	case have.Unique != x.unique:
		return "unique", nil
	}
	for _, name := range slices.Sorted(maps.Keys(have.Options)) {
		if have.Options[name] != false {
			return name, nil
		}
	}
	return "", nil
}

// compare returns the indexes that do not exist. It also describes those that
// have the right name but are not what Chabi needs.
func (s *Store) compare(ctx context.Context) (missing []index, different []string, err error) {
	found := map[string]map[string]spec{} // by collection, then by name
	for _, x := range s.indexes() {
		specs, ok := found[x.c.Name()]
		if !ok {
			cur, err := x.c.Indexes().List(ctx)
			if err != nil {
				return nil, nil, err
			}
			var all []spec
			if err := cur.All(ctx, &all); err != nil {
				return nil, nil, err
			}
			specs = map[string]spec{}
			for _, have := range all {
				specs[have.Name] = have
			}
			found[x.c.Name()] = specs
		}
		have, ok := specs[x.name()]
		if !ok {
			missing = append(missing, x)
			continue
		}
		diff, err := x.difference(have)
		if err != nil {
			return nil, nil, err
		}
		if diff != "" {
			different = append(different, x.fullName()+" ("+diff+")")
		}
	}
	return missing, different, nil
}

func errDifferent(different []string) error {
	return errors.New("these MongoDB indexes are not what Chabi needs, because of the part in brackets (see \"Fixing an index\" in docs/deployment.md): " +
		strings.Join(different, ", "))
}

// Migrate creates the indexes that are missing, and with them their
// collections, and returns their names. It is safe to run from several
// instances at once. If an index exists but differs from what Chabi needs,
// Migrate changes nothing and fails.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	// Building an index on a large collection takes longer than a request may.
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	missing, different, err := s.compare(ctx)
	if err != nil {
		return nil, fmt.Errorf("list MongoDB indexes: %w", err)
	}
	// Creating these would not always fail: MongoDB ignores some differences.
	if len(different) > 0 {
		return nil, errDifferent(different)
	}
	var created []string
	for _, x := range missing {
		opts := options.Index().SetName(x.name())
		if x.unique {
			opts.SetUnique(true)
		}
		if _, err := x.c.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: x.keys, Options: opts}); err != nil {
			return created, fmt.Errorf("create MongoDB index %s: %w", x.fullName(), err)
		}
		created = append(created, x.fullName())
	}
	if len(created) == 0 {
		return nil, nil
	}
	// A new index takes on its collection's collation, if it has one.
	return created, s.CheckSchema(ctx)
}

// CheckSchema fails unless every index exists and is what Chabi needs. Without
// the right unique indexes, MongoDB would accept duplicates that Chabi relies
// on it to refuse.
func (s *Store) CheckSchema(ctx context.Context) error {
	missing, different, err := s.compare(ctx)
	if err != nil {
		return fmt.Errorf("list MongoDB indexes: %w", err)
	}
	if len(different) > 0 {
		return errDifferent(different)
	}
	if len(missing) == 0 {
		return nil
	}
	var names []string
	for _, x := range missing {
		names = append(names, x.fullName())
	}
	return errors.New("these MongoDB indexes are missing, so run \"chabi migrate\": " + strings.Join(names, ", "))
}
