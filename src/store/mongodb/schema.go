package mongostore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
		{s.users, asc("tenant_id", "email"), true},
		{s.users, newest("tenant_id"), false},
		{s.users, asc("roles.role_id"), false},
		{s.permissions, asc("tenant_id", "name"), true},
		{s.roles, asc("tenant_id", "name"), true},
		{s.roles, asc("permission_ids"), false},
		{s.sessions, newest("tenant_id"), false},
		{s.sessions, newest("tenant_id", "user_id"), false},
		{s.sessions, asc("application_id"), false},
		{s.sessions, asc("expires_at"), false},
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
	}
}

// missing returns the indexes that do not exist, or differ from what Chabi needs.
func (s *Store) missing(ctx context.Context) ([]index, error) {
	var out []index
	found := map[string][]mongo.IndexSpecification{}
	for _, x := range s.indexes() {
		specs, ok := found[x.c.Name()]
		if !ok {
			var err error
			if specs, err = x.c.Indexes().ListSpecifications(ctx); err != nil {
				return nil, err
			}
			found[x.c.Name()] = specs
		}
		keys, err := bson.Marshal(x.keys)
		if err != nil {
			return nil, err
		}
		exists := false
		for _, spec := range specs {
			unique := spec.Unique != nil && *spec.Unique
			partial := spec.Sparse != nil && *spec.Sparse
			exists = exists || (spec.Name == x.name() && bytes.Equal(spec.KeysDocument, keys) && unique == x.unique && !partial)
		}
		if !exists {
			out = append(out, x)
		}
	}
	return out, nil
}

// Migrate creates the indexes that are missing, and with them their
// collections, and returns their names. It is safe to run from several
// instances at once. If an index exists but differs from what Chabi needs,
// Migrate fails and leaves it alone.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	// Building an index on a large collection takes longer than a request may.
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	missing, err := s.missing(ctx)
	if err != nil {
		return nil, fmt.Errorf("list MongoDB indexes: %w", err)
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
	return created, nil
}

// CheckSchema fails unless every index exists. Without the unique indexes,
// MongoDB would accept duplicates that Chabi relies on it to refuse.
func (s *Store) CheckSchema(ctx context.Context) error {
	missing, err := s.missing(ctx)
	if err != nil {
		return fmt.Errorf("list MongoDB indexes: %w", err)
	}
	if len(missing) == 0 {
		return nil
	}
	var names []string
	for _, x := range missing {
		names = append(names, x.fullName())
	}
	return errors.New("these MongoDB indexes are missing or different, so run \"chabi migrate\": " + strings.Join(names, ", "))
}
