package mongostore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Store = (*Store)(nil)

// ---- helpers ----

// Values in filters and updates are always passed as Go values, so text from
// users is only ever text, never an operator.

func eq(key string, value any) bson.E { return bson.E{Key: key, Value: value} }

func set(fields ...bson.E) bson.D { return bson.D{eq("$set", bson.D(fields))} }

// owned matches one record of a tenant.
func owned(tenantID, id string) bson.D { return bson.D{eq("_id", id), eq("tenant_id", tenantID)} }

func mapErr(err error) error {
	switch {
	case errors.Is(err, mongo.ErrNoDocuments):
		return domain.ErrNotFound
	case mongo.IsDuplicateKeyError(err):
		return domain.ErrConflict
	}
	return err
}

func insert(ctx context.Context, c *mongo.Collection, doc any) error {
	raw, err := encode(doc)
	if err != nil {
		return err
	}
	_, err = c.InsertOne(ctx, raw)
	return mapErr(err)
}

func findOne[D any](ctx context.Context, c *mongo.Collection, filter bson.D, opts ...options.Lister[options.FindOneOptions]) (*D, error) {
	var d D
	if err := c.FindOne(ctx, filter, opts...).Decode(&d); err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

func findAll[D any](ctx context.Context, c *mongo.Collection, filter bson.D, opts ...options.Lister[options.FindOptions]) ([]D, error) {
	cur, err := c.Find(ctx, filter, opts...)
	if err != nil {
		return nil, mapErr(err)
	}
	docs := []D{}
	return docs, mapErr(cur.All(ctx, &docs))
}

// list returns one page, newest first, and the total number of matches.
func list[D, T any](ctx context.Context, c *mongo.Collection, filter bson.D, p store.Page, convert func(*D) *T) ([]*T, int, error) {
	total, err := c.CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	if p.After != nil {
		at := p.After.CreatedAt
		past := bson.A{
			bson.D{eq("created_at", bson.D{eq("$lt", at)})},
			bson.D{eq("created_at", at), eq("_id", bson.D{eq("$gt", p.After.ID)})},
		}
		filter = bson.D{eq("$and", bson.A{filter, bson.D{eq("$or", past)}})}
	}
	opts := options.Find().SetSort(bson.D{eq("created_at", -1), eq("_id", 1)}).SetSkip(int64(p.Offset))
	if p.Limit > 0 {
		opts.SetLimit(int64(p.Limit))
	}
	docs, err := findAll[D](ctx, c, filter, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*T, len(docs))
	for i := range docs {
		out[i] = convert(&docs[i])
	}
	return out, int(total), nil
}

// update changes one record. MongoDB reports a record it found even if nothing
// in it changed.
func update(ctx context.Context, c *mongo.Collection, filter, change bson.D) error {
	raw, err := encode(change)
	if err != nil {
		return err
	}
	res, err := c.UpdateOne(ctx, filter, raw)
	if err != nil {
		return mapErr(err)
	}
	if res.MatchedCount == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// updateCAS is update with a compare-and-swap on updated_at: a non-zero expect
// adds it to the filter, so that the comparison and the write are one
// operation on the primary. If nothing matches, the record is missing
// (domain.ErrNotFound) or has another updated_at, and so is stale
// (store.ErrStale). The lookup that tells the two apart only asks whether the
// record exists, never what its updated_at is: a read may lag the primary
// (majority read concern), and still show expect while a concurrent winner is
// not yet majority-committed, but the update was not applied either way.
func updateCAS(ctx context.Context, c *mongo.Collection, filter, change bson.D, expect time.Time) error {
	if expect.IsZero() {
		return update(ctx, c, filter, change)
	}
	err := update(ctx, c, append(slices.Clone(filter), eq("updated_at", expect)), change)
	if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if err := exists(ctx, c, filter); err != nil {
		return err
	}
	return store.ErrStale
}

// staleBeforeWrite returns domain.ErrNotFound if no record matches filter,
// store.ErrStale if one does with an updated_at other than expect, and nil if
// it has expect. It only orders the errors of a write that is refused before
// it is sent (SetRolePermissions with an unknown permission), so a read that
// lags only changes which refusal is reported; it must never decide whether
// a write was applied, which is updateCAS's job.
func staleBeforeWrite(ctx context.Context, c *mongo.Collection, filter bson.D, expect time.Time) error {
	err := exists(ctx, c, append(slices.Clone(filter), eq("updated_at", expect)))
	if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if err := exists(ctx, c, filter); err != nil {
		return err
	}
	return store.ErrStale
}

func remove(ctx context.Context, c *mongo.Collection, filter bson.D) error {
	res, err := c.DeleteOne(ctx, filter)
	if err != nil {
		return mapErr(err)
	}
	if res.DeletedCount == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func exists(ctx context.Context, c *mongo.Collection, filter bson.D) error {
	return mapErr(c.FindOne(ctx, filter, options.FindOne().SetProjection(bson.D{eq("_id", 1)})).Err())
}

// insertOwned adds a record to a tenant. Chabi never deletes tenants, so
// checking that the tenant exists is enough.
func (s *Store) insertOwned(ctx context.Context, c *mongo.Collection, tenantID string, doc any) error {
	if err := exists(ctx, s.tenants, bson.D{eq("_id", tenantID)}); err != nil {
		return err
	}
	return insert(ctx, c, doc)
}

// transact runs fn in a transaction: either all of its changes are saved or
// none are. The driver runs fn again if the transaction collides with another
// or the primary changes, until the time limit. For that, fn must return the
// driver's errors as they are, must pass its ctx to every call, and must not
// keep anything from an earlier run.
//
// Cancelling ctx does not stop it. If it did, the server could receive the
// first command after the one that ends the transaction, and then keep the
// transaction and its locks for a minute. The same can happen if Chabi itself
// stops, so use transactions only for deleting closed records: nothing else
// waits for those.
func (s *Store) transact(ctx context.Context, fn func(ctx context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transactionTimeout)
	defer cancel()
	sess, err := s.client.StartSession()
	if err != nil {
		return err
	}
	defer sess.EndSession(ctx)
	_, err = sess.WithTransaction(ctx, func(ctx context.Context) (any, error) {
		return nil, fn(ctx)
	}, options.Transaction().SetReadConcern(readconcern.Snapshot()))
	return mapErr(err)
}

// parent is a record that another one, its child, must not outlive. MongoDB has
// no foreign keys, so the order of the steps guarantees it instead:
//
//   - Adding a child: save it, then check that the parent is open. If it is
//     not, remove the child and fail.
//   - Deleting a parent: close it, then find and delete its children, and then
//     delete the parent.
//
// If the check comes before the parent is closed, the child was saved before
// that too, and the delete finds it. Otherwise the check fails. Neither side
// holds a lock, so neither can hold up the other. If Chabi stops before the
// check, the caller never gets the new token or session ID, so nobody can use
// it.
//
// Adding a child also checks the parent first. That guarantees nothing, but
// without it, requests that keep arriving would keep adding and removing
// children of a closed parent, and the delete would never find the last one.
type parent struct {
	c      *mongo.Collection
	filter bson.D
}

// checkOpen fails with domain.ErrNotFound if the parent is missing or closed.
func (p parent) checkOpen(ctx context.Context, level *readconcern.ReadConcern) error {
	c := p.c.Clone(options.Collection().SetReadConcern(level))
	return exists(ctx, c, append(slices.Clip(p.filter), eq("closed", nil)))
}

func insertChild(ctx context.Context, c *mongo.Collection, id string, doc any, parents ...parent) error {
	for _, p := range parents {
		if err := p.checkOpen(ctx, readconcern.Majority()); err != nil {
			return err
		}
	}
	if err := insert(ctx, c, doc); err != nil {
		return err
	}
	for _, p := range parents {
		// For a linearizable read, the server confirms that it is still the
		// primary. With any other, one that has just been replaced could
		// answer without knowing that the parent was closed.
		if err := p.checkOpen(ctx, readconcern.Linearizable()); err != nil {
			// Remove it even if the request was cancelled.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTimeout)
			defer cancel()
			if _, undoErr := c.DeleteOne(ctx, bson.D{eq("_id", id)}); undoErr != nil {
				return undoErr // not err, which could hide that this failed
			}
			return err
		}
	}
	return nil
}

// updateEach changes every record that matches, each in a write of its own, and
// returns how many it changed. Unlike one update of many records, the driver
// can retry these after a failover without doing them twice. And unlike a
// transaction, they cannot be held up by other writes to the same records:
// the server waits its turn for each one.
func updateEach(ctx context.Context, c *mongo.Collection, filter, change bson.D, opts ...options.Lister[options.FindOptions]) (ids []string, changed int, err error) {
	type onlyID struct {
		ID string `bson:"_id"`
	}
	docs, err := findAll[onlyID](ctx, c, filter, append(opts, options.Find().SetProjection(bson.D{eq("_id", 1)}))...)
	if err != nil || len(docs) == 0 {
		return nil, 0, err
	}
	var writes []mongo.WriteModel
	for _, d := range docs {
		ids = append(ids, d.ID)
		// The filter is checked again, as the record may have changed since.
		writes = append(writes, mongo.NewUpdateOneModel().SetUpdate(change).
			SetFilter(bson.D{eq("$and", bson.A{bson.D{eq("_id", d.ID)}, filter})}))
	}
	res, err := c.BulkWrite(ctx, writes, options.BulkWrite().SetOrdered(false))
	if err != nil {
		return nil, 0, mapErr(err)
	}
	return ids, int(res.ModifiedCount), nil
}

// closeRecords stops children from being added to the records that match. Once
// it returns, every child that was added can be found, and no more can follow.
// It returns the IDs of the records it looked at.
func closeRecords(ctx context.Context, c *mongo.Collection, filter bson.D, opts ...options.Lister[options.FindOptions]) ([]string, error) {
	ids, _, err := updateEach(ctx, c, filter, set(eq("closed", true)), opts...)
	return ids, err
}

// ---- tenants ----

// toTenant reads a missing or empty sign_up (a document saved before that
// setting, or "") as open, and a missing or empty mfa_required (one saved before
// tenant policies, or "") as off.
func toTenant(d *tenantDoc) *domain.Tenant {
	if d != nil && d.SignUp == "" {
		d.SignUp = domain.SignUpOpen
	}
	if d != nil && d.MFARequired == "" {
		d.MFARequired = domain.MFARequiredOff
	}
	return (*domain.Tenant)(d)
}

func (s *Store) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	return insert(ctx, s.tenants, (*tenantDoc)(t))
}

func (s *Store) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	d, err := findOne[tenantDoc](ctx, s.tenants, bson.D{eq("_id", id)})
	return toTenant(d), err
}

func (s *Store) ListTenants(ctx context.Context, p store.Page) ([]*domain.Tenant, int, error) {
	return list(ctx, s.tenants, bson.D{}, p, toTenant)
}

func (s *Store) UpdateTenant(ctx context.Context, t *domain.Tenant, expect time.Time) error {
	return updateCAS(ctx, s.tenants, bson.D{eq("_id", t.ID)}, set(
		eq("slug", t.Slug), eq("name", t.Name), eq("status", t.Status), eq("mfa_remember_days", t.MFARememberDays),
		eq("mfa_required", t.MFARequired), eq("password_min_length", t.PasswordMinLength),
		eq("max_failed_logins", t.MaxFailedLogins), eq("lockout_seconds", t.LockoutSeconds), eq("sign_up", t.SignUp),
		eq("updated_at", t.UpdatedAt)), expect)
}

func (s *Store) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error {
	return update(ctx, s.tenants, bson.D{eq("_id", tenantID)}, set(
		eq("sso_application_id", applicationID), eq("updated_at", at)))
}

// ---- applications ----

// toApplication reads every list that is missing or null (WebAuthn origins or
// token fields on a document written before they existed) as [], the form the service
// writes, so an application reads back with the JSON, and so the entity
// tag, it was written with.
func toApplication(d *applicationDoc) *domain.Application {
	if d == nil {
		return nil
	}
	for _, l := range []*[]string{&d.RedirectURIs, &d.AllowedOrigins, &d.WebAuthnOrigins, &d.TokenFields} {
		if *l == nil {
			*l = []string{}
		}
	}
	return (*domain.Application)(d)
}

func (s *Store) CreateApplication(ctx context.Context, a *domain.Application) error {
	return s.insertOwned(ctx, s.applications, a.TenantID, (*applicationDoc)(a))
}

func (s *Store) GetApplication(ctx context.Context, tenantID, id string) (*domain.Application, error) {
	d, err := findOne[applicationDoc](ctx, s.applications, owned(tenantID, id))
	return toApplication(d), err
}

func (s *Store) GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	d, err := findOne[applicationDoc](ctx, s.applications, bson.D{eq("client_id", clientID)})
	return toApplication(d), err
}

func (s *Store) ListApplications(ctx context.Context, tenantID string, p store.Page) ([]*domain.Application, int, error) {
	return list(ctx, s.applications, bson.D{eq("tenant_id", tenantID)}, p, toApplication)
}

func (s *Store) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	return updateCAS(ctx, s.applications, owned(a.TenantID, a.ID), set(
		eq("name", a.Name), eq("type", a.Type), eq("client_secret_hash", a.ClientSecretHash),
		eq("redirect_uris", a.RedirectURIs), eq("allowed_origins", a.AllowedOrigins),
		eq("access_token_ttl", a.AccessTokenTTL), eq("refresh_token_ttl", a.RefreshTokenTTL),
		eq("status", a.Status), eq("track_devices", a.TrackDevices), eq("require_dpop", a.RequireDPoP),
		eq("updated_at", a.UpdatedAt),
		eq("webauthn_rp_id", a.WebAuthnRPID), eq("webauthn_origins", a.WebAuthnOrigins),
		eq("token_fields", a.TokenFields)), expect)
}

func (s *Store) SetApplicationSSO(ctx context.Context, tenantID, id string, enabled bool, at time.Time) error {
	return update(ctx, s.applications, owned(tenantID, id), set(eq("sso_enabled", enabled), eq("updated_at", at)))
}

func (s *Store) DeleteApplication(ctx context.Context, tenantID, id string) error {
	byApp := bson.D{eq("tenant_id", tenantID), eq("application_id", id)}
	return s.deleteWithSessions(ctx, parent{s.applications, owned(tenantID, id)}, byApp, byApp, nil)
}

func (s *Store) ListAllowedOrigins(ctx context.Context) ([]string, error) {
	docs, err := findAll[applicationDoc](ctx, s.applications, bson.D{eq("status", domain.StatusActive)},
		options.Find().SetProjection(bson.D{eq("allowed_origins", 1)}))
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range docs {
		for _, o := range d.AllowedOrigins {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// ---- users ----

func toUser(d *userDoc) *domain.User { return (*domain.User)(d) }

func (s *Store) CreateUser(ctx context.Context, u *domain.User) error {
	return s.insertOwned(ctx, s.users, u.TenantID, (*userDoc)(u))
}

func (s *Store) GetUser(ctx context.Context, tenantID, id string) (*domain.User, error) {
	d, err := findOne[userDoc](ctx, s.users, owned(tenantID, id))
	return toUser(d), err
}

func (s *Store) GetUserByEmail(ctx context.Context, tenantID, email string) (*domain.User, error) {
	d, err := findOne[userDoc](ctx, s.users, bson.D{eq("tenant_id", tenantID), eq("email", email)})
	return toUser(d), err
}

func (s *Store) ListUsers(ctx context.Context, tenantID string, f store.UserFilter, p store.Page) ([]*domain.User, int, error) {
	filter := bson.D{eq("tenant_id", tenantID)}
	if f.Email != "" {
		// Unlike a regular expression, this has no special characters.
		// $literal keeps a value such as "$name" from being read as a field.
		needle := bson.D{eq("$literal", strings.ToLower(f.Email))}
		filter = append(filter, eq("$expr", bson.D{eq("$gte", bson.A{bson.D{eq("$indexOfBytes", bson.A{"$email", needle})}, 0})}))
	}
	if f.Status != "" {
		filter = append(filter, eq("status", f.Status))
	}
	if _, err := encode(filter); err != nil {
		return nil, 0, err
	}
	return list(ctx, s.users, filter, p, toUser)
}

func (s *Store) UpdateUser(ctx context.Context, u *domain.User, expect time.Time) error {
	return updateCAS(ctx, s.users, owned(u.TenantID, u.ID), set(
		eq("email", u.Email), eq("name", u.Name), eq("password_hash", u.PasswordHash), eq("status", u.Status),
		eq("email_verified", u.EmailVerified), eq("updated_at", u.UpdatedAt), eq("fields", u.Fields)), expect)
}

func (s *Store) DeleteUser(ctx context.Context, tenantID, id string) error {
	byUser := bson.D{eq("tenant_id", tenantID), eq("user_id", id)}
	return s.deleteWithSessions(ctx, parent{s.users, owned(tenantID, id)}, byUser, byUser,
		func(ctx context.Context) error {
			if _, err := s.verificationTokens.DeleteMany(ctx, bson.D{eq("user_id", id)}); err != nil {
				return err
			}
			// The user is closed, so no key can be added any more.
			if _, err := s.webauthnCredentials.DeleteMany(ctx, byUser); err != nil {
				return err
			}
			if _, err := s.externalIdentities.DeleteMany(ctx, byUser); err != nil {
				return err
			}
			// Nor can a passkey.
			if _, err := s.passkeys.DeleteMany(ctx, byUser); err != nil {
				return err
			}
			// No device can be added once the user is closed.
			if _, err := s.devices.DeleteMany(ctx, byUser); err != nil {
				return err
			}
			_, err := s.legacyCredentials.DeleteOne(ctx, bson.D{eq("_id", id)})
			return err
		})
}

func (s *Store) IncrementFailedLogins(ctx context.Context, tenantID, userID string) (int, error) {
	var d userDoc
	err := s.users.FindOneAndUpdate(ctx, owned(tenantID, userID), bson.D{eq("$inc", bson.D{eq("failed_logins", 1)})},
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&d)
	return d.FailedLogins, mapErr(err)
}

func (s *Store) LockUser(ctx context.Context, tenantID, userID string, until time.Time) error {
	return update(ctx, s.users, owned(tenantID, userID), set(eq("locked_until", until)))
}

func (s *Store) ClearLoginFailures(ctx context.Context, tenantID, userID string, lastLogin *time.Time) error {
	fields := []bson.E{eq("failed_logins", 0), eq("locked_until", nil)}
	if lastLogin != nil {
		fields = append(fields, eq("last_login_at", *lastLogin))
	}
	return update(ctx, s.users, owned(tenantID, userID), set(fields...))
}

func (s *Store) RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error {
	return update(ctx, s.users, owned(tenantID, userID), set(eq("last_login_at", at)))
}

// ---- multi-factor authentication ----

func (s *Store) CreateMFA(ctx context.Context, m *domain.MFA) error {
	open := append(owned(m.TenantID, m.UserID), eq("closed", nil))
	err := update(ctx, s.users, append(slices.Clip(open), eq("mfa", nil)), set(eq("mfa", mfaDoc{
		ID: m.ID, Version: 1, TOTPSecret: m.TOTPSecret, LastStep: m.LastStep, RecoveryHashes: m.RecoveryHashes,
		Failures: m.Failures, LockedUntil: m.LockedUntil, CreatedAt: m.CreatedAt, ConfirmedAt: m.ConfirmedAt})))
	if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	// Nothing matched: either the user has a record, or there is no such user.
	if err := exists(ctx, s.users, open); err != nil {
		return err
	}
	return domain.ErrConflict
}

func (s *Store) GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	var d struct {
		MFA *mfaDoc `bson:"mfa"`
	}
	err := s.users.FindOne(ctx, owned(tenantID, userID), options.FindOne().SetProjection(bson.D{eq("mfa", 1)})).Decode(&d)
	if err != nil {
		return nil, mapErr(err)
	}
	if d.MFA == nil {
		return nil, domain.ErrNotFound
	}
	return &domain.MFA{ID: d.MFA.ID, UserID: userID, TenantID: tenantID, Version: d.MFA.Version,
		TOTPSecret: d.MFA.TOTPSecret, LastStep: d.MFA.LastStep, RecoveryHashes: d.MFA.RecoveryHashes,
		Failures: d.MFA.Failures, LockedUntil: d.MFA.LockedUntil, TokensSpentThrough: d.MFA.TokensSpentThrough,
		CreatedAt: d.MFA.CreatedAt, ConfirmedAt: d.MFA.ConfirmedAt}, nil
}

// changeMFA changes only the exact record that was read. If nothing matches,
// the record has changed or is gone.
func (s *Store) changeMFA(ctx context.Context, m *domain.MFA, change bson.D) error {
	err := update(ctx, s.users, append(owned(m.TenantID, m.UserID), eq("mfa.id", m.ID), eq("mfa.version", m.Version)), change)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrConflict
	}
	return err
}

func (s *Store) UpdateMFA(ctx context.Context, m *domain.MFA) error {
	return s.changeMFA(ctx, m, append(set(eq("mfa.last_step", m.LastStep), eq("mfa.recovery_hashes", m.RecoveryHashes),
		eq("mfa.failures", m.Failures), eq("mfa.locked_until", m.LockedUntil),
		eq("mfa.tokens_spent_through", m.TokensSpentThrough),
		eq("mfa.confirmed_at", m.ConfirmedAt)), eq("$inc", bson.D{eq("mfa.version", 1)})))
}

func (s *Store) DeleteMFA(ctx context.Context, m *domain.MFA) error {
	if err := s.changeMFA(ctx, m, bson.D{eq("$unset", bson.D{eq("mfa", "")})}); err != nil {
		return err
	}
	// Dead keys never count: a key is live only while its MFA record is the
	// user's current one, so a failure here, or a stop before it, leaves rows
	// that nothing reads and that re-registering the same key replaces.
	_, _ = s.webauthnCredentials.DeleteMany(context.WithoutCancel(ctx),
		bson.D{eq("tenant_id", m.TenantID), eq("user_id", m.UserID), eq("mfa_id", m.ID)})
	return nil
}

// ---- permissions & roles ----

func toPermission(d *permissionDoc) *domain.Permission { return (*domain.Permission)(d) }

func toRole(d *roleDoc) *domain.Role {
	return &domain.Role{ID: d.ID, TenantID: d.TenantID, Name: d.Name, Description: d.Description,
		Permissions: []string{}, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

func (s *Store) CreatePermission(ctx context.Context, p *domain.Permission) error {
	return s.insertOwned(ctx, s.permissions, p.TenantID, (*permissionDoc)(p))
}

func (s *Store) ListPermissions(ctx context.Context, tenantID string, p store.Page) ([]*domain.Permission, int, error) {
	return list(ctx, s.permissions, bson.D{eq("tenant_id", tenantID)}, p, toPermission)
}

func (s *Store) DeletePermission(ctx context.Context, tenantID, id string) error {
	if err := remove(ctx, s.permissions, owned(tenantID, id)); err != nil {
		return err
	}
	// Reading a role already leaves the permission out, so this only tidies
	// up, and the permission is deleted even if it fails.
	_, _ = s.roles.UpdateMany(ctx, bson.D{eq("tenant_id", tenantID), eq("permission_ids", id)},
		bson.D{eq("$pull", bson.D{eq("permission_ids", id)})})
	return nil
}

// withPermissions converts roles, looking up the names of their permissions.
func (s *Store) withPermissions(ctx context.Context, tenantID string, docs []roleDoc) ([]*domain.Role, error) {
	ids := []string{}
	for _, d := range docs {
		ids = append(ids, d.PermissionIDs...)
	}
	names := map[string]string{}
	if len(ids) > 0 {
		perms, err := findAll[permissionDoc](ctx, s.permissions, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})})
		if err != nil {
			return nil, err
		}
		for _, p := range perms {
			names[p.ID] = p.Name
		}
	}
	out := make([]*domain.Role, len(docs))
	for i := range docs {
		out[i] = toRole(&docs[i])
		for _, id := range docs[i].PermissionIDs {
			if name, ok := names[id]; ok {
				out[i].Permissions = append(out[i].Permissions, name)
			}
		}
		slices.Sort(out[i].Permissions)
	}
	return out, nil
}

func (s *Store) CreateRole(ctx context.Context, r *domain.Role) error {
	return s.insertOwned(ctx, s.roles, r.TenantID, &roleDoc{ID: r.ID, TenantID: r.TenantID, Name: r.Name,
		Description: r.Description, PermissionIDs: []string{}, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt})
}

func (s *Store) GetRole(ctx context.Context, tenantID, id string) (*domain.Role, error) {
	d, err := findOne[roleDoc](ctx, s.roles, owned(tenantID, id))
	if err != nil {
		return nil, err
	}
	roles, err := s.withPermissions(ctx, tenantID, []roleDoc{*d})
	if err != nil {
		return nil, err
	}
	return roles[0], nil
}

func (s *Store) ListRoles(ctx context.Context, tenantID string, p store.Page) ([]*domain.Role, int, error) {
	docs, total, err := list(ctx, s.roles, bson.D{eq("tenant_id", tenantID)}, p, func(d *roleDoc) *roleDoc { return d })
	if err != nil {
		return nil, 0, err
	}
	values := make([]roleDoc, len(docs))
	for i, d := range docs {
		values[i] = *d
	}
	roles, err := s.withPermissions(ctx, tenantID, values)
	return roles, total, err
}

func (s *Store) UpdateRole(ctx context.Context, r *domain.Role, expect time.Time) error {
	return updateCAS(ctx, s.roles, owned(r.TenantID, r.ID), set(
		eq("name", r.Name), eq("description", r.Description), eq("updated_at", r.UpdatedAt)), expect)
}

func (s *Store) DeleteRole(ctx context.Context, tenantID, id string) error {
	if err := remove(ctx, s.roles, owned(tenantID, id)); err != nil {
		return err
	}
	// As in DeletePermission, this only tidies up.
	_, _ = s.users.UpdateMany(ctx, bson.D{eq("tenant_id", tenantID), eq("roles.role_id", id)},
		bson.D{eq("$pull", bson.D{eq("roles", bson.D{eq("role_id", id)})})})
	_, _ = s.applications.UpdateMany(ctx, bson.D{eq("tenant_id", tenantID), eq("roles.role_id", id)},
		bson.D{eq("$pull", bson.D{eq("roles", bson.D{eq("role_id", id)})})})
	_, _ = s.groups.UpdateMany(ctx, bson.D{eq("tenant_id", tenantID), eq("roles.role_id", id)},
		bson.D{eq("$pull", bson.D{eq("roles", bson.D{eq("role_id", id)})})})
	return nil
}

func (s *Store) SetRolePermissions(ctx context.Context, tenantID, roleID string, names []string, at, expect time.Time) error {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	ids := []string{}
	if len(names) > 0 {
		perms, err := findAll[permissionDoc](ctx, s.permissions, bson.D{eq("tenant_id", tenantID), eq("name", bson.D{eq("$in", names)})})
		if err != nil {
			return err
		}
		if len(perms) != len(names) {
			// A stale write is reported as such, as the other stores do,
			// before the unknown permission.
			if !expect.IsZero() {
				if err := staleBeforeWrite(ctx, s.roles, owned(tenantID, roleID), expect); err != nil {
					return err
				}
			}
			return domain.ErrNotFound
		}
		for _, p := range perms {
			ids = append(ids, p.ID)
		}
	}
	return updateCAS(ctx, s.roles, owned(tenantID, roleID), set(eq("permission_ids", ids), eq("updated_at", at)), expect)
}

func (s *Store) AssignRole(ctx context.Context, tenantID, userID, roleID string, at time.Time) error {
	// The role must belong to the user's tenant. If it is deleted at the same
	// moment, the assignment is left behind but reads ignore it.
	if err := exists(ctx, s.roles, owned(tenantID, roleID)); err != nil {
		return err
	}
	unassigned := append(owned(tenantID, userID), eq("roles.role_id", bson.D{eq("$ne", roleID)}))
	err := update(ctx, s.users, unassigned, bson.D{eq("$push", bson.D{
		eq("roles", bson.D{eq("role_id", roleID), eq("created_at", at)})})})
	if errors.Is(err, domain.ErrNotFound) {
		return exists(ctx, s.users, owned(tenantID, userID)) // nil if already assigned
	}
	return err
}

func (s *Store) UnassignRole(ctx context.Context, tenantID, userID, roleID string) error {
	return update(ctx, s.users, append(owned(tenantID, userID), eq("roles.role_id", roleID)),
		bson.D{eq("$pull", bson.D{eq("roles", bson.D{eq("role_id", roleID)})})})
}

func (s *Store) ListUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.Role, error) {
	type assignments struct {
		Roles []struct {
			RoleID string `bson:"role_id"`
		} `bson:"roles"`
	}
	user, err := findOne[assignments](ctx, s.users, owned(tenantID, userID))
	if errors.Is(err, domain.ErrNotFound) || (err == nil && len(user.Roles) == 0) {
		return []*domain.Role{}, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, r := range user.Roles {
		ids = append(ids, r.RoleID)
	}
	docs, err := findAll[roleDoc](ctx, s.roles, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})},
		options.Find().SetSort(bson.D{eq("name", 1)}))
	if err != nil {
		return nil, err
	}
	return s.withPermissions(ctx, tenantID, docs)
}

func (s *Store) AssignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string, at time.Time) error {
	// As in AssignRole: an assignment left behind by a deleted role is ignored.
	if err := exists(ctx, s.roles, owned(tenantID, roleID)); err != nil {
		return err
	}
	unassigned := append(owned(tenantID, applicationID), eq("roles.role_id", bson.D{eq("$ne", roleID)}))
	err := update(ctx, s.applications, unassigned, bson.D{eq("$push", bson.D{
		eq("roles", bson.D{eq("role_id", roleID), eq("created_at", at)})})})
	if errors.Is(err, domain.ErrNotFound) {
		return exists(ctx, s.applications, owned(tenantID, applicationID)) // nil if already assigned
	}
	return err
}

func (s *Store) UnassignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string) error {
	return update(ctx, s.applications, append(owned(tenantID, applicationID), eq("roles.role_id", roleID)),
		bson.D{eq("$pull", bson.D{eq("roles", bson.D{eq("role_id", roleID)})})})
}

func (s *Store) ListApplicationRoles(ctx context.Context, tenantID, applicationID string) ([]*domain.Role, error) {
	type assignments struct {
		Roles []struct {
			RoleID string `bson:"role_id"`
		} `bson:"roles"`
	}
	app, err := findOne[assignments](ctx, s.applications, owned(tenantID, applicationID))
	if errors.Is(err, domain.ErrNotFound) || (err == nil && len(app.Roles) == 0) {
		return []*domain.Role{}, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, r := range app.Roles {
		ids = append(ids, r.RoleID)
	}
	docs, err := findAll[roleDoc](ctx, s.roles, bson.D{eq("tenant_id", tenantID), eq("_id", bson.D{eq("$in", ids)})},
		options.Find().SetSort(bson.D{eq("name", 1)}))
	if err != nil {
		return nil, err
	}
	return s.withPermissions(ctx, tenantID, docs)
}

// ---- sessions ----

// batchSize is how many sessions one transaction deletes, with their tokens and
// codes. MongoDB stops transactions that run for more than a minute.
const batchSize = 100

// transactionTimeout limits each transaction, including its retries.
const transactionTimeout = 30 * time.Second

// maintenanceTimeout replaces defaultTimeout for work that can take long. A
// caller's own limit still applies if it is shorter.
const maintenanceTimeout = 5 * time.Minute

func toSession(d *sessionDoc) *domain.Session {
	if d != nil && d.AuthTime.IsZero() { // not set, or saved by an older server
		d.AuthTime = d.CreatedAt
	}
	return (*domain.Session)(d)
}

func (s *Store) CreateSession(ctx context.Context, x *domain.Session) error {
	parents := []parent{{s.users, owned(x.TenantID, x.UserID)}, {s.applications, owned(x.TenantID, x.ApplicationID)}}
	if x.DeviceID != "" {
		parents = append(parents, s.deviceParent(x.TenantID, x.UserID, x.DeviceID))
	}
	return insertChild(ctx, s.sessions, x.ID, (*sessionDoc)(x), parents...)
}

func (s *Store) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	d, err := findOne[sessionDoc](ctx, s.sessions, bson.D{eq("_id", id)})
	return toSession(d), err
}

func (s *Store) ListSessions(ctx context.Context, tenantID string, f store.SessionFilter, p store.Page) ([]*domain.Session, int, error) {
	filter := bson.D{eq("tenant_id", tenantID)}
	if f.UserID != "" {
		filter = append(filter, eq("user_id", f.UserID))
	}
	if f.ActiveOnly {
		filter = append(filter, eq("revoked_at", nil), eq("expires_at", bson.D{eq("$gt", f.Now)}))
	}
	return list(ctx, s.sessions, filter, p, toSession)
}

func (s *Store) TouchSession(ctx context.Context, id string, lastUsed, expires time.Time) error {
	return update(ctx, s.sessions, bson.D{eq("_id", id)}, set(eq("last_used_at", lastUsed), eq("expires_at", expires)))
}

func (s *Store) RevokeSession(ctx context.Context, id string, at time.Time) error {
	err := update(ctx, s.sessions, bson.D{eq("_id", id), eq("revoked_at", nil)}, set(eq("revoked_at", at)))
	if errors.Is(err, domain.ErrNotFound) {
		return exists(ctx, s.sessions, bson.D{eq("_id", id)}) // nil if already revoked
	}
	return err
}

func (s *Store) RevokeUserSessions(ctx context.Context, tenantID, userID, except string, at time.Time) (int, error) {
	_, n, err := updateEach(ctx, s.sessions, bson.D{eq("tenant_id", tenantID), eq("user_id", userID),
		eq("_id", bson.D{eq("$ne", except)}), eq("revoked_at", nil)}, set(eq("revoked_at", at)))
	return n, err
}

func (s *Store) DetachSession(ctx context.Context, tenantID, userID, id, ssoSessionID string, now time.Time) error {
	if ssoSessionID == "" {
		return domain.ErrConflict
	}
	err := update(ctx, s.sessions, append(owned(tenantID, id), eq("user_id", userID), eq("sso_session_id", ssoSessionID),
		eq("revoked_at", nil), eq("expires_at", bson.D{eq("$gt", now)})), set(eq("sso_session_id", "")))
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrConflict
	}
	return err
}

// deleteSessions deletes every matching session, with its refresh tokens and
// codes, one batch at a time. Each batch is all or nothing.
func (s *Store) deleteSessions(ctx context.Context, filter bson.D) (total int, err error) {
	for {
		found, err := closeRecords(ctx, s.sessions, filter, options.Find().SetLimit(batchSize))
		if err != nil || len(found) == 0 {
			return total, err
		}
		n := 0
		err = s.transact(ctx, func(ctx context.Context) error {
			n = 0
			// A session that stopped matching before it was closed is kept.
			cur, err := s.sessions.Find(ctx, bson.D{eq("_id", bson.D{eq("$in", found)}), eq("closed", true)},
				options.Find().SetProjection(bson.D{eq("_id", 1)}))
			if err != nil {
				return err
			}
			var docs []sessionDoc
			if err := cur.All(ctx, &docs); err != nil {
				return err
			}
			ids := []string{}
			for _, d := range docs {
				ids = append(ids, d.ID)
			}
			in := bson.D{eq("$in", ids)}
			for _, c := range []*mongo.Collection{s.refreshTokens, s.codes} {
				if _, err := c.DeleteMany(ctx, bson.D{eq("session_id", in)}); err != nil {
					return err
				}
			}
			_, err = s.sessions.DeleteMany(ctx, bson.D{eq("_id", in)})
			n = len(ids)
			return err
		})
		if err != nil {
			return total, err
		}
		total += n
	}
}

// deleteWithSessions deletes a record and its sessions, together with whatever
// more deletes, if it is not nil. There can be too many sessions for one
// transaction, so they are deleted in batches, and the last transaction deletes
// the record itself. If this stops partway, the record remains but nobody can
// sign in with it, and deleting it again continues.
func (s *Store) deleteWithSessions(ctx context.Context, p parent, shared, sessions bson.D, more func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	if found, err := closeRecords(ctx, p.c, p.filter); err != nil {
		return err
	} else if len(found) == 0 {
		return domain.ErrNotFound
	}
	// Now that the parent is closed, no shared sign-in can be added to it.
	if _, err := s.ssoSessions.DeleteMany(ctx, shared); err != nil {
		return mapErr(err)
	}
	if _, err := s.deleteSessions(ctx, sessions); err != nil {
		return err
	}
	if more == nil {
		return remove(ctx, p.c, p.filter)
	}
	return s.transact(ctx, func(ctx context.Context) error {
		if err := remove(ctx, p.c, p.filter); err != nil {
			return err
		}
		return more(ctx)
	})
}

// ---- tokens ----

func (s *Store) CreateRefreshToken(ctx context.Context, t *domain.RefreshToken) error {
	return insertChild(ctx, s.refreshTokens, t.ID, (*refreshTokenDoc)(t), parent{s.sessions, bson.D{eq("_id", t.SessionID)}})
}

func (s *Store) GetRefreshTokenByHash(ctx context.Context, hash string) (*domain.RefreshToken, error) {
	d, err := findOne[refreshTokenDoc](ctx, s.refreshTokens, bson.D{eq("token_hash", hash)})
	return (*domain.RefreshToken)(d), err
}

// consume marks the record that matches filter as used, if it is not already.
// The check and the change are one atomic step: of any number of concurrent
// callers, exactly one succeeds. The others get domain.ErrNotFound.
func consume[D any](ctx context.Context, c *mongo.Collection, filter bson.D, at time.Time) (*D, error) {
	var d D
	err := c.FindOneAndUpdate(ctx, append(filter, eq("used_at", nil)), set(eq("used_at", at)),
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&d)
	if err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

// consumeOnce is consume for records whose reuse must be reported.
func consumeOnce[D any](ctx context.Context, c *mongo.Collection, filter bson.D, at time.Time) (d *D, reused bool, err error) {
	d, err = consume[D](ctx, c, filter, at)
	if errors.Is(err, domain.ErrNotFound) {
		d, err = findOne[D](ctx, c, filter)
		return d, err == nil, err
	}
	return d, false, err
}

func (s *Store) ConsumeRefreshToken(ctx context.Context, hash string, at time.Time) (*domain.RefreshToken, bool, error) {
	d, reused, err := consumeOnce[refreshTokenDoc](ctx, s.refreshTokens, bson.D{eq("token_hash", hash)}, at)
	return (*domain.RefreshToken)(d), reused, err
}

func (s *Store) CreateVerificationToken(ctx context.Context, t *domain.VerificationToken) error {
	return insertChild(ctx, s.verificationTokens, t.ID, (*verificationTokenDoc)(t), parent{s.users, owned(t.TenantID, t.UserID)})
}

func (s *Store) ConsumeVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	d, err := consume[verificationTokenDoc](ctx, s.verificationTokens,
		bson.D{eq("token_hash", hash), eq("purpose", purpose), eq("expires_at", bson.D{eq("$gt", at)})}, at)
	return (*domain.VerificationToken)(d), err
}

func (s *Store) GetVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error) {
	d, err := findOne[verificationTokenDoc](ctx, s.verificationTokens,
		bson.D{eq("token_hash", hash), eq("purpose", purpose), eq("used_at", nil), eq("expires_at", bson.D{eq("$gt", at)})})
	return (*domain.VerificationToken)(d), err
}

func (s *Store) CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error {
	// The session is deleted with its user and its application, so it is the
	// only parent needed once it is known to belong to both.
	return insertChild(ctx, s.codes, c.ID, (*codeDoc)(c), parent{s.sessions, append(owned(c.TenantID, c.SessionID),
		eq("user_id", c.UserID), eq("application_id", c.ApplicationID))})
}

func (s *Store) GetAuthorizationCode(ctx context.Context, hash string) (*domain.AuthorizationCode, error) {
	d, err := findOne[codeDoc](ctx, s.codes, bson.D{eq("code_hash", hash)})
	return (*domain.AuthorizationCode)(d), err
}

func (s *Store) ConsumeAuthorizationCode(ctx context.Context, hash string, at time.Time) (*domain.AuthorizationCode, bool, error) {
	d, reused, err := consumeOnce[codeDoc](ctx, s.codes, bson.D{eq("code_hash", hash)}, at)
	return (*domain.AuthorizationCode)(d), reused, err
}

func (s *Store) CreateLegacyCredential(ctx context.Context, c *domain.LegacyCredential) error {
	return insertChild(ctx, s.legacyCredentials, c.UserID, (*legacyCredentialDoc)(c), parent{s.users, owned(c.TenantID, c.UserID)})
}

func (s *Store) GetLegacyCredential(ctx context.Context, tenantID, username string) (*domain.LegacyCredential, error) {
	d, err := findOne[legacyCredentialDoc](ctx, s.legacyCredentials, bson.D{eq("tenant_id", tenantID), eq("username", username)})
	return (*domain.LegacyCredential)(d), err
}

// ---- audit & maintenance ----

func toAuditEvent(d *auditEventDoc) *domain.AuditEvent { return (*domain.AuditEvent)(d) }

func (s *Store) AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error {
	return s.insertOwned(ctx, s.auditEvents, e.TenantID, (*auditEventDoc)(e))
}

// auditFilter is the condition that both reads of the audit trail share.
func auditFilter(tenantID string, f store.AuditFilter) bson.D {
	filter := bson.D{eq("tenant_id", tenantID)}
	if f.Type != "" {
		filter = append(filter, eq("type", f.Type))
	}
	if f.ActorID != "" {
		filter = append(filter, eq("actor_id", f.ActorID))
	}
	var created bson.D
	if !f.From.IsZero() {
		created = append(created, eq("$gte", f.From))
	}
	if !f.Until.IsZero() {
		created = append(created, eq("$lt", f.Until))
	}
	if created != nil {
		filter = append(filter, eq("created_at", created))
	}
	return filter
}

func (s *Store) ListAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, p store.Page) ([]*domain.AuditEvent, int, error) {
	return list(ctx, s.auditEvents, auditFilter(tenantID, f), p, toAuditEvent)
}

func (s *Store) ExportAuditEvents(ctx context.Context, tenantID string, f store.AuditFilter, after *store.Cursor, limit int) ([]*domain.AuditEvent, error) {
	if after != nil && after.CreatedAt.After(f.From) {
		// The $or below gives an index no lower bound; this does, so a poll near
		// the end of a large trail does not read it from the start.
		f.From = after.CreatedAt
	}
	filter := auditFilter(tenantID, f)
	if after != nil {
		filter = append(filter, eq("$or", bson.A{
			bson.D{eq("created_at", bson.D{eq("$gt", after.CreatedAt)})},
			bson.D{eq("created_at", after.CreatedAt), eq("_id", bson.D{eq("$lt", after.ID)})},
		}))
	}
	// The index of the list, read backwards.
	opts := options.Find().SetSort(bson.D{eq("created_at", 1), eq("_id", -1)})
	if limit > 0 {
		opts.SetLimit(int64(limit))
	}
	docs, err := findAll[auditEventDoc](ctx, s.auditEvents, filter, opts)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.AuditEvent, len(docs))
	for i := range docs {
		out[i] = toAuditEvent(&docs[i])
	}
	return out, nil
}

func (s *Store) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	expired := bson.D{eq("expires_at", bson.D{eq("$lt", before)})}
	total := 0
	for _, c := range []*mongo.Collection{s.refreshTokens, s.verificationTokens, s.codes, s.dpopProofs} {
		res, err := c.DeleteMany(ctx, expired)
		if err != nil {
			return total, err
		}
		total += int(res.DeletedCount)
	}
	n, err := s.deleteSessions(ctx, expired)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredSSO(ctx, before)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredOPAQUELogins(ctx, before)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredWebAuthnChallenges(ctx, before)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredExternalLogins(ctx, before)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredIdempotencyKeys(ctx, before)
	total += n
	if err != nil {
		return total, err
	}
	n, err = s.deleteExpiredWebhooks(ctx, before)
	return total + n, err
}
