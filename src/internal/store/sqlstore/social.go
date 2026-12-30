package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

const idpCols = `tenant_id, provider, client_id, client_secret, allowed_domains, enabled, allow_sign_up, created_at, updated_at,
	issuer, scopes, claim_mapping, trust_email_verified, display_name`

// providerJSON writes a provider's scopes or claim mapping. Unlike toJSON it
// leaves <, > and & as they are: written as six characters each, the longest
// values would not fit the MySQL columns.
func providerJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// PutIdentityProvider creates or replaces a configuration. CreatedAt of an
// existing one stays. With cond.MustNotExist it only inserts; with
// cond.Expect it only updates a configuration whose updated_at is Expect.
func (s *Store) PutIdentityProvider(ctx context.Context, p *domain.IdentityProvider, cond store.PutCondition) error {
	if err := cond.Validate(); err != nil {
		return err
	}
	// The explicit check gives the error without relying on the foreign key,
	// which is still there for a tenant deleted a moment later.
	var one int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM tenants WHERE id = ?"), p.TenantID).Scan(&one); err != nil {
		return mapErr(err)
	}
	domains, scopes, mapping := toJSON(nonNil(p.AllowedDomains)), providerJSON(nonNil(p.Scopes)), providerJSON(p.ClaimMapping)
	if !cond.Expect.IsZero() {
		return s.execCAS(ctx, cond.Expect, `UPDATE identity_providers SET client_id = ?, client_secret = ?,
		allowed_domains = ?, enabled = ?, allow_sign_up = ?, updated_at = ?, issuer = ?, scopes = ?, claim_mapping = ?,
		trust_email_verified = ?, display_name = ? WHERE tenant_id = ? AND provider = ?`,
			[]any{p.ClientID, p.ClientSecret, domains, p.Enabled, p.AllowSignUp, ms(p.UpdatedAt),
				p.Issuer, scopes, mapping, p.TrustEmailVerified, p.DisplayName, p.TenantID, p.Provider},
			"identity_providers", "tenant_id = ? AND provider = ?", p.TenantID, p.Provider)
	}
	insert := `INSERT INTO identity_providers (` + idpCols + `) VALUES (` + placeholders(14) + `)`
	args := []any{p.TenantID, p.Provider, p.ClientID, p.ClientSecret, domains,
		p.Enabled, p.AllowSignUp, ms(p.CreatedAt), ms(p.UpdatedAt),
		p.Issuer, scopes, mapping, p.TrustEmailVerified, p.DisplayName}
	if cond.MustNotExist {
		// The primary key refuses a second configuration; the tenant was
		// checked above, so a conflict means that one exists.
		_, err := s.exec(ctx, insert, args...)
		if errors.Is(err, domain.ErrConflict) {
			return store.ErrStale
		}
		return err
	}
	conflict := `ON CONFLICT (tenant_id, provider) DO UPDATE SET client_id = excluded.client_id,
		client_secret = excluded.client_secret, allowed_domains = excluded.allowed_domains,
		enabled = excluded.enabled, allow_sign_up = excluded.allow_sign_up, updated_at = excluded.updated_at,
		issuer = excluded.issuer, scopes = excluded.scopes, claim_mapping = excluded.claim_mapping,
		trust_email_verified = excluded.trust_email_verified, display_name = excluded.display_name`
	if s.mysql {
		conflict = `ON DUPLICATE KEY UPDATE client_id = VALUES(client_id),
		client_secret = VALUES(client_secret), allowed_domains = VALUES(allowed_domains),
		enabled = VALUES(enabled), allow_sign_up = VALUES(allow_sign_up), updated_at = VALUES(updated_at),
		issuer = VALUES(issuer), scopes = VALUES(scopes), claim_mapping = VALUES(claim_mapping),
		trust_email_verified = VALUES(trust_email_verified), display_name = VALUES(display_name)`
	}
	_, err := s.exec(ctx, insert+" "+conflict, args...)
	return err
}

func scanIdentityProvider(r scanner) (*domain.IdentityProvider, error) {
	var p domain.IdentityProvider
	var domains, scopes, mapping string
	var created, updated int64
	if err := r.Scan(&p.TenantID, &p.Provider, &p.ClientID, &p.ClientSecret, &domains,
		&p.Enabled, &p.AllowSignUp, &created, &updated,
		&p.Issuer, &scopes, &mapping, &p.TrustEmailVerified, &p.DisplayName); err != nil {
		return nil, mapErr(err)
	}
	p.AllowedDomains, p.Scopes = listFromJSON(domains), listFromJSON(scopes)
	// A row from before the column existed holds {}, which is the zero value.
	_ = json.Unmarshal([]byte(mapping), &p.ClaimMapping)
	p.CreatedAt, p.UpdatedAt = fromMs(created), fromMs(updated)
	return &p, nil
}

func (s *Store) GetIdentityProvider(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, error) {
	return scanIdentityProvider(s.db.QueryRowContext(ctx, s.q(`SELECT `+idpCols+`
		FROM identity_providers WHERE tenant_id = ? AND provider = ?`), tenantID, provider))
}

func (s *Store) ListIdentityProviders(ctx context.Context, tenantID string) ([]*domain.IdentityProvider, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+idpCols+`
		FROM identity_providers WHERE tenant_id = ? ORDER BY provider`), tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.IdentityProvider{}
	for rows.Next() {
		p, err := scanIdentityProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, tenantID, provider string) error {
	return s.execOne(ctx, "DELETE FROM identity_providers WHERE tenant_id = ? AND provider = ?", tenantID, provider)
}

const extCols = `id, tenant_id, user_id, provider, subject, email, created_at, last_used_at, issuer`

// CreateExternalIdentity inserts the identity only if the user exists in the
// tenant, in one statement, so that a user deleted a moment ago cannot be
// raced. A unique violation is ErrConflict. PostgreSQL cannot infer the type
// of a parameter in a SELECT list, so the numbers are cast; MySQL has no
// BIGINT to cast to.
func (s *Store) CreateExternalIdentity(ctx context.Context, e *domain.ExternalIdentity) error {
	num := "CAST(? AS BIGINT)"
	if s.mysql {
		num = "CAST(? AS SIGNED)"
	}
	n, err := s.exec(ctx, `INSERT INTO external_identities (`+extCols+`)
		SELECT ?, tenant_id, id, ?, ?, ?, `+num+`, `+num+`, ?
		FROM users WHERE id = ? AND tenant_id = ?`,
		e.ID, e.Provider, e.Subject, e.Email, ms(e.CreatedAt), nullMs(e.LastUsedAt), e.Issuer, e.UserID, e.TenantID)
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func scanExternalIdentity(r scanner) (*domain.ExternalIdentity, error) {
	var e domain.ExternalIdentity
	var created int64
	var used sql.NullInt64
	if err := r.Scan(&e.ID, &e.TenantID, &e.UserID, &e.Provider, &e.Subject, &e.Email, &created, &used, &e.Issuer); err != nil {
		return nil, mapErr(err)
	}
	e.CreatedAt, e.LastUsedAt = fromMs(created), fromNullMs(used)
	return &e, nil
}

func (s *Store) GetExternalIdentity(ctx context.Context, tenantID, provider, subject string) (*domain.ExternalIdentity, error) {
	return scanExternalIdentity(s.db.QueryRowContext(ctx, s.q(`SELECT `+extCols+`
		FROM external_identities WHERE tenant_id = ? AND provider = ? AND subject = ?`), tenantID, provider, subject))
}

func (s *Store) ListExternalIdentities(ctx context.Context, tenantID, userID string) ([]*domain.ExternalIdentity, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+extCols+`
		FROM external_identities WHERE tenant_id = ? AND user_id = ? ORDER BY created_at, id`), tenantID, userID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.ExternalIdentity{}
	for rows.Next() {
		e, err := scanExternalIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) UseExternalIdentity(ctx context.Context, tenantID, id, email string, at time.Time) error {
	n, err := s.exec(ctx, "UPDATE external_identities SET email = ?, last_used_at = ? WHERE id = ? AND tenant_id = ?",
		email, ms(at), id, tenantID)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	// MySQL counts only changed rows, so nothing changed does not mean
	// nothing found.
	var one int
	return mapErr(s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM external_identities WHERE id = ? AND tenant_id = ?"),
		id, tenantID).Scan(&one))
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, tenantID, userID, id string) error {
	return s.execOne(ctx, "DELETE FROM external_identities WHERE tenant_id = ? AND user_id = ? AND id = ?",
		tenantID, userID, id)
}

func (s *Store) CreateExternalLogin(ctx context.Context, l *domain.ExternalLogin) error {
	_, err := s.exec(ctx, `INSERT INTO external_logins (id, tenant_id, application_id, provider, redirect_uri,
		verifier, nonce, link_user_id, authorize_request, expires_at, used_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		l.ID, l.TenantID, l.ApplicationID, l.Provider, l.RedirectURI, l.Verifier, l.Nonce, l.LinkUserID,
		l.AuthorizeRequest, ms(l.ExpiresAt), nullMs(l.UsedAt))
	return err
}

// ConsumeExternalLogin marks the login used. As with OPAQUE logins, the
// conditional UPDATE picks exactly one winner; a login at or past its expiry
// is refused.
func (s *Store) ConsumeExternalLogin(ctx context.Context, id string, at time.Time) (*domain.ExternalLogin, error) {
	n, err := s.exec(ctx, "UPDATE external_logins SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?",
		ms(at), id, ms(at))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, domain.ErrNotFound
	}
	var l domain.ExternalLogin
	var expires int64
	var used sql.NullInt64
	err = s.db.QueryRowContext(ctx, s.q(`SELECT id, tenant_id, application_id, provider, redirect_uri, verifier, nonce,
		link_user_id, authorize_request, expires_at, used_at FROM external_logins WHERE id = ?`), id).
		Scan(&l.ID, &l.TenantID, &l.ApplicationID, &l.Provider, &l.RedirectURI, &l.Verifier, &l.Nonce,
			&l.LinkUserID, &l.AuthorizeRequest, &expires, &used)
	if err != nil {
		return nil, mapErr(err)
	}
	l.ExpiresAt, l.UsedAt = fromMs(expires), fromNullMs(used)
	return &l, nil
}
