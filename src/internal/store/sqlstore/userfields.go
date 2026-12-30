package sqlstore

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.UserFields = (*Store)(nil)

// listToJSON writes a list column so that no list is [], not null.
func listToJSON(v []string) string { return toJSON(append([]string{}, v...)) }

// valuesToJSON writes users.fields. Unlike json.Marshal, it does not escape
// "<", ">" and "&", so every value reads back byte for byte.
func valuesToJSON(values map[string]json.RawMessage) (string, error) {
	if len(values) == 0 {
		return "{}", nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(values); err != nil {
		return "", errors.New("a field value of a user is not JSON") // err can quote it
	}
	return string(bytes.TrimSuffix(b.Bytes(), []byte("\n"))), nil
}

// valuesFromJSON reads users.fields of a user. It is NULL on MySQL for a user from
// before the column, which reads as no values.
func valuesFromJSON(userID string, v sql.NullString) (map[string]json.RawMessage, error) {
	if !v.Valid || v.String == "{}" {
		return nil, nil
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v.String), &values); err != nil {
		// The user, for whoever repairs the row, and not err itself, which can
		// quote a part of the values.
		return nil, fmt.Errorf("users.fields of user %s is not a JSON object", userID)
	}
	return values, nil
}

const userFieldCols = "id, tenant_id, name, label, type, options, max_length, edit, visible_to_user, required_at_sign_up, created_at, updated_at"

func scanUserField(r scanner) (*domain.UserField, error) {
	var f domain.UserField
	var options string
	var c, u int64
	if err := r.Scan(&f.ID, &f.TenantID, &f.Name, &f.Label, &f.Type, &options, &f.MaxLength, &f.Edit,
		&f.VisibleToUser, &f.RequiredAtSignUp, &c, &u); err != nil {
		return nil, mapErr(err)
	}
	f.Options = listFromJSON(options)
	f.CreatedAt, f.UpdatedAt = fromMs(c), fromMs(u)
	return &f, nil
}

func (s *Store) CreateUserField(ctx context.Context, f *domain.UserField) error {
	_, err := s.exec(ctx, "INSERT INTO user_fields ("+userFieldCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
		f.ID, f.TenantID, f.Name, f.Label, f.Type, listToJSON(f.Options), f.MaxLength, f.Edit,
		f.VisibleToUser, f.RequiredAtSignUp, ms(f.CreatedAt), ms(f.UpdatedAt))
	return err
}

func (s *Store) GetUserField(ctx context.Context, tenantID, id string) (*domain.UserField, error) {
	return scanUserField(s.db.QueryRowContext(ctx, s.q("SELECT "+userFieldCols+" FROM user_fields WHERE tenant_id = ? AND id = ?"), tenantID, id))
}

func (s *Store) ListUserFields(ctx context.Context, tenantID string) ([]*domain.UserField, error) {
	fields, err := queryAll(ctx, s, scanUserField, "SELECT "+userFieldCols+" FROM user_fields WHERE tenant_id = ?", tenantID)
	if err != nil {
		return nil, err
	}
	// Sorted here because collations differ between databases, as in byName.
	slices.SortFunc(fields, func(a, b *domain.UserField) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return fields, nil
}

func (s *Store) UpdateUserField(ctx context.Context, f *domain.UserField, expect time.Time) error {
	return s.execCAS(ctx, expect, `UPDATE user_fields SET label = ?, options = ?, max_length = ?, edit = ?, visible_to_user = ?,
		required_at_sign_up = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
		[]any{f.Label, listToJSON(f.Options), f.MaxLength, f.Edit, f.VisibleToUser, f.RequiredAtSignUp, ms(f.UpdatedAt), f.TenantID, f.ID},
		"user_fields", "tenant_id = ? AND id = ?", f.TenantID, f.ID)
}

func (s *Store) DeleteUserField(ctx context.Context, tenantID, id string) error {
	return s.execOne(ctx, "DELETE FROM user_fields WHERE tenant_id = ? AND id = ?", tenantID, id)
}
