package domain

import "time"

// The values of UserField.Type.
const (
	UserFieldString  = "string"
	UserFieldInteger = "integer"
	UserFieldBoolean = "boolean"
)

// The values of UserField.Edit: who can set the field on a user.
const (
	UserFieldEditUser  = "user"  // the user, and administrators
	UserFieldEditAdmin = "admin" // administrators only
)

// UserField declares a field that the users of a tenant can have a value for.
// The values are in User.Fields, by the declaration's ID, so a field made later
// under the same name never takes over the values of a deleted one.
type UserField struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Label    string `json:"label"`
	Type     string `json:"type"`
	// Options are the only values a string can have; empty means any text. It
	// is never nil when read from a store.
	Options []string `json:"options"`
	// MaxLength is the most characters a string can have, and 0 for the other
	// types.
	MaxLength        int       `json:"max_length"`
	Edit             string    `json:"edit"`
	VisibleToUser    bool      `json:"visible_to_user"`
	RequiredAtSignUp bool      `json:"required_at_sign_up"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}
