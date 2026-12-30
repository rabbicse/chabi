package httpapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// TestUserFieldsAreSentAsStored: a client decodes exactly the stored value, and
// only one that the reader may see. The answers escape HTML on the wire (see
// TestInjectionPayloadsAreInert), so the bytes there can differ.
func TestUserFieldsAreSentAsStored(t *testing.T) {
	h := newHarness(t, nil)
	tenant := h.expect(h.do("POST", "/api/v1/tenants", adminKey, M{"slug": "acme", "name": "Acme"}), 201, "").get(t, "id")
	tp := "/api/v1/tenants/" + tenant
	app := h.expect(h.do("POST", tp+"/applications", adminKey, M{"name": "web", "type": "public"}), 201, "")
	if !strings.Contains(app.Raw, `"token_fields":[]`) {
		t.Fatalf("no empty token_fields in %s", app.Raw)
	}
	created := h.expect(h.do("POST", tp+"/users", adminKey, M{"email": "ada@example.com", "password": password}), 201, "")
	if !strings.Contains(created.Raw, `"fields":{}`) {
		t.Fatalf("no empty fields in %s", created.Raw)
	}
	id := created.get(t, "id")

	const note, rating = `"<b>R&D</b> \"é\" \\u003c \u2028\t"`, `9007199254740991`
	ctx, at := context.Background(), time.Now().UTC().Truncate(time.Millisecond)
	for _, f := range []*domain.UserField{{ID: "f-note", Name: "note", Type: domain.UserFieldString, VisibleToUser: true},
		{ID: "f-rating", Name: "rating", Type: domain.UserFieldInteger}} {
		f.TenantID, f.Edit, f.CreatedAt, f.UpdatedAt = tenant, domain.UserFieldEditAdmin, at, at
		if err := h.env.Store.CreateUserField(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	u, err := h.env.Store.GetUser(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	u.Fields = map[string]json.RawMessage{"f-note": json.RawMessage(note), "f-rating": json.RawMessage(rating)}
	if err := h.env.Store.UpdateUser(ctx, u, u.UpdatedAt); err != nil {
		t.Fatal(err)
	}

	login := h.expect(h.do("POST", "/api/v1/auth/login", "", M{"client_id": app.get(t, "client_id"),
		"email": "ada@example.com", "password": password}), 200, "")
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(login.Body.Data, &tokens); err != nil {
		t.Fatal(err)
	}
	onWire := strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`).Replace(note)
	toUser, toAdmin := `"fields":{"note":`+onWire+`}`, `"fields":{"note":`+onWire+`,"rating":`+rating+`}`
	for _, c := range []struct {
		what, want string
		r          response
	}{
		{"sign-in", toUser, login},
		{"profile", toUser, h.expect(h.do("GET", "/api/v1/users/me", tokens.AccessToken, nil), 200, "")},
		{"user", toAdmin, h.expect(h.do("GET", tp+"/users/"+id, adminKey, nil), 200, "")},
		{"users", toAdmin, h.expect(h.do("GET", tp+"/users", adminKey, nil), 200, "")},
	} {
		if !strings.Contains(c.r.Raw, c.want) {
			t.Errorf("%s: no %s in %s", c.what, c.want, c.r.Raw)
		}
	}
}
