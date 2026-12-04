package graphqlapi_test

import (
	"fmt"
	"testing"
)

func TestCursorPaging(t *testing.T) {
	h := newHarness(t, nil)
	tid := ""
	for i := 0; i < 3; i++ {
		tid, _ = h.tenant(fmt.Sprintf("page-%d", i))
	}
	all := h.ok(h.gql(adminKey, `{ tenants(limit: 100) { items { id } total nextCursor } }`, nil))
	if all.at("tenants.nextCursor") != nil {
		t.Fatalf("one full page has a next cursor: %s", all.Raw)
	}
	total := all.num("tenants.total")
	q := `query($c: String) { tenants(limit: 1, cursor: $c) { items { id } total nextCursor } }`
	var c any
	for i := 0; i < total; i++ {
		r := h.ok(h.gql(adminKey, q, M{"c": c}))
		if got, want := r.str("tenants.items.0.id"), all.str(fmt.Sprintf("tenants.items.%d.id", i)); got != want {
			t.Fatalf("page %d: %s, want %s", i, got, want)
		}
		if r.num("tenants.total") != total {
			t.Fatalf("total changed: %s", r.Raw)
		}
		c = r.at("tenants.nextCursor")
		if (c == nil) != (i == total-1) {
			t.Fatalf("page %d next cursor %v", i, c)
		}
	}

	first := h.ok(h.gql(adminKey, q, M{"c": nil})).str("tenants.nextCursor")
	h.fails(h.gql(adminKey, q, M{"c": ""}), "validation_failed")
	h.fails(h.gql(adminKey, `query($c: String) { tenants(offset: 1, cursor: $c) { total } }`, M{"c": first}), "validation_failed")
	h.fails(h.gql(adminKey, `query($t: ID!, $c: String) { users(tenantId: $t, cursor: $c) { total } }`, M{"t": tid, "c": first}), "validation_failed")
}
