package graphqlapi_test

import (
	"fmt"
	"maps"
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

func TestGroupPaging(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	var groups []string
	for i := range 3 {
		groups = append(groups, h.group(tid, fmt.Sprintf("g%d", i)))
	}
	for i := range 3 {
		uid, _, _ := h.user(client, fmt.Sprintf("u%d@example.com", i))
		for _, g := range groups[:2] {
			h.ok(h.gql(adminKey, addGroupMember, M{"t": tid, "g": g, "u": uid}))
		}
	}
	for field, query := range map[string]string{"groups": listGroups, "groupMembers": groupMembers} {
		t.Run(field, func(t *testing.T) {
			page := func(kv M) result {
				v := M{"t": tid}
				if field == "groupMembers" {
					v["g"] = groups[0]
				}
				maps.Copy(v, kv)
				return h.gql(adminKey, query, v)
			}
			all := h.ok(page(nil))
			if all.size(field+".items") != 3 || all.num(field+".total") != 3 || all.at(field+".nextCursor") != nil {
				t.Fatalf("all: %s", all.Raw)
			}
			var cursor any
			for i := range 3 {
				want := all.str(fmt.Sprintf("%s.items.%d.id", field, i))
				byCursor, byOffset := h.ok(page(M{"limit": 1, "cursor": cursor})), h.ok(page(M{"limit": 1, "offset": i}))
				for _, r := range []result{byCursor, byOffset} {
					if r.size(field+".items") != 1 || r.str(field+".items.0.id") != want || r.num(field+".total") != 3 || r.num(field+".limit") != 1 {
						t.Fatalf("page %d: %s, want %s", i, r.Raw, want)
					}
				}
				if byOffset.num(field+".offset") != i {
					t.Fatalf("offset: %s", byOffset.Raw)
				}
				cursor = byCursor.at(field + ".nextCursor")
				if (cursor == nil) != (i == 2) {
					t.Fatalf("page %d next cursor %v", i, cursor)
				}
			}
			first := h.ok(page(M{"limit": 1})).str(field + ".nextCursor")
			for _, bad := range []M{{"cursor": ""}, {"cursor": "garbage"}, {"limit": 101}, {"offset": -1}, {"offset": 1, "cursor": first}} {
				h.fails(page(bad), "validation_failed")
			}
			if field == "groupMembers" {
				// A cursor belongs to its group, and to its list.
				h.fails(page(M{"cursor": first, "g": groups[1]}), "validation_failed")
				h.fails(h.gql(adminKey, `query($t: ID!, $c: String) { users(tenantId: $t, cursor: $c) { total } }`, M{"t": tid, "c": first}), "validation_failed")
			}
		})
	}
}
