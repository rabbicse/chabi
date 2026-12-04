package httpapi_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
)

func TestCursorPagingOverREST(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("pages")
	base := "/api/v1/tenants/" + tid + "/users"
	for i := 0; i < 5; i++ {
		h.expect(h.do("POST", base, adminKey, M{"email": fmt.Sprintf("p%d@example.com", i), "password": "correct horse battery"}), 201, "")
	}
	all := h.expect(h.do("GET", base+"?limit=100", adminKey, nil), 200, "")
	var want []struct{ ID string }
	json.Unmarshal(all.Body.Data, &want)
	if all.Body.Meta.Pagination.NextCursor != "" || len(all.Raw) == 0 {
		t.Fatalf("a single page has a next cursor: %s", all.Raw)
	}

	var got []string
	path := base + "?limit=2"
	for i := 0; ; i++ {
		if i > 10 {
			t.Fatal("paging never ended")
		}
		r := h.expect(h.do("GET", path, adminKey, nil), 200, "")
		var page []struct{ ID string }
		json.Unmarshal(r.Body.Data, &page)
		for _, u := range page {
			got = append(got, u.ID)
		}
		pg := r.Body.Meta.Pagination
		if pg.Total != len(want) || pg.Limit != 2 || pg.Offset != 0 {
			t.Fatalf("pagination %+v", pg)
		}
		if pg.NextCursor == "" {
			break
		}
		path = base + "?limit=2&cursor=" + url.QueryEscape(pg.NextCursor)
	}
	if len(got) != len(want) {
		t.Fatalf("walked %d of %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i].ID {
			t.Fatalf("item %d out of order", i)
		}
	}

	first := h.expect(h.do("GET", base+"?limit=1", adminKey, nil), 200, "").Body.Meta.Pagination.NextCursor
	cur := url.QueryEscape(first)
	h.expect(h.do("GET", base+"?cursor=", adminKey, nil), 400, "validation_failed")
	h.expect(h.do("GET", base+"?offset=1&cursor="+cur, adminKey, nil), 400, "validation_failed")
	h.expect(h.do("GET", base+"?status=active&cursor="+cur, adminKey, nil), 400, "validation_failed")
	h.expect(h.do("GET", "/api/v1/tenants/"+tid+"/roles?cursor="+cur, adminKey, nil), 400, "validation_failed")
	h.expect(h.do("GET", base+"?cursor=not-a-cursor", adminKey, nil), 400, "validation_failed")
}
