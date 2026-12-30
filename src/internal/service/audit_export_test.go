package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// settle is how long the export holds an event back.
const settle = 10 * time.Second

func eventIDs(list []*domain.AuditEvent) []string {
	ids := make([]string, len(list))
	for i, e := range list {
		ids[i] = e.ID
	}
	return ids
}

func (w *world) export(f store.AuditFilter, cursor string, limit int) *service.AuditExport {
	w.t.Helper()
	x, err := w.Svc.ExportAuditEvents(ctx, w.tenant.ID, f, cursor, limit)
	must(w.t, err)
	return x
}

func TestAuditExportWalksForward(t *testing.T) {
	w := newWorld(t, nil)
	w.register("ada@example.com")
	w.Clock.Advance(time.Second)
	w.login("ada@example.com")
	w.login("ada@example.com") // ties with the login before it
	w.Clock.Advance(time.Second)
	w.register("bob@example.com")
	w.newTenant("other")
	w.Clock.Advance(time.Minute)

	listed, _, err := w.Svc.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, service.PageRequest{})
	must(t, err)
	want := eventIDs(listed)
	slices.Reverse(want)

	var got []string
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > len(want) {
			t.Fatal("the export never ended")
		}
		x := w.export(store.AuditFilter{}, cursor, 2)
		got = append(got, eventIDs(x.Events)...)
		if len(x.Events) > 0 && x.NextCursor == cursor {
			t.Fatal("the cursor did not move")
		}
		cursor = x.NextCursor
		if len(x.Events) < 2 {
			break
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("exported %v, want the reverse of the list %v", got, want)
	}

	if x := w.export(store.AuditFilter{}, cursor, 2); len(x.Events) != 0 || x.NextCursor != cursor {
		t.Fatalf("at the end: %d events, cursor changed: %v", len(x.Events), x.NextCursor != cursor)
	}

	// The same cursor picks up what happens later, and only that.
	w.login("ada@example.com")
	w.Clock.Advance(time.Minute)
	listed, _, err = w.Svc.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, service.PageRequest{})
	must(t, err)
	newer := eventIDs(listed[:len(listed)-len(want)])
	slices.Reverse(newer)
	if len(newer) == 0 {
		t.Fatal("the login made no event")
	}
	if got := eventIDs(w.export(store.AuditFilter{}, cursor, 0).Events); !slices.Equal(got, newer) {
		t.Fatalf("resumed export %v, want %v", got, newer)
	}

	// Without a position there is no cursor to give.
	if x := w.export(store.AuditFilter{Type: "no.such.event"}, "", 0); len(x.Events) != 0 || x.NextCursor != "" {
		t.Fatalf("nothing matched: %d events, cursor %q", len(x.Events), x.NextCursor)
	}
}

func TestAuditExportHoldsBackTheNewestEvents(t *testing.T) {
	w := newWorld(t, nil)
	w.Clock.Advance(time.Minute)
	w.register("ada@example.com")
	registered := store.AuditFilter{Type: "user.registered"}
	future := registered
	future.Until = w.Clock.Now().Add(time.Hour)

	check := func(when string, want int) {
		t.Helper()
		for name, f := range map[string]store.AuditFilter{"open": registered, "until in the future": future} {
			if n := len(w.export(f, "", 0).Events); n != want {
				t.Fatalf("%s, %s: %d events, want %d", when, name, n, want)
			}
		}
	}
	check("at once", 0)
	w.Clock.Advance(settle)
	check("after the settle window", 0)
	w.Clock.Advance(time.Millisecond)
	check("a millisecond later", 1)
}

func TestAuditExportFilters(t *testing.T) {
	w := newWorld(t, nil)
	w.Clock.Advance(time.Minute)
	ada := w.register("ada@example.com")
	w.register("bob@example.com")
	w.Clock.Advance(time.Minute)
	first := w.Clock.Now()
	w.login("ada@example.com")
	w.Clock.Advance(time.Minute)
	second := w.Clock.Now()
	w.login("ada@example.com")
	w.login("bob@example.com")
	w.Clock.Advance(time.Minute)

	const login = "user.login.succeeded"
	all := len(w.export(store.AuditFilter{}, "", 0).Events)
	for name, tc := range map[string]struct {
		f    store.AuditFilter
		want int
	}{
		"type":            {store.AuditFilter{Type: login}, 3},
		"type and actor":  {store.AuditFilter{Type: login, ActorID: ada.ID}, 2},
		"from inclusive":  {store.AuditFilter{Type: login, From: second}, 2},
		"until exclusive": {store.AuditFilter{Type: login, Until: second}, 1},
		"window":          {store.AuditFilter{Type: login, From: first, Until: second}, 1},
	} {
		x := w.export(tc.f, "", 0)
		if len(x.Events) != tc.want || tc.want >= all {
			t.Fatalf("%s: %d events of %d, want %d", name, len(x.Events), all, tc.want)
		}
		for _, e := range x.Events {
			if e.Type != login || (tc.f.ActorID != "" && e.ActorID != tc.f.ActorID) {
				t.Fatalf("%s: unexpected event %+v", name, e)
			}
		}
	}

	byActor := w.export(store.AuditFilter{ActorID: ada.ID}, "", 0).Events
	if len(byActor) == 0 || len(byActor) >= all {
		t.Fatalf("actor filter: %d events of %d", len(byActor), all)
	}
	for _, e := range byActor {
		if e.ActorID != ada.ID {
			t.Fatalf("actor filter returned %+v", e)
		}
	}

	for name, until := range map[string]time.Time{"equal": second, "before": first} {
		_, err := w.Svc.ExportAuditEvents(ctx, w.tenant.ID, store.AuditFilter{From: second, Until: until}, "", 0)
		if err == nil {
			t.Fatalf("%s: a window that ends before it starts was accepted", name)
		}
		wantField(t, err, "to")
	}
}

// milliStore treats the time bounds of an export as the databases do: they
// keep whole milliseconds and drop the rest of a bound.
type milliStore struct{ store.Store }

func (s milliStore) ExportAuditEvents(c context.Context, tenantID string, f store.AuditFilter, after *store.Cursor, limit int) ([]*domain.AuditEvent, error) {
	f.From, f.Until = f.From.Truncate(time.Millisecond), f.Until.Truncate(time.Millisecond)
	return s.Store.ExportAuditEvents(c, tenantID, f, after, limit)
}

// A bound between two milliseconds means the same on every store.
func TestAuditExportRoundsBoundsUpToMilliseconds(t *testing.T) {
	for name, st := range map[string]store.Store{"exact": memory.New(), "milliseconds": milliStore{memory.New()}} {
		t.Run(name, func(t *testing.T) {
			env := testutil.NewEnv(t, st, nil)
			at := env.Clock.Now()
			must(t, st.AppendAuditEvent(ctx, &domain.AuditEvent{ID: "e1", TenantID: "t1", Type: "x", CreatedAt: at}))
			env.Clock.Advance(time.Minute)
			for _, tc := range []struct {
				name string
				f    store.AuditFilter
				want int
			}{
				{"from at the event", store.AuditFilter{From: at}, 1},
				{"from just after the event", store.AuditFilter{From: at.Add(time.Nanosecond)}, 0},
				{"from just before the event", store.AuditFilter{From: at.Add(-time.Nanosecond)}, 1},
				{"until at the event", store.AuditFilter{Until: at}, 0},
				{"until just after the event", store.AuditFilter{Until: at.Add(time.Nanosecond)}, 1},
				{"until just before the event", store.AuditFilter{Until: at.Add(-time.Nanosecond)}, 0},
				{"both within the event's millisecond", store.AuditFilter{From: at.Add(200 * time.Microsecond), Until: at.Add(700 * time.Microsecond)}, 0},
			} {
				x, err := env.Svc.ExportAuditEvents(ctx, "t1", tc.f, "", 0)
				must(t, err)
				if len(x.Events) != tc.want {
					t.Errorf("%s: %d events, want %d", tc.name, len(x.Events), tc.want)
				}
			}
		})
	}
}

func TestExportCursorIsBoundToItsList(t *testing.T) {
	w := newWorld(t, nil)
	other, _, _ := w.newTenant("other")
	w.register("ada@example.com")
	w.login("ada@example.com")
	w.login("ada@example.com")
	w.Clock.Advance(time.Minute)

	const login = "user.login.succeeded"
	open := w.export(store.AuditFilter{}, "", 1).NextCursor
	typed := w.export(store.AuditFilter{Type: login}, "", 1).NextCursor
	_, info, err := w.Svc.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, service.PageRequest{Limit: 1})
	must(t, err)
	if open == "" || typed == "" || info.NextCursor == "" {
		t.Fatal("a cursor is missing")
	}

	for name, tc := range map[string]struct {
		tenantID string
		f        store.AuditFilter
		cursor   string
	}{
		"another tenant":        {other.ID, store.AuditFilter{}, open},
		"without the type":      {w.tenant.ID, store.AuditFilter{}, typed},
		"with another type":     {w.tenant.ID, store.AuditFilter{Type: "user.registered"}, typed},
		"with an actor":         {w.tenant.ID, store.AuditFilter{ActorID: "someone"}, open},
		"a cursor of the list":  {w.tenant.ID, store.AuditFilter{}, info.NextCursor},
		"not a cursor":          {w.tenant.ID, store.AuditFilter{}, "garbage"},
		"longer than a cursor":  {w.tenant.ID, store.AuditFilter{}, strings.Repeat("A", 600)},
		"another tenant, typed": {other.ID, store.AuditFilter{Type: login}, typed},
	} {
		if _, err := w.Svc.ExportAuditEvents(ctx, tc.tenantID, tc.f, tc.cursor, 1); err == nil {
			t.Fatalf("%s: the cursor was accepted", name)
		} else {
			wantField(t, err, "cursor")
		}
	}
	_, _, err = w.Svc.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, service.PageRequest{Limit: 1, Cursor: open})
	wantField(t, err, "cursor")

	// The window is not part of the cursor: a consumer may move it.
	x := w.export(store.AuditFilter{Type: login, From: w.Clock.Now().Add(-time.Hour)}, typed, 1)
	if len(x.Events) != 1 || x.NextCursor == typed {
		t.Fatalf("with a changed from: %d events", len(x.Events))
	}
}

func TestAuditExportLimits(t *testing.T) {
	w := newWorld(t, nil)
	for i := range 501 {
		must(t, w.Store.AppendAuditEvent(ctx, &domain.AuditEvent{ID: fmt.Sprintf("bulk-%04d", i), TenantID: w.tenant.ID,
			Type: "bulk", CreatedAt: w.Clock.Now()}))
	}
	w.Clock.Advance(time.Minute)
	bulk := store.AuditFilter{Type: "bulk"}
	if n := len(w.export(bulk, "", 0).Events); n != 500 {
		t.Fatalf("default page holds %d events, want 500", n)
	}
	if n := len(w.export(bulk, "", 1000).Events); n != 501 {
		t.Fatalf("a page of 1000 holds %d events, want 501", n)
	}
	for _, limit := range []int{1001, -1} {
		_, err := w.Svc.ExportAuditEvents(ctx, w.tenant.ID, bulk, "", limit)
		if err == nil {
			t.Fatalf("limit %d was accepted", limit)
		}
		wantField(t, err, "limit")
	}
}

func TestAuditLineFormat(t *testing.T) {
	at := time.Date(2030, 1, 1, 14, 0, 0, 0, time.FixedZone("", 2*60*60))
	e := &domain.AuditEvent{ID: "e1", TenantID: "t1", Type: "user.login.failed", ActorType: "user", ActorID: "u1",
		IP: "203.0.113.7", UserAgent: "test", RequestID: "r1", CreatedAt: at}
	line := func() string {
		t.Helper()
		raw, err := json.Marshal(service.NewAuditLine(e))
		must(t, err)
		return string(raw)
	}
	want := `{"id":"e1","type":"user.login.failed","created_at":"2030-01-01T12:00:00.000Z","tenant_id":"t1",` +
		`"actor_type":"user","actor_id":"u1","target_id":"","ip":"203.0.113.7","user_agent":"test","request_id":"r1","metadata":{}}`
	if got := line(); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}

	e.Metadata = map[string]string{"b": "2", "a": "1", "c": "3"}
	if got := line(); !strings.HasSuffix(got, `"metadata":{"a":"1","b":"2","c":"3"}}`) {
		t.Fatalf("metadata keys are not sorted: %s", got)
	}

	e.UserAgent, e.Metadata = "one\ntwo\r\n", map[string]string{"k\n": "v\nw"}
	if got := line(); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("a raw line break in %q", got)
	}

	lines := (&service.AuditExport{Events: []*domain.AuditEvent{e, {ID: "e2"}}}).Lines()
	if len(lines) != 2 || lines[0].ID != "e1" || lines[1].ID != "e2" || lines[1].Metadata == nil {
		t.Fatalf("unexpected lines %+v", lines)
	}
}

// permissionsSet sets a role's permissions and returns what the audit event
// says about them.
func (w *world) permissionsSet(roleID string, names []string) map[string]string {
	w.t.Helper()
	w.Clock.Advance(time.Second)
	_, err := w.Svc.SetRolePermissions(ctx, w.tenant.ID, roleID, names, service.Meta{})
	must(w.t, err)
	events, _, err := w.Svc.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "role.permissions_set"}, service.PageRequest{Limit: 1})
	must(w.t, err)
	return events[0].Metadata
}

// A request can repeat a name until its body is full, and name every
// permission of the tenant. The event it leaves stays small.
func TestRolePermissionsEventIsBounded(t *testing.T) {
	w := newWorld(t, nil)
	var names []string
	for i := range 60 {
		name := fmt.Sprintf("p%02d:%s", i, strings.Repeat("x", 96)) // 100 bytes, the longest allowed
		_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, name, "", service.Meta{})
		must(t, err)
		names = append(names, name)
	}
	role, err := w.Svc.CreateRole(ctx, w.tenant.ID, "big", "", nil, service.Meta{})
	must(t, err)

	if md := w.permissionsSet(role.ID, []string{names[1], names[0], names[1]}); md["permissions"] != names[1]+" "+names[0] || md["permission_count"] != "2" {
		t.Fatalf("two names, one repeated: %v", md)
	}
	if md := w.permissionsSet(role.ID, slices.Repeat(names[:1], 10_000)); md["permissions"] != names[0] || md["permission_count"] != "1" {
		t.Fatalf("one name repeated: %d bytes, count %q", len(md["permissions"]), md["permission_count"])
	}
	// 40 names and the spaces between them are 4039 bytes; one more is over 4096.
	if md := w.permissionsSet(role.ID, names); md["permissions"] != strings.Join(names[:40], " ") || md["permission_count"] != "60" {
		t.Fatalf("60 long names: %d bytes, count %q", len(md["permissions"]), md["permission_count"])
	}
	if md := w.permissionsSet(role.ID, nil); md["permissions"] != "" || md["permission_count"] != "0" {
		t.Fatalf("no names: %v", md)
	}
}
