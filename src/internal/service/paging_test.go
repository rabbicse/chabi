package service_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

func TestCursorPagingWalksTheWholeList(t *testing.T) {
	w := newWorld(t, nil)
	for i := 0; i < 5; i++ {
		_, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr(fmt.Sprintf("c%d@example.com", i)), Password: ptr("correct horse battery")}, meta)
		must(t, err)
	}
	all, info, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 100})
	must(t, err)
	if info.NextCursor != "" || info.Total != len(all) {
		t.Fatalf("one full page: %+v", info)
	}
	var seen []string
	req := service.PageRequest{Limit: 2}
	for pages := 0; ; pages++ {
		if pages > 10 {
			t.Fatal("paging never ended")
		}
		page, info, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, req)
		must(t, err)
		if info.Total != len(all) {
			t.Fatalf("total %d, want %d", info.Total, len(all))
		}
		for _, u := range page {
			seen = append(seen, u.ID)
		}
		if info.NextCursor == "" {
			break
		}
		if len(page) != 2 {
			t.Fatalf("a page with a next cursor holds %d items", len(page))
		}
		req.Cursor = info.NextCursor
	}
	if len(seen) != len(all) {
		t.Fatalf("walked %d of %d", len(seen), len(all))
	}
	for i := range all {
		if seen[i] != all[i].ID {
			t.Fatalf("item %d differs from offset order", i)
		}
	}
	// An exactly full last page has no next cursor.
	_, info, _ = w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: len(all)})
	if info.NextCursor != "" {
		t.Fatal("next cursor past the end")
	}
}

func TestCursorIsBoundToItsList(t *testing.T) {
	w := newWorld(t, nil)
	other, _, _ := w.newTenant("other")
	for i := 0; i < 3; i++ {
		_, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr(fmt.Sprintf("b%d@example.com", i)), Password: ptr("correct horse battery")}, meta)
		must(t, err)
	}
	_, info, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 1})
	must(t, err)
	cur := info.NextCursor
	if cur == "" {
		t.Fatal("no next cursor")
	}
	for name, try := range map[string]func() error{
		"other tenant": func() error {
			_, _, err := w.Svc.ListUsers(ctx, other.ID, store.UserFilter{}, service.PageRequest{Limit: 1, Cursor: cur})
			return err
		},
		"other filter": func() error {
			_, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{Status: domain.StatusActive}, service.PageRequest{Limit: 1, Cursor: cur})
			return err
		},
		"other list": func() error {
			_, _, err := w.Svc.ListApplications(ctx, w.tenant.ID, service.PageRequest{Limit: 1, Cursor: cur})
			return err
		},
		"not base64": func() error {
			_, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 1, Cursor: "!!!"})
			return err
		},
		"garbage": func() error {
			_, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 1, Cursor: base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`))})
			return err
		},
		"too long": func() error {
			_, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 1, Cursor: strings.Repeat("A", 600)})
			return err
		},
		"with offset": func() error {
			_, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 1, Offset: 1, Cursor: cur})
			return err
		},
	} {
		var de *domain.Error
		if err := try(); !errors.As(err, &de) || de.Kind != domain.KindInvalid || de.Details["cursor"] == "" {
			t.Fatalf("%s: got %v, want validation_failed", name, err)
		}
	}
}
