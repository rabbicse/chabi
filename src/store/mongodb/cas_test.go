package mongostore

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// TestMongoCASMissIsStale: when a conditional update matches nothing, the
// record has changed, even if a read made afterwards still shows the expected
// updated_at, as a majority read can while a concurrent winner is not yet
// majority-committed. The test makes that read happen deterministically:
// just before the update is sent, another client moves updated_at on, so the
// update matches nothing; just before the next read, it puts the expected
// value back. The update was never applied, so it must not report success.
func TestMongoCASMissIsStale(t *testing.T) {
	var (
		other *mongo.Collection
		phase atomic.Int32
	)
	const id = "t1"
	expect, moved := now, now.Add(time.Second)
	setUpdatedAt := func(at time.Time) {
		if _, err := other.UpdateOne(context.Background(), bson.D{eq("_id", id)},
			bson.D{eq("$set", bson.D{eq("updated_at", at)})}); err != nil {
			t.Errorf("other client: %v", err)
		}
	}
	st := newStore(t, func(command, collection string, _ bson.Raw) {
		if collection != "tenants" {
			return
		}
		switch {
		case command == "update" && phase.CompareAndSwap(1, 2):
			setUpdatedAt(moved)
		case command == "find" && phase.CompareAndSwap(2, 3):
			setUpdatedAt(expect)
		}
	})
	opts, _, err := clientOptions(os.Getenv("CHABI_TEST_MONGODB_DSN"), 2)
	must(t, err)
	client, err := mongo.Connect(opts)
	must(t, err)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	other = client.Database(st.tenants.Database().Name()).Collection("tenants")

	ctx := t.Context()
	tn := &domain.Tenant{ID: id, Slug: "acme", Name: "Acme", Status: domain.StatusActive, CreatedAt: now, UpdatedAt: expect}
	must(t, st.CreateTenant(ctx, tn))
	phase.Store(1)
	changed := *tn
	changed.Name, changed.UpdatedAt = "Changed", now.Add(2*time.Second)
	err = st.UpdateTenant(ctx, &changed, expect)
	if phase.Load() != 3 {
		t.Fatalf("the test did not run as planned (phase %d)", phase.Load())
	}
	if !errors.Is(err, store.ErrStale) {
		t.Fatalf("a conditional update that matched nothing returned %v, want store.ErrStale", err)
	}
	got, err := st.GetTenant(ctx, id)
	must(t, err)
	if got.Name != "Acme" {
		t.Fatalf("the update was applied: %+v", got)
	}

	// A record that is missing is still not_found.
	missing := changed
	missing.ID = "nope"
	if err := st.UpdateTenant(ctx, &missing, expect); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("a conditional update of a missing record returned %v, want not_found", err)
	}
}
