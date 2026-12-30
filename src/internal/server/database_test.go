package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// fakeDatabase stands in for a database that an extension provides.
type fakeDatabase struct {
	*memory.Store
	calls     []string
	failCheck bool
	closed    bool
}

func (f *fakeDatabase) Migrate(context.Context) ([]string, error) {
	f.calls = append(f.calls, "migrate")
	return []string{"users.x"}, nil
}

func (f *fakeDatabase) CheckSchema(context.Context) error {
	f.calls = append(f.calls, "check")
	if f.failCheck {
		return errors.New("run chabi migrate")
	}
	return nil
}

func (f *fakeDatabase) Close() error { f.closed = true; return nil }

func TestDatabaseFromAnExtension(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	open := func(db *fakeDatabase) Extension {
		return Extension{Name: "mongodb", Database: func(context.Context, *config.Config) (Database, error) { return db, nil }}
	}
	other := Extension{Name: "otherdb", Database: func(context.Context, *config.Config) (Database, error) {
		t.Error("opened a database that was not chosen")
		return nil, errors.New("wrong database")
	}}
	for _, c := range []struct {
		name               string
		auto, force, stale bool
		want               string
		ok                 bool
	}{
		{"serve, migrating at startup", true, false, false, "migrate", true},
		{"migrate command", false, true, false, "migrate", true},
		{"serve without migrating", false, false, false, "check", true},
		{"serve without migrating, schema out of date", false, false, true, "check", false},
	} {
		db := &fakeDatabase{Store: memory.New(), failCheck: c.stale}
		cfg := &config.Config{DBDriver: "mongodb", AutoMigrate: c.auto}
		_, err := openStore(t.Context(), cfg, log, c.force, []Extension{other, open(db)})
		if (err == nil) != c.ok || strings.Join(db.calls, ",") != c.want || db.closed == c.ok {
			t.Errorf("%s: calls %v, closed=%v, err=%v", c.name, db.calls, db.closed, err)
		}
	}
	_, err := openStore(t.Context(), &config.Config{DBDriver: "mongodb"}, log, false, []Extension{other})
	if err == nil || !strings.Contains(err.Error(), "without") {
		t.Errorf("a binary without MongoDB support: got %v", err)
	}
}

// loggingDatabase is a fakeDatabase that takes a logger.
type loggingDatabase struct {
	*fakeDatabase
	log *slog.Logger
}

func (d *loggingDatabase) SetLogger(log *slog.Logger) {
	d.calls = append(d.calls, "logger")
	d.log = log
}

// TestDatabaseGetsTheLogger: a database that takes a logger gets the server's,
// once and before anything else is called. One that does not still opens, which
// TestDatabaseFromAnExtension also relies on.
func TestDatabaseGetsTheLogger(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	with := &loggingDatabase{fakeDatabase: &fakeDatabase{Store: memory.New()}}
	without := &fakeDatabase{Store: memory.New()}
	for want, db := range map[string]Database{"logger,migrate": with, "migrate": without} {
		ext := Extension{Name: "mongodb", Database: func(context.Context, *config.Config) (Database, error) { return db, nil }}
		st, err := openStore(t.Context(), &config.Config{DBDriver: "mongodb", AutoMigrate: true}, log, false, []Extension{ext})
		if err != nil {
			t.Fatalf("want calls %s: %v", want, err)
		}
		if st != db {
			t.Errorf("want calls %s: another store was opened", want)
		}
	}
	if got := strings.Join(with.calls, ","); got != "logger,migrate" || with.log != log {
		t.Errorf("calls %s, the server's logger: %v", got, with.log == log)
	}
	if got := strings.Join(without.calls, ","); got != "migrate" {
		t.Errorf("a database without SetLogger: calls %s", got)
	}
}
