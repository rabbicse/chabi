package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// PostgreSQL and SQLite share one set of migrations. MySQL has its own.
//
//go:embed migrations/*.sql migrations_mysql/*.sql
var migrationFiles embed.FS

// advisoryLockID serialises migrations across instances on PostgreSQL.
const advisoryLockID = 7239471001

// Migrate applies every pending migration in order and returns the versions
// it applied. Migrations are forward-only: take a backup before upgrading.
//
// On PostgreSQL and SQLite the whole run is one transaction, so a failure
// leaves the schema exactly as it was. MySQL cannot do this; see migrateMySQL.
//
// On PostgreSQL concurrent instances are serialised with a transaction-level
// advisory lock. A session-level lock would not survive a connection pooler
// such as PgBouncer in transaction mode, where consecutive statements may run
// on different server connections; a transaction-level one does.
func (s *Store) Migrate(ctx context.Context) ([]string, error) {
	if s.mysql {
		return s.migrateMySQL(ctx)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if s.postgres {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(advisoryLockID)); err != nil {
			return nil, fmt.Errorf("acquire migration lock: %w", err)
		}
	}
	applied, err := s.applyMigrations(ctx, tx, "migrations", "TEXT")
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return applied, nil
}

// migrateMySQL applies migrations on one connection, which holds a named lock
// so that only one instance migrates a database at a time. MySQL commits every
// schema change on its own, so a failed run keeps the statements that worked.
// A version is recorded only once its whole file has run, and the next run
// starts that file again, so every statement in it must be safe to repeat.
func (s *Store) migrateMySQL(ctx context.Context) (applied []string, err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Lock names cover the whole server, so include the database. Hashing
	// keeps the name within MySQL's 64 characters.
	var name sql.NullString
	if err := conn.QueryRowContext(ctx, "SELECT CONCAT('chabi-migrate:', MD5(DATABASE()))").Scan(&name); err != nil {
		return nil, err
	}
	if !name.Valid {
		return nil, errors.New("the MySQL DSN must name a database")
	}
	var locked sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 60)", name.String).Scan(&locked); err != nil {
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}
	if locked.Int64 != 1 {
		return nil, errors.New("acquire migration lock: another instance has held it for 60 seconds")
	}
	defer func() {
		// ctx may have ended. If the lock cannot be released, drop the
		// connection, which releases it, instead of reusing it.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(rctx, "DO RELEASE_LOCK(?)", name.String); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	return s.applyMigrations(ctx, conn, "migrations_mysql", "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin")
}

// sqlRunner is the part of *sql.Tx and *sql.Conn that migrations use.
type sqlRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// applyMigrations runs the pending files in dir. versionType is the column
// type of schema_migrations.version.
func (s *Store) applyMigrations(ctx context.Context, tx sqlRunner, dir, versionType string) ([]string, error) {
	if _, err := tx.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (version `+versionType+` PRIMARY KEY, applied_at BIGINT NOT NULL)`); err != nil {
		return nil, err
	}

	done := map[string]bool{}
	rows, err := tx.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return nil, err
		}
		done[v] = true
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	entries, err := migrationFiles.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		if done[version] {
			continue
		}
		body, err := migrationFiles.ReadFile(dir + "/" + name)
		if err != nil {
			return nil, err
		}
		// Migration files contain plain DDL with no semicolons inside statements.
		for _, stmt := range strings.Split(stripSQLComments(string(body)), ";") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !s.alreadyApplied(err) {
				return nil, fmt.Errorf("migration %s: %w", version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`),
			version, time.Now().UnixMilli()); err != nil {
			return nil, fmt.Errorf("migration %s: %w", version, err)
		}
		applied = append(applied, version)
	}
	return applied, nil
}

// alreadyApplied reports whether err means that an earlier run, which stopped
// partway, already added this column or index. Only MySQL can keep part of a
// migration, and it has no IF NOT EXISTS for either. Each statement in its
// migrations must make only one change: if it made two, the second would be
// skipped whenever the first already existed.
func (s *Store) alreadyApplied(err error) bool {
	if !s.mysql {
		return false
	}
	switch mysqlErrorNumber(err.Error()) {
	case "1060", "1061": // duplicate column name, duplicate key name
		return true
	}
	return false
}

func stripSQLComments(body string) string {
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}
