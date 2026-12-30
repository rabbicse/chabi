package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// querySpy is a database/sql driver in front of another one. It notes every
// query, with its arguments written into it, so that a test can ask the database
// how it runs exactly what the store sent.
type querySpy struct {
	base driver.Driver
	dsn  string

	mu      sync.Mutex
	queries []string
}

// spyOn opens a second pool on the database that db is connected to.
func spyOn(t *testing.T, db *sql.DB, dsn string) (*sql.DB, *querySpy) {
	t.Helper()
	spy := &querySpy{base: db.Driver(), dsn: dsn}
	spied := sql.OpenDB(spy)
	t.Cleanup(func() { spied.Close() })
	return spied, spy
}

func (s *querySpy) Connect(context.Context) (driver.Conn, error) {
	c, err := s.base.Open(s.dsn)
	return &spyConn{c, s}, err
}

func (s *querySpy) Driver() driver.Driver { return s.base }

func (s *querySpy) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	taken := s.queries
	s.queries = nil
	return taken
}

// spyConn passes on what the store's claims need of a connection.
type spyConn struct {
	driver.Conn
	spy *querySpy
}

func (c *spyConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	text := query
	for _, a := range args {
		value := fmt.Sprint(a.Value)
		if s, ok := a.Value.(string); ok {
			value = "'" + s + "'" // the tests use no quotes
		}
		text = strings.Replace(text, "?", value, 1)
	}
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != driver.ErrSkip { // otherwise database/sql prepares the statement
		c.spy.note(text)
		return rows, err
	}
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	rows, err = stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
	if err != nil {
		stmt.Close()
		return nil, err
	}
	c.spy.note(text)
	return &spyRows{rows, stmt}, nil
}

func (s *querySpy) note(query string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, query)
}

type spyRows struct {
	driver.Rows
	stmt driver.Stmt
}

func (r *spyRows) Close() error {
	err := r.Rows.Close()
	r.stmt.Close()
	return err
}
