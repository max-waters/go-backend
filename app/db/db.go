package db

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	_ "embed"

	_ "github.com/mattn/go-sqlite3"
)

type Tx interface {
	Commit() error
	Rollback() error
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type DbContext struct {
	Tx Tx
}

type DbConfig struct {
	DatabaseFile string `yaml:"database_file"`
}

type TxBeginFunc func() (Tx, error)

type SQLiteDb struct {
	Config  *DbConfig
	db      *sql.DB
	TxBegin TxBeginFunc
}

func NewSQLiteDb(config *DbConfig) (*SQLiteDb, error) {
	db, err := sql.Open("sqlite3", config.DatabaseFile)
	if err != nil {
		return nil, fmt.Errorf("error initialising database connection: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys = 1"); err != nil {
		slog.Error("Error enabling foreign keys", "err", err)
		return nil, fmt.Errorf("error enabling foreign keys: %w", err)
	}

	dbConn := &SQLiteDb{
		Config: config,
		db:     db,
	}

	dbConn.TxBegin = func() (Tx, error) { return db.Begin() }

	return dbConn, nil
}

func (c *SQLiteDb) NewDbContext() (*DbContext, error) {
	tx, err := c.TxBegin()
	if err != nil {
		return nil, fmt.Errorf("beginning transaction: %w", err)
	}
	dbCtx := &DbContext{
		Tx: tx,
	}

	return dbCtx, nil
}

func (c *SQLiteDb) Close() error {
	if err := c.db.Close(); err != nil {
		return fmt.Errorf("closing database connection: %w", err)
	}
	return nil
}
