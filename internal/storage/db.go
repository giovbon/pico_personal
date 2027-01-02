package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// DB wraps the SQLite connection and the PicoPersonal schema lifecycle.
type DB struct {
	sql *sql.DB
	path string
}

// Status describes the schema state without modifying the database.
type Status struct {
	Initialized       bool
	CurrentVersion    int
	AppliedMigrations int
}

// Open creates or opens a SQLite database and applies connection-level pragmas.
// Migrations are intentionally explicit so callers can control startup behavior.
func Open(ctx context.Context, path string) (*DB, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}

	dsn := path
	databasePath := ""
	inMemory := path == ":memory:"
	if !inMemory {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve database path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
		dsn = (&url.URL{Scheme: "file", Path: filepath.ToSlash(absolute)}).String()
		databasePath = absolute
	}

	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}

	// A single connection keeps connection-level PRAGMAs deterministic. Writes
	// are short and serialized; WAL still permits independent readers later
	// when the connection-pool strategy is expanded.
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	conn.SetConnMaxLifetime(0)

	db := &DB{sql: conn, path: databasePath}
	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("connect to SQLite database: %w", err)
	}

	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA temp_store = MEMORY",
		"PRAGMA recursive_triggers = ON",
	}
	if !inMemory {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL")
	}

	for _, pragma := range pragmas {
		if _, err := conn.ExecContext(ctx, pragma); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("configure SQLite (%s): %w", pragma, err)
		}
	}

	return db, nil
}

// Close releases the underlying SQLite connection.
func (db *DB) Close() error {
	if db == nil || db.sql == nil {
		return nil
	}
	return db.sql.Close()
}

// Migrate applies all embedded migrations in ascending version order.
func (db *DB) Migrate(ctx context.Context) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}

	_, err := db.sql.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)
	`)
	if err != nil {
		return fmt.Errorf("create migration table: %w", err)
	}

	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}

	// ReadDir returns entries sorted by filename, but sort explicitly so the
	// migration order is part of the implementation rather than an assumption.
	sortMigrationEntries(entries)

	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}

		version, err := migrationVersion(entry.Name())
		if err != nil {
			return err
		}
		script, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}

		tx, err := db.sql.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", entry.Name(), err)
		}

		var exists int
		err = tx.QueryRowContext(ctx, "SELECT 1 FROM schema_migrations WHERE version = ?", version).Scan(&exists)
		switch {
		case err == nil:
			_ = tx.Rollback()
			continue
		case !errors.Is(err, sql.ErrNoRows):
			_ = tx.Rollback()
			return fmt.Errorf("check migration %s: %w", entry.Name(), err)
		}

		if _, err := tx.ExecContext(ctx, string(script)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("execute migration %s: %w", entry.Name(), err)
		}

		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)",
			version, entry.Name(), time.Now().UTC().Format(time.RFC3339Nano),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", entry.Name(), err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", entry.Name(), err)
		}
	}

	return nil
}

// Status returns the current migration state. It does not apply migrations.
func (db *DB) Status(ctx context.Context) (Status, error) {
	if db == nil || db.sql == nil {
		return Status{}, errors.New("database is not open")
	}

	var tableExists int
	if err := db.sql.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
	).Scan(&tableExists); err != nil {
		return Status{}, fmt.Errorf("inspect migration state: %w", err)
	}
	if tableExists == 0 {
		return Status{Initialized: false}, nil
	}

	var result Status
	result.Initialized = true
	if err := db.sql.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version), 0), COUNT(*) FROM schema_migrations",
	).Scan(&result.CurrentVersion, &result.AppliedMigrations); err != nil {
		return Status{}, fmt.Errorf("read migration state: %w", err)
	}
	return result, nil
}
