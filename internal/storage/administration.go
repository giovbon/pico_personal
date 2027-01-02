package storage

import (
	"context"
	"database/sql"
	"errors"
)

// ConsoleSettings only affects owner search. Hook disclosure and server
// credentials remain deployment settings outside the console.
type ConsoleSettings struct {
	SearchLimit  int  `json:"search_limit"`
	HybridSearch bool `json:"hybrid_search"`
}

func (db *DB) ConsoleSettings(ctx context.Context) (ConsoleSettings, error) {
	var settings ConsoleSettings
	err := db.sql.QueryRowContext(ctx, "SELECT search_limit, hybrid_search FROM console_settings WHERE id = 1").Scan(&settings.SearchLimit, &settings.HybridSearch)
	return settings, err
}

func (db *DB) SetConsoleSettings(ctx context.Context, settings ConsoleSettings) error {
	_, err := db.sql.ExecContext(ctx, "UPDATE console_settings SET search_limit = ?, hybrid_search = ? WHERE id = 1", settings.SearchLimit, settings.HybridSearch)
	return err
}

// DatabaseBytes measures SQLite pages, excluding WAL and attachment files.
func (db *DB) DatabaseBytes(ctx context.Context) (int64, error) {
	var size int64
	err := db.sql.QueryRowContext(ctx, "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()").Scan(&size)
	return size, err
}

// CheckIntegrity checks one read snapshot and never returns table contents.
func (db *DB) CheckIntegrity(ctx context.Context) (bool, error) {
	tx, err := db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var result string
	if err := tx.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil {
		return false, err
	}
	if result != "ok" {
		return false, nil
	}
	var violation int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM pragma_foreign_key_check LIMIT 1").Scan(&violation)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return false, err
}
