package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (db *DB) GetDocumentClassification(ctx context.Context, id string) (string, error) {
	if db == nil || db.sql == nil {
		return "", errors.New("database is not open")
	}
	var classification string
	err := db.sql.QueryRowContext(ctx,
		"SELECT classification FROM documents WHERE id = ? AND deleted_at IS NULL", id,
	).Scan(&classification)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDocumentNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read document classification: %w", err)
	}
	return classification, nil
}

func (db *DB) GetTaskClassification(ctx context.Context, id string) (string, error) {
	if db == nil || db.sql == nil {
		return "", errors.New("database is not open")
	}
	var classification string
	err := db.sql.QueryRowContext(ctx,
		"SELECT classification FROM tasks WHERE id = ?", id,
	).Scan(&classification)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTaskNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read task classification: %w", err)
	}
	return classification, nil
}

func (db *DB) GetAttachmentClassification(ctx context.Context, id string) (string, error) {
	if db == nil || db.sql == nil {
		return "", errors.New("database is not open")
	}
	var classification string
	err := db.sql.QueryRowContext(ctx,
		"SELECT classification FROM attachments WHERE id = ?", id,
	).Scan(&classification)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAttachmentNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read attachment classification: %w", err)
	}
	return classification, nil
}
