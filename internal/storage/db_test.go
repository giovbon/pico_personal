package storage

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "personal.db")

	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate() error = %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}

	status, err := db.Status(ctx)
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	if !status.Initialized {
		t.Fatal("Status().Initialized = false, want true")
	}
	if status.CurrentVersion != 1 {
		t.Fatalf("CurrentVersion = %d, want 1", status.CurrentVersion)
	}
	if status.AppliedMigrations != 1 {
		t.Fatalf("AppliedMigrations = %d, want 1", status.AppliedMigrations)
	}
}

func TestNormalInteractionIsIndexedByFTS(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "fts.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.sql.ExecContext(ctx, `
		INSERT INTO conversations(id, channel, external_chat_id, created_at, updated_at)
		VALUES ('c1', 'telegram', 'chat-1', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert conversation: %v", err)
	}

	if _, err := db.sql.ExecContext(ctx, `
		INSERT INTO interaction_events(
			id, conversation_id, turn_id, sequence, event_type, actor,
			content, metadata_json, classification, agent_access, created_at
		) VALUES ('e1', 'c1', 't1', 1, 'user_message', 'user',
			'Debian ARM server', '{}', 'normal', 'allow', ?)
	`, now); err != nil {
		t.Fatalf("insert interaction: %v", err)
	}

	var matches int
	if err := db.sql.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM interaction_events_fts
		WHERE interaction_events_fts MATCH 'Debian'
	`).Scan(&matches); err != nil {
		t.Fatalf("query FTS5: %v", err)
	}
	if matches != 1 {
		t.Fatalf("FTS matches = %d, want 1", matches)
	}
}

func TestSensitiveInteractionRejectsPlaintext(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "privacy.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.sql.ExecContext(ctx, `
		INSERT INTO conversations(id, channel, external_chat_id, created_at, updated_at)
		VALUES ('c1', 'telegram', 'chat-1', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert conversation: %v", err)
	}

	_, err = db.sql.ExecContext(ctx, `
		INSERT INTO interaction_events(
			id, conversation_id, turn_id, sequence, event_type, actor,
			content, metadata_json, classification, agent_access, created_at
		) VALUES ('e1', 'c1', 't1', 1, 'user_message', 'user',
			'private value', '{}', 'sensitive', 'approval', ?)
	`, now)
	if err == nil {
		t.Fatal("sensitive plaintext insert succeeded; want CHECK constraint failure")
	}

	_, err = db.sql.ExecContext(ctx, `
		INSERT INTO interaction_events(
			id, conversation_id, turn_id, sequence, event_type, actor,
			content, metadata_json, classification, agent_access, created_at
		) VALUES ('e2', 'c1', 't1', 2, 'user_message', 'user',
			'secret value', '{}', 'secret', 'allow', ?)
	`, now)
	if err == nil {
		t.Fatal("secret with agent access allowed succeeded; want CHECK constraint failure")
	}

	var count int
	if err := db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM interaction_events").Scan(&count); err != nil && err != sql.ErrNoRows {
		t.Fatalf("count interaction events: %v", err)
	}
	if count != 0 {
		t.Fatalf("interaction event count = %d, want 0", count)
	}
}
