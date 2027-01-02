package storage

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

func testDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatalf("Migrate() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func testKeyring(t *testing.T) *security.Keyring {
	t.Helper()
	ring, err := security.NewKeyring("test-v1", make([]byte, 32))
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	return ring
}

func testConversation(t *testing.T, db *DB) string {
	t.Helper()
	now := time.Now().UTC()
	id, err := db.EnsureConversation(context.Background(), ConversationInput{
		ID: "conv-test", Channel: "telegram",
		ExternalChatRef: "local-v1.opaque-chat-reference",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("EnsureConversation() error = %v", err)
	}
	return id
}

func TestEnsureConversationUsesOpaqueUniqueReferences(t *testing.T) {
	db := testDB(t)
	now := time.Now().UTC()
	input := ConversationInput{
		ID: "conv-first", Channel: "telegram",
		ExternalChatRef: "local-v1.chat-token",
		ExternalThreadRef: "", CreatedAt: now, UpdatedAt: now,
	}
	first, err := db.EnsureConversation(context.Background(), input)
	if err != nil {
		t.Fatalf("first EnsureConversation() error = %v", err)
	}
	input.ID = "conv-second"
	second, err := db.EnsureConversation(context.Background(), input)
	if err != nil {
		t.Fatalf("second EnsureConversation() error = %v", err)
	}
	if first != second {
		t.Fatalf("conversation IDs differ: %q != %q", first, second)
	}
}

func TestInsertInteractionEventIsIdempotentAndSearchable(t *testing.T) {
	db := testDB(t)
	conversationID := testConversation(t, db)
	now := time.Now().UTC()
	input := InteractionInput{
		ID: "event-1", ConversationID: conversationID, TurnID: "turn-1",
		IdempotencyKey: "pico-event-1", EventType: "user_message", Actor: "user",
		Content: "The project runs on Debian ARM64", CreatedAt: now,
	}
	inserted, err := db.InsertInteractionEvent(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("first InsertInteractionEvent() error = %v", err)
	}
	if !inserted {
		t.Fatal("first insert reported as duplicate")
	}
	input.ID = "event-duplicate"
	inserted, err = db.InsertInteractionEvent(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("second InsertInteractionEvent() error = %v", err)
	}
	if inserted {
		t.Fatal("duplicate event was inserted")
	}

	var count int
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM interaction_events WHERE idempotency_key = 'pico-event-1'",
	).Scan(&count); err != nil {
		t.Fatalf("count interaction events: %v", err)
	}
	if count != 1 {
		t.Fatalf("interaction count = %d, want 1", count)
	}

	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM interaction_events_fts WHERE interaction_events_fts MATCH 'Debian'",
	).Scan(&count); err != nil {
		t.Fatalf("query interaction FTS: %v", err)
	}
	if count != 1 {
		t.Fatalf("FTS count = %d, want 1", count)
	}
}

func TestSensitiveInteractionIsEncryptedAndNotIndexed(t *testing.T) {
	db := testDB(t)
	conversationID := testConversation(t, db)
	ring := testKeyring(t)
	input := InteractionInput{
		ID: "event-sensitive", ConversationID: conversationID, TurnID: "turn-1",
		EventType: "user_message", Actor: "user",
		Content: "Contact person@example.com", Classification: "sensitive",
		CreatedAt: time.Now().UTC(),
	}
	inserted, err := db.InsertInteractionEvent(context.Background(), input, ring)
	if err != nil {
		t.Fatalf("InsertInteractionEvent() error = %v", err)
	}
	if !inserted {
		t.Fatal("sensitive event was not inserted")
	}

	var content sql.NullString
	var metadata string
	var sealed []byte
	var keyID string
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT content, metadata_json, sealed_payload, encryption_key_id FROM interaction_events WHERE id = 'event-sensitive'",
	).Scan(&content, &metadata, &sealed, &keyID); err != nil {
		t.Fatalf("read encrypted event: %v", err)
	}
	if content.Valid || metadata != "{}" || len(sealed) == 0 {
		t.Fatalf("sensitive plaintext columns not empty: content_valid=%v metadata=%q sealed=%d", content.Valid, metadata, len(sealed))
	}
	aad, err := security.AssociatedData("interaction_events", "event-sensitive")
	if err != nil {
		t.Fatalf("AssociatedData() error = %v", err)
	}
	plain, err := ring.Decrypt(keyID, sealed, aad)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !strings.Contains(string(plain), "person@example.com") {
		t.Fatal("decrypted payload does not contain the original e-mail")
	}

	var matches int
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM interaction_events_fts WHERE interaction_events_fts MATCH 'person'",
	).Scan(&matches); err != nil {
		t.Fatalf("query sensitive event FTS: %v", err)
	}
	if matches != 0 {
		t.Fatalf("sensitive event FTS matches = %d, want 0", matches)
	}
}

func TestSensitiveInteractionFailsClosedWithoutKeyring(t *testing.T) {
	db := testDB(t)
	conversationID := testConversation(t, db)
	_, err := db.InsertInteractionEvent(context.Background(), InteractionInput{
		ID: "event-no-key", ConversationID: conversationID, TurnID: "turn-1",
		EventType: "user_message", Actor: "user", Content: "private@example.com",
		Classification: "sensitive", CreatedAt: time.Now().UTC(),
	}, nil)
	if err == nil {
		t.Fatal("sensitive interaction was accepted without an encryption key")
	}
	var count int
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM interaction_events WHERE id = 'event-no-key'",
	).Scan(&count); err != nil {
		t.Fatalf("count event: %v", err)
	}
	if count != 0 {
		t.Fatalf("event count = %d, want 0", count)
	}
}

func TestToolRunFTSIndexesOnlyNormalResults(t *testing.T) {
	db := testDB(t)
	now := time.Now().UTC()
	conversationID := testConversation(t, db)
	if err := db.InsertToolRun(context.Background(), ToolRunInput{
		ID: "tool-normal", ConversationID: conversationID, TurnID: "turn-1",
		ToolName: "gcal", Status: "succeeded", ResultText: "Calendar event created for dentist",
		StartedAt: now.Add(-time.Second), FinishedAt: now,
	}, nil); err != nil {
		t.Fatalf("InsertToolRun() normal error = %v", err)
	}
	if err := db.InsertToolRun(context.Background(), ToolRunInput{
		ID: "tool-sensitive", ConversationID: conversationID, TurnID: "turn-1",
		ToolName: "gmail_send", Status: "succeeded",
		ResultText: "Sent message to private@example.com",
		Classification: "sensitive",
		StartedAt: now.Add(-time.Second), FinishedAt: now,
	}, testKeyring(t)); err != nil {
		t.Fatalf("InsertToolRun() sensitive error = %v", err)
	}

	var matches int
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM tool_runs_fts WHERE tool_runs_fts MATCH 'dentist'",
	).Scan(&matches); err != nil {
		t.Fatalf("query normal tool FTS: %v", err)
	}
	if matches != 1 {
		t.Fatalf("normal tool FTS matches = %d, want 1", matches)
	}
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM tool_runs_fts WHERE tool_runs_fts MATCH 'private'",
	).Scan(&matches); err != nil {
		t.Fatalf("query sensitive tool FTS: %v", err)
	}
	if matches != 0 {
		t.Fatalf("sensitive tool FTS matches = %d, want 0", matches)
	}

	var plaintext sql.NullString
	var sealed []byte
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT result_text, sealed_payload FROM tool_runs WHERE id = 'tool-sensitive'",
	).Scan(&plaintext, &sealed); err != nil {
		t.Fatalf("read sensitive tool run: %v", err)
	}
	if plaintext.Valid || len(sealed) == 0 {
		t.Fatalf("sensitive tool result plaintext=%v sealed=%d", plaintext.Valid, len(sealed))
	}
}


func TestListInteractionEventReferencesPaginatesAndExcludesSecretEvents(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	conversationID := testConversation(t, db)
	keyring := testKeyring(t)
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	events := []InteractionInput{
		{ID: "history-normal-old", ConversationID: conversationID, TurnID: "turn-old", EventType: "user_message", Actor: "user", Content: "older normal", CreatedAt: base},
		{ID: "history-sensitive", ConversationID: conversationID, TurnID: "turn-sensitive", EventType: "assistant_message", Actor: "assistant", Content: "sensitive history", Classification: "sensitive", CreatedAt: base.Add(time.Minute)},
		{ID: "history-secret", ConversationID: conversationID, TurnID: "turn-secret", EventType: "user_message", Actor: "user", Content: "secret history", Classification: "secret", CreatedAt: base.Add(2 * time.Minute)},
	}
	for _, event := range events {
		inserted, err := db.InsertInteractionEvent(ctx, event, keyring)
		if err != nil || !inserted {
			t.Fatalf("InsertInteractionEvent(%s) inserted=%v error=%v", event.ID, inserted, err)
		}
	}

	first, hasMore, err := db.ListInteractionEventReferences(ctx, 1, 0)
	if err != nil {
		t.Fatalf("ListInteractionEventReferences(first page) error = %v", err)
	}
	if len(first) != 1 || first[0].ID != "history-sensitive" || first[0].Classification != "sensitive" || !hasMore {
		t.Fatalf("first history page = %+v, hasMore=%v", first, hasMore)
	}
	second, hasMore, err := db.ListInteractionEventReferences(ctx, 1, 1)
	if err != nil {
		t.Fatalf("ListInteractionEventReferences(second page) error = %v", err)
	}
	if len(second) != 1 || second[0].ID != "history-normal-old" || hasMore {
		t.Fatalf("second history page = %+v, hasMore=%v", second, hasMore)
	}
	empty, hasMore, err := db.ListInteractionEventReferences(ctx, 50, 0)
	if err != nil {
		t.Fatalf("ListInteractionEventReferences(all) error = %v", err)
	}
	if len(empty) != 2 || hasMore {
		t.Fatalf("history references include secret events or pagination is wrong: %+v, hasMore=%v", empty, hasMore)
	}
}

func TestGetInteractionEventDecryptsSensitiveAndNeverReturnsSecret(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	conversationID := testConversation(t, db)
	keyring := testKeyring(t)
	for _, event := range []InteractionInput{
		{ID: "history-read-normal", ConversationID: conversationID, TurnID: "turn-1", EventType: "user_message", Actor: "user", Content: "normal event"},
		{ID: "history-read-sensitive", ConversationID: conversationID, TurnID: "turn-2", EventType: "assistant_message", Actor: "assistant", Content: "sensitive@example.com", Classification: "sensitive"},
		{ID: "history-read-secret", ConversationID: conversationID, TurnID: "turn-3", EventType: "user_message", Actor: "user", Content: "secret event", Classification: "secret"},
	} {
		if _, err := db.InsertInteractionEvent(ctx, event, keyring); err != nil {
			t.Fatalf("InsertInteractionEvent(%s) error = %v", event.ID, err)
		}
	}

	normal, err := db.GetInteractionEvent(ctx, "history-read-normal", nil)
	if err != nil || normal.Content != "normal event" || normal.Channel != "telegram" {
		t.Fatalf("normal interaction = %+v, error = %v", normal, err)
	}
	sensitive, err := db.GetInteractionEvent(ctx, "history-read-sensitive", keyring)
	if err != nil || sensitive.Content != "sensitive@example.com" || sensitive.Classification != "sensitive" {
		t.Fatalf("sensitive interaction = %+v, error = %v", sensitive, err)
	}
	if _, err := db.GetInteractionEvent(ctx, "history-read-sensitive", nil); err == nil {
		t.Fatal("sensitive interaction was decrypted without a keyring")
	}
	if _, err := db.GetInteractionEvent(ctx, "history-read-secret", keyring); !errors.Is(err, ErrInteractionEventNotFound) {
		t.Fatalf("secret interaction error = %v, want ErrInteractionEventNotFound", err)
	}
	if _, err := db.GetInteractionEvent(ctx, "missing-history-event", keyring); !errors.Is(err, ErrInteractionEventNotFound) {
		t.Fatalf("missing interaction error = %v, want ErrInteractionEventNotFound", err)
	}
}
