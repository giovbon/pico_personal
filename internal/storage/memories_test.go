package storage

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestMemoryLifecyclePendingConfirmAndSearch(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()

	created, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-server-os",
		Type: "fact",
		Topic: "server",
		Content: "The home server runs Debian 13",
		Confidence: floatPointer(0.95),
	}, nil)
	if err != nil {
		t.Fatalf("CreatePendingMemory() error = %v", err)
	}
	if created.State != "pending" || created.Content != "The home server runs Debian 13" {
		t.Fatalf("created memory = %+v, want pending content", created)
	}

	results, err := db.SearchMemories(ctx, "Debian 13", 10)
	if err != nil {
		t.Fatalf("SearchMemories() before confirmation error = %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("pending memory appeared in search: %+v", results)
	}

	if err := db.ConfirmMemory(ctx, created.ID); err != nil {
		t.Fatalf("ConfirmMemory() error = %v", err)
	}
	results, err = db.SearchMemories(ctx, "Debian 13", 10)
	if err != nil {
		t.Fatalf("SearchMemories() after confirmation error = %v", err)
	}
	if len(results) != 1 || results[0].ID != created.ID || results[0].State != "confirmed" {
		t.Fatalf("confirmed search results = %+v, want the confirmed memory", results)
	}
	if results[0].ValidFrom == nil {
		t.Fatal("confirmed memory has no valid_from timestamp")
	}
}

func TestSensitiveMemoryIsEncryptedAndExcludedFromAgentSearch(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	ring := testKeyring(t)

	created, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-private-contact",
		Type: "fact",
		Topic: "private contact",
		Content: "Contact pessoa@example.com about the invoice",
		Classification: "sensitive",
	}, ring)
	if err != nil {
		t.Fatalf("CreatePendingMemory() sensitive error = %v", err)
	}
	if created.Topic != "private contact" || !strings.Contains(created.Content, "pessoa@example.com") {
		t.Fatalf("decrypted memory = %+v", created)
	}

	var topic, content sql.NullString
	var sealed []byte
	var keyID string
	if err := db.sql.QueryRowContext(ctx,
		"SELECT topic, content, sealed_payload, encryption_key_id FROM memories WHERE id = ?",
		created.ID,
	).Scan(&topic, &content, &sealed, &keyID); err != nil {
		t.Fatalf("read stored sensitive memory: %v", err)
	}
	if topic.Valid || content.Valid || len(sealed) == 0 || keyID != ring.KeyID() {
		t.Fatalf("sensitive memory plaintext topic_valid=%v content_valid=%v sealed=%d key=%q", topic.Valid, content.Valid, len(sealed), keyID)
	}

	if _, err := db.GetMemory(ctx, created.ID, nil); err == nil {
		t.Fatal("GetMemory() returned sensitive content without a keyring")
	}
	if err := db.ConfirmMemory(ctx, created.ID); err != nil {
		t.Fatalf("ConfirmMemory() error = %v", err)
	}
	results, err := db.SearchMemories(ctx, "pessoa", 10)
	if err != nil {
		t.Fatalf("SearchMemories() error = %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("sensitive memory appeared in agent search: %+v", results)
	}
}

func TestCreateSensitiveMemoryFailsClosedWithoutKey(t *testing.T) {
	db := testDB(t)
	_, err := db.CreatePendingMemory(context.Background(), MemoryInput{
		ID: "memory-no-key",
		Type: "fact",
		Content: "private@example.com",
		Classification: "sensitive",
	}, nil)
	if err == nil {
		t.Fatal("CreatePendingMemory() accepted a sensitive memory without a keyring")
	}
	var count int
	if err := db.sql.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM memories WHERE id = 'memory-no-key'",
	).Scan(&count); err != nil {
		t.Fatalf("count memories: %v", err)
	}
	if count != 0 {
		t.Fatalf("memory row count = %d, want 0", count)
	}
}

func TestSupersedeMemoryPreservesTemporalHistory(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	old, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-router",
		Type: "fact",
		Topic: "network",
		Content: "The router uses firmware version 1.2",
	}, nil)
	if err != nil {
		t.Fatalf("CreatePendingMemory() old error = %v", err)
	}
	if err := db.ConfirmMemory(ctx, old.ID); err != nil {
		t.Fatalf("ConfirmMemory() old error = %v", err)
	}

	replacement, err := db.SupersedeMemory(ctx, old.ID, MemoryInput{
		ID: "memory-router-new",
		Type: "fact",
		Topic: "network",
		Content: "The router uses firmware version 1.3",
		Confidence: floatPointer(0.9),
	}, nil)
	if err != nil {
		t.Fatalf("SupersedeMemory() error = %v", err)
	}
	if replacement.State != "confirmed" || replacement.Content != "The router uses firmware version 1.3" {
		t.Fatalf("replacement = %+v", replacement)
	}

	previous, err := db.GetMemory(ctx, old.ID, nil)
	if err != nil {
		t.Fatalf("GetMemory() old error = %v", err)
	}
	if previous.State != "superseded" || previous.SupersededBy != replacement.ID || previous.ValidUntil == nil {
		t.Fatalf("old memory after replacement = %+v", previous)
	}
	if !previous.ValidUntil.Equal(*replacement.ValidFrom) {
		t.Fatalf("old valid_until = %v, replacement valid_from = %v", previous.ValidUntil, replacement.ValidFrom)
	}

	results, err := db.SearchMemories(ctx, "firmware version", 10)
	if err != nil {
		t.Fatalf("SearchMemories() error = %v", err)
	}
	if len(results) != 1 || results[0].ID != replacement.ID {
		t.Fatalf("current search results = %+v, want only replacement", results)
	}
}

func TestDiscardMemoryRetainsRejectedCandidate(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	created, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-rejected",
		Type: "preference",
		Content: "Prefers a desktop application that always uses a bright red background",
	}, nil)
	if err != nil {
		t.Fatalf("CreatePendingMemory() error = %v", err)
	}
	if err := db.DiscardMemory(ctx, created.ID); err != nil {
		t.Fatalf("DiscardMemory() error = %v", err)
	}
	record, err := db.GetMemory(ctx, created.ID, nil)
	if err != nil {
		t.Fatalf("GetMemory() error = %v", err)
	}
	if record.State != "discarded" {
		t.Fatalf("memory state = %q, want discarded", record.State)
	}
}

func TestListPendingMemoriesIncludesEncryptedContentForOwner(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	ring := testKeyring(t)
	if _, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-pending-normal", Type: "project", Content: "Core application architecture",
	}, nil); err != nil {
		t.Fatalf("CreatePendingMemory() normal error = %v", err)
	}
	if _, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-pending-sensitive", Type: "fact", Topic: "contact",
		Content: "pessoa@example.com", Classification: "sensitive",
	}, ring); err != nil {
		t.Fatalf("CreatePendingMemory() sensitive error = %v", err)
	}

	pending, err := db.ListPendingMemories(ctx, ring, 10)
	if err != nil {
		t.Fatalf("ListPendingMemories() error = %v", err)
	}
	if len(pending) != 2 {
		t.Fatalf("pending memory count = %d, want 2", len(pending))
	}
	foundSensitive := false
	for _, record := range pending {
		if record.ID == "memory-pending-sensitive" {
			foundSensitive = record.Classification == "sensitive" && record.Content == "pessoa@example.com"
		}
	}
	if !foundSensitive {
		t.Fatal("owner review queue did not return decrypted sensitive memory")
	}
}

func floatPointer(value float64) *float64 {
	return &value
}


func TestSupersedeMemoryPreservesFutureEffectiveDate(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	old, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-future-old",
		Type: "fact",
		Topic: "router",
		Content: "The router uses firmware version 2.0",
	}, nil)
	if err != nil {
		t.Fatalf("CreatePendingMemory() old error = %v", err)
	}
	if err := db.ConfirmMemory(ctx, old.ID); err != nil {
		t.Fatalf("ConfirmMemory() old error = %v", err)
	}

	now := time.Now().UTC()
	effectiveAt := now.Add(2 * time.Hour)
	replacement, err := db.SupersedeMemory(ctx, old.ID, MemoryInput{
		ID: "memory-future-new",
		Type: "fact",
		Topic: "router",
		Content: "The router uses firmware version 2.1",
		ValidFrom: effectiveAt,
	}, nil)
	if err != nil {
		t.Fatalf("SupersedeMemory() error = %v", err)
	}

	previous, err := db.GetMemory(ctx, old.ID, nil)
	if err != nil {
		t.Fatalf("GetMemory() old error = %v", err)
	}
	if previous.ValidUntil == nil || !previous.ValidUntil.Equal(effectiveAt) {
		t.Fatalf("old valid_until = %v, want %v", previous.ValidUntil, effectiveAt)
	}
	if replacement.ValidFrom == nil || !replacement.ValidFrom.Equal(effectiveAt) {
		t.Fatalf("replacement valid_from = %v, want %v", replacement.ValidFrom, effectiveAt)
	}

	beforeEffective, err := db.SearchMemoriesAt(ctx, "firmware version", now.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("SearchMemoriesAt() before effective date error = %v", err)
	}
	if len(beforeEffective) != 1 || beforeEffective[0].ID != old.ID {
		t.Fatalf("before effective date results = %+v, want old memory only", beforeEffective)
	}

	afterEffective, err := db.SearchMemoriesAt(ctx, "firmware version", effectiveAt.Add(time.Second), 10)
	if err != nil {
		t.Fatalf("SearchMemoriesAt() after effective date error = %v", err)
	}
	if len(afterEffective) != 1 || afterEffective[0].ID != replacement.ID {
		t.Fatalf("after effective date results = %+v, want replacement only", afterEffective)
	}
}

func TestSupersedeMemoryRejectsReplacementBeforePreviousValidity(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	start := time.Now().UTC().Add(-time.Hour)
	old, err := db.CreatePendingMemory(ctx, MemoryInput{
		ID: "memory-old-start",
		Type: "fact",
		Content: "The project uses Go 1.24",
		ValidFrom: start,
	}, nil)
	if err != nil {
		t.Fatalf("CreatePendingMemory() error = %v", err)
	}
	if err := db.ConfirmMemory(ctx, old.ID); err != nil {
		t.Fatalf("ConfirmMemory() error = %v", err)
	}

	_, err = db.SupersedeMemory(ctx, old.ID, MemoryInput{
		ID: "memory-invalid-start",
		Type: "fact",
		Content: "The project uses Go 1.25",
		ValidFrom: start.Add(-time.Minute),
	}, nil)
	if err == nil {
		t.Fatal("SupersedeMemory() accepted a replacement starting before the previous memory")
	}
}
