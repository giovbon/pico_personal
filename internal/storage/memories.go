package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

var (
	ErrMemoryNotFound       = errors.New("memory not found")
	ErrMemoryNotPending     = errors.New("memory is not pending")
	ErrMemoryNotCurrent     = errors.New("memory is not a current confirmed memory")
	ErrInvalidMemoryContent = errors.New("memory content is required")
)

// MemoryInput is the trusted application's write model. New memories are
// always created as pending; only an explicit confirmation promotes them.
type MemoryInput struct {
	ID             string
	Type           string
	Topic          string
	Content        string
	Classification string
	AgentAccess    string
	Confidence     *float64
	ValidFrom      time.Time
	SourceEventID  string
}

// MemoryRecord is the administrative read model. Sensitive/secret fields are
// populated only after successful local decryption.
type MemoryRecord struct {
	ID             string
	Type           string
	Topic          string
	Content        string
	Classification string
	AgentAccess    string
	State          string
	Confidence     *float64
	ValidFrom      *time.Time
	ValidUntil     *time.Time
	SupersededBy   string
	SourceEventID  string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type sealedMemory struct {
	Topic   string
	Content string
}

// CreatePendingMemory records a candidate without making it available to the
// agent. Sensitive and secret payloads are encrypted before reaching SQLite.
func (db *DB) CreatePendingMemory(ctx context.Context, input MemoryInput, keyring *security.Keyring) (MemoryRecord, error) {
	if db == nil || db.sql == nil {
		return MemoryRecord{}, errors.New("database is not open")
	}
	if strings.TrimSpace(input.ID) == "" {
		return MemoryRecord{}, errors.New("memory ID is required")
	}
	if strings.TrimSpace(input.Content) == "" {
		return MemoryRecord{}, ErrInvalidMemoryContent
	}
	if err := validateMemoryType(input.Type); err != nil {
		return MemoryRecord{}, err
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil {
		return MemoryRecord{}, err
	}
	now := time.Now().UTC()
	if input.Confidence != nil && (*input.Confidence < 0 || *input.Confidence > 1) {
		return MemoryRecord{}, errors.New("memory confidence must be between 0 and 1")
	}

	topic := input.Topic
	content := input.Content
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil {
			return MemoryRecord{}, errors.New("refusing to store a sensitive memory without an encryption key")
		}
		payload, err := json.Marshal(sealedMemory{Topic: topic, Content: content})
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("encode encrypted memory: %w", err)
		}
		aad, err := security.AssociatedData("memories", input.ID)
		if err != nil {
			return MemoryRecord{}, err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("encrypt memory: %w", err)
		}
		topic = ""
		content = ""
		keyID = keyring.KeyID()
	}

	_, err = db.sql.ExecContext(ctx, `
		INSERT INTO memories(
			id, memory_type, topic, content, classification, agent_access,
			state, confidence, valid_from, valid_until, superseded_by,
			source_event_id, sealed_payload, encryption_key_id, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL, ?, ?, ?, ?, ?)
	`,
		input.ID, input.Type, nullableString(topic), nullableString(content),
		classification, access, nullableFloat(input.Confidence),
		nullableTime(input.ValidFrom), nullableString(input.SourceEventID),
		nullableBytes(sealed), keyID,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("create pending memory: %w", err)
	}
	return db.GetMemory(ctx, input.ID, keyring)
}

// ConfirmMemory promotes one pending candidate to confirmed knowledge.
// A validity start is initialized only when the caller did not provide one.
func (db *DB) ConfirmMemory(ctx context.Context, id string) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.sql.ExecContext(ctx, `
		UPDATE memories
		SET state = 'confirmed',
			valid_from = COALESCE(valid_from, ?),
			updated_at = ?
		WHERE id = ? AND state = 'pending'
	`, now, now, id)
	if err != nil {
		return fmt.Errorf("confirm memory: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check memory confirmation: %w", err)
	}
	if affected == 0 {
		return ErrMemoryNotPending
	}
	return nil
}

// DiscardMemory rejects a pending candidate without deleting its provenance.
func (db *DB) DiscardMemory(ctx context.Context, id string) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.sql.ExecContext(ctx, `
		UPDATE memories SET state = 'discarded', updated_at = ?
		WHERE id = ? AND state = 'pending'
	`, now, id)
	if err != nil {
		return fmt.Errorf("discard memory: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check memory discard: %w", err)
	}
	if affected == 0 {
		return ErrMemoryNotPending
	}
	return nil
}

// SupersedeMemory atomically records an explicitly accepted replacement and
// closes the old memory's validity interval. The replacement is confirmed
// because calling this operation is itself the owner's correction decision.
func (db *DB) SupersedeMemory(ctx context.Context, oldID string, replacement MemoryInput, keyring *security.Keyring) (MemoryRecord, error) {
	if db == nil || db.sql == nil {
		return MemoryRecord{}, errors.New("database is not open")
	}
	if oldID == "" || replacement.ID == "" || oldID == replacement.ID {
		return MemoryRecord{}, errors.New("old and replacement memory IDs must be distinct and non-empty")
	}
	if strings.TrimSpace(replacement.Content) == "" {
		return MemoryRecord{}, ErrInvalidMemoryContent
	}
	if err := validateMemoryType(replacement.Type); err != nil {
		return MemoryRecord{}, err
	}
	classification, access, err := normalizeClassification(replacement.Classification, replacement.AgentAccess)
	if err != nil {
		return MemoryRecord{}, err
	}
	if replacement.Confidence != nil && (*replacement.Confidence < 0 || *replacement.Confidence > 1) {
		return MemoryRecord{}, errors.New("memory confidence must be between 0 and 1")
	}

	now := time.Now().UTC()
	nowText := now.Format(time.RFC3339Nano)
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("begin memory replacement: %w", err)
	}
	defer tx.Rollback()

	var oldState string
	var oldValidFrom, oldValidUntil sql.NullString
	if err := tx.QueryRowContext(ctx,
		"SELECT state, valid_from, valid_until FROM memories WHERE id = ?",
		oldID,
	).Scan(&oldState, &oldValidFrom, &oldValidUntil); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return MemoryRecord{}, ErrMemoryNotFound
		}
		return MemoryRecord{}, fmt.Errorf("read memory to supersede: %w", err)
	}
	if oldState != "confirmed" || oldValidUntil.Valid {
		return MemoryRecord{}, ErrMemoryNotCurrent
	}

	validFrom := replacement.ValidFrom
	if validFrom.IsZero() {
		validFrom = now
	}
	if oldValidFrom.Valid {
		previousStart, err := time.Parse(time.RFC3339Nano, oldValidFrom.String)
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("parse previous memory validity start: %w", err)
		}
		if !validFrom.After(previousStart) {
			return MemoryRecord{}, errors.New("replacement memory must start after the previous memory's valid_from")
		}
	}

	topic := replacement.Topic
	content := replacement.Content
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil {
			return MemoryRecord{}, errors.New("refusing to supersede with a sensitive memory without an encryption key")
		}
		payload, err := json.Marshal(sealedMemory{Topic: topic, Content: content})
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("encode encrypted replacement memory: %w", err)
		}
		aad, err := security.AssociatedData("memories", replacement.ID)
		if err != nil {
			return MemoryRecord{}, err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("encrypt replacement memory: %w", err)
		}
		topic = ""
		content = ""
		keyID = keyring.KeyID()
	}

	validFromText := validFrom.UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO memories(
			id, memory_type, topic, content, classification, agent_access,
			state, confidence, valid_from, valid_until, superseded_by,
			source_event_id, sealed_payload, encryption_key_id, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'confirmed', ?, ?, NULL, NULL, ?, ?, ?, ?, ?)
	`,
		replacement.ID, replacement.Type, nullableString(topic), nullableString(content),
		classification, access, nullableFloat(replacement.Confidence),
		validFromText, nullableString(replacement.SourceEventID),
		nullableBytes(sealed), keyID, nowText, nowText,
	)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("insert replacement memory: %w", err)
	}

	result, err := tx.ExecContext(ctx, `
		UPDATE memories
		SET state = 'superseded', valid_until = ?, superseded_by = ?, updated_at = ?
		WHERE id = ? AND state = 'confirmed' AND valid_until IS NULL
	`, validFromText, replacement.ID, nowText, oldID)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("supersede old memory: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("check superseded memory: %w", err)
	}
	if affected != 1 {
		return MemoryRecord{}, ErrMemoryNotCurrent
	}
	if err := tx.Commit(); err != nil {
		return MemoryRecord{}, fmt.Errorf("commit memory replacement: %w", err)
	}
	return db.GetMemory(ctx, replacement.ID, keyring)
}

// GetMemory returns a single memory for administrative inspection. Sensitive
// and secret content is returned only after successful local decryption.
func (db *DB) GetMemory(ctx context.Context, id string, keyring *security.Keyring) (MemoryRecord, error) {
	if db == nil || db.sql == nil {
		return MemoryRecord{}, errors.New("database is not open")
	}
	row := db.sql.QueryRowContext(ctx, `
		SELECT id, memory_type, topic, content, classification, agent_access,
			state, confidence, valid_from, valid_until, superseded_by,
			source_event_id, sealed_payload, encryption_key_id, created_at, updated_at
		FROM memories WHERE id = ?
	`, id)
	return scanMemory(row, keyring)
}

// PendingMemoryReference exposes only the identifier and classification needed
// to authorize a review before decrypting the memory payload.
type PendingMemoryReference struct {
	ID string
	Classification string
}

// ListPendingMemoryReferences returns only non-secret candidates without
// reading or decrypting their contents.
func (db *DB) ListPendingMemoryReferences(ctx context.Context, limit int) ([]PendingMemoryReference, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, classification FROM memories
		WHERE state = 'pending' AND classification IN ('normal', 'sensitive')
		ORDER BY created_at ASC, id ASC LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending memory references: %w", err)
	}
	defer rows.Close()
	refs := make([]PendingMemoryReference, 0)
	for rows.Next() {
		var ref PendingMemoryReference
		if err := rows.Scan(&ref.ID, &ref.Classification); err != nil {
			return nil, fmt.Errorf("scan pending memory reference: %w", err)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending memory references: %w", err)
	}
	return refs, nil
}

// GetMemoryClassification returns only the classification, so callers can
// evaluate policy before reading or decrypting a memory payload.
func (db *DB) GetMemoryClassification(ctx context.Context, id string) (string, error) {
	if db == nil || db.sql == nil {
		return "", errors.New("database is not open")
	}
	var classification string
	if err := db.sql.QueryRowContext(ctx, "SELECT classification FROM memories WHERE id = ?", id).Scan(&classification); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrMemoryNotFound
		}
		return "", fmt.Errorf("read memory classification: %w", err)
	}
	return classification, nil
}

// ListPendingMemories is intended for the authenticated owner's review queue.
func (db *DB) ListPendingMemories(ctx context.Context, keyring *security.Keyring, limit int) ([]MemoryRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	limit = boundedLimit(limit, 50)
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id FROM memories WHERE state = 'pending'
		ORDER BY created_at ASC LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending memories: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan pending memory ID: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending memory IDs: %w", err)
	}

	records := make([]MemoryRecord, 0, len(ids))
	for _, id := range ids {
		record, err := db.GetMemory(ctx, id, keyring)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// SearchMemories returns normal memories that are currently valid and explicitly
// allowed in agent context. Superseded rows remain eligible until valid_until so
// a future-effective replacement does not create a gap. Sensitive data is never
// searched by plaintext FTS.
func (db *DB) SearchMemories(ctx context.Context, query string, limit int) ([]MemoryRecord, error) {
	return db.SearchMemoriesAt(ctx, query, time.Now().UTC(), limit)
}

// SearchMemoriesAt retrieves memories valid at the supplied instant. This is
// useful for historical questions: a superseded memory remains eligible before
// its valid_until, while its replacement becomes eligible at valid_from.
func (db *DB) SearchMemoriesAt(ctx context.Context, query string, asOf time.Time, limit int) ([]MemoryRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, nil
	}
	if asOf.IsZero() {
		return nil, errors.New("memory search timestamp is required")
	}
	limit = boundedLimit(limit, 10)
	ftsQuery := `"` + strings.ReplaceAll(query, `"`, `""`) + `"`
	return db.searchMemoryFTS(ctx, ftsQuery, asOf, limit)
}

func (db *DB) searchMemoryFTS(ctx context.Context, ftsQuery string, asOf time.Time, limit int) ([]MemoryRecord, error) {
	rows, err := db.sql.QueryContext(ctx, `
		SELECT `+memoryColumns+`
		FROM memories_fts
		JOIN memories AS m ON m.rowid = memories_fts.rowid
		WHERE memories_fts MATCH ? AND `+validMemory+`
		ORDER BY bm25(memories_fts), m.updated_at DESC, m.id
		LIMIT @maxRows
	`, ftsQuery, memoryInstant(asOf), sql.Named("maxRows", limit))
	if err != nil {
		return nil, fmt.Errorf("search memories: %w", err)
	}
	defer rows.Close()

	return readMemoryResults(rows)
}

const memoryColumns = `m.id, m.memory_type, m.topic, m.content, m.classification,
	m.agent_access, m.state, m.confidence, m.valid_from, m.valid_until,
	m.superseded_by, m.source_event_id, m.created_at, m.updated_at`

func readMemoryResults(rows *sql.Rows) ([]MemoryRecord, error) {
	var records []MemoryRecord
	for rows.Next() {
		record, err := scanNormalMemoryRow(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate memory search results: %w", err)
	}
	return records, nil
}

type memoryScanner interface {
	Scan(dest ...any) error
}

func scanMemory(scanner memoryScanner, keyring *security.Keyring) (MemoryRecord, error) {
	var record MemoryRecord
	var topic, content, sourceEventID, supersededBy sql.NullString
	var confidence sql.NullFloat64
	var validFrom, validUntil sql.NullString
	var sealed []byte
	var keyID sql.NullString
	var createdAt, updatedAt string

	err := scanner.Scan(
		&record.ID, &record.Type, &topic, &content, &record.Classification,
		&record.AgentAccess, &record.State, &confidence, &validFrom, &validUntil,
		&supersededBy, &sourceEventID, &sealed, &keyID, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return MemoryRecord{}, ErrMemoryNotFound
		}
		return MemoryRecord{}, fmt.Errorf("scan memory: %w", err)
	}

	record.Topic = topic.String
	record.Content = content.String
	record.SourceEventID = sourceEventID.String
	record.SupersededBy = supersededBy.String
	if confidence.Valid {
		value := confidence.Float64
		record.Confidence = &value
	}
	record.ValidFrom = parseOptionalTime(validFrom)
	record.ValidUntil = parseOptionalTime(validUntil)
	var parseErr error
	record.CreatedAt, parseErr = time.Parse(time.RFC3339Nano, createdAt)
	if parseErr != nil {
		return MemoryRecord{}, fmt.Errorf("parse memory creation time: %w", parseErr)
	}
	record.UpdatedAt, parseErr = time.Parse(time.RFC3339Nano, updatedAt)
	if parseErr != nil {
		return MemoryRecord{}, fmt.Errorf("parse memory update time: %w", parseErr)
	}

	if record.Classification != "normal" {
		if keyring == nil {
			return MemoryRecord{}, errors.New("memory is encrypted and no local decryption key is available")
		}
		if !keyID.Valid || len(sealed) == 0 {
			return MemoryRecord{}, errors.New("encrypted memory is missing its ciphertext or key ID")
		}
		aad, err := security.AssociatedData("memories", record.ID)
		if err != nil {
			return MemoryRecord{}, err
		}
		plaintext, err := keyring.Decrypt(keyID.String, sealed, aad)
		if err != nil {
			return MemoryRecord{}, fmt.Errorf("decrypt memory %q: %w", record.ID, err)
		}
		var payload sealedMemory
		if err := json.Unmarshal(plaintext, &payload); err != nil {
			return MemoryRecord{}, fmt.Errorf("decode decrypted memory %q: %w", record.ID, err)
		}
		record.Topic = payload.Topic
		record.Content = payload.Content
	}
	return record, nil
}

func scanNormalMemoryRow(scanner memoryScanner) (MemoryRecord, error) {
	var record MemoryRecord
	var topic, content, sourceEventID, supersededBy sql.NullString
	var confidence sql.NullFloat64
	var validFrom, validUntil sql.NullString
	var createdAt, updatedAt string

	if err := scanner.Scan(
		&record.ID, &record.Type, &topic, &content, &record.Classification,
		&record.AgentAccess, &record.State, &confidence, &validFrom, &validUntil,
		&supersededBy, &sourceEventID, &createdAt, &updatedAt,
	); err != nil {
		return MemoryRecord{}, fmt.Errorf("scan memory search result: %w", err)
	}
	record.Topic = topic.String
	record.Content = content.String
	record.SourceEventID = sourceEventID.String
	record.SupersededBy = supersededBy.String
	if confidence.Valid {
		value := confidence.Float64
		record.Confidence = &value
	}
	record.ValidFrom = parseOptionalTime(validFrom)
	record.ValidUntil = parseOptionalTime(validUntil)
	var err error
	record.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("parse memory creation time: %w", err)
	}
	record.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return MemoryRecord{}, fmt.Errorf("parse memory update time: %w", err)
	}
	return record, nil
}

func validateMemoryType(memoryType string) error {
	switch memoryType {
	case "fact", "preference", "decision", "project", "instruction", "relationship", "other":
		return nil
	default:
		return fmt.Errorf("invalid memory type %q", memoryType)
	}
}

func parseOptionalTime(value sql.NullString) *time.Time {
	if !value.Valid {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value.String)
	if err != nil {
		return nil
	}
	return &parsed
}

func nullableFloat(value *float64) any {
	if value == nil {
		return nil
	}
	return *value
}

func boundedLimit(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	if value > 100 {
		return 100
	}
	return value
}
