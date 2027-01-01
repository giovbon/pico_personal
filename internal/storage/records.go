package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

// ConversationInput uses opaque references instead of raw platform identifiers.
type ConversationInput struct {
	ID                string
	Channel           string
	ExternalChatRef   string
	ExternalThreadRef string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// InteractionInput is the normalized, provider-independent history record.
type InteractionInput struct {
	ID             string
	ConversationID string
	TurnID         string
	Iteration      int
	Sequence       int
	IdempotencyKey string
	EventType      string
	Actor          string
	Content        string
	Metadata       map[string]any
	Classification string
	AgentAccess    string
	CreatedAt      time.Time
}

// ToolRunInput contains a completed tool operation. Sensitive arguments/results
// are encrypted together so neither field leaks through SQLite's plaintext columns.
type ToolRunInput struct {
	ID              string
	ConversationID  string
	TurnID          string
	SourceEventID   string
	ToolName        string
	Status          string
	ArgumentsJSON   string
	ResultText      string
	Classification  string
	AgentAccess     string
	ExternalRef     string
	ApprovalNeeded  bool
	ApprovalGrant   string
	StartedAt       time.Time
	FinishedAt      time.Time
}

type sealedInteraction struct {
	Content  string         `json:"content"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type sealedToolRun struct {
	ArgumentsJSON string `json:"arguments_json,omitempty"`
	ResultText    string `json:"result_text,omitempty"`
}

// EnsureConversation creates a conversation record or returns the existing ID.
// External references must already be keyed pseudonyms.
func (db *DB) EnsureConversation(ctx context.Context, input ConversationInput) (string, error) {
	if db == nil || db.sql == nil {
		return "", errors.New("database is not open")
	}
	input.ID = strings.TrimSpace(input.ID)
	input.Channel = strings.TrimSpace(input.Channel)
	input.ExternalChatRef = strings.TrimSpace(input.ExternalChatRef)
	if input.ID == "" || input.Channel == "" || input.ExternalChatRef == "" {
		return "", errors.New("conversation ID, channel, and opaque chat reference are required")
	}
	if input.ExternalThreadRef == "" {
		input.ExternalThreadRef = ""
	}
	now := time.Now().UTC()
	if input.CreatedAt.IsZero() {
		input.CreatedAt = now
	}
	if input.UpdatedAt.IsZero() {
		input.UpdatedAt = now
	}

	const query = "INSERT INTO conversations(" +
		"id, channel, external_chat_ref, external_thread_ref, title, classification, created_at, updated_at" +
		") VALUES (?, ?, ?, ?, NULL, 'normal', ?, ?) " +
		"ON CONFLICT(channel, external_chat_ref, external_thread_ref) " +
		"DO UPDATE SET updated_at = excluded.updated_at RETURNING id"

	var id string
	err := db.sql.QueryRowContext(ctx, query,
		input.ID, input.Channel, input.ExternalChatRef, input.ExternalThreadRef,
		input.CreatedAt.UTC().Format(time.RFC3339Nano),
		input.UpdatedAt.UTC().Format(time.RFC3339Nano),
	).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("ensure conversation: %w", err)
	}
	return id, nil
}

// InsertInteractionEvent stores a history event once. Sensitive records are
// encrypted before they reach SQLite; their plaintext columns remain empty.
func (db *DB) InsertInteractionEvent(ctx context.Context, input InteractionInput, keyring *security.Keyring) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	if strings.TrimSpace(input.ID) == "" || strings.TrimSpace(input.ConversationID) == "" {
		return false, errors.New("interaction ID and conversation ID are required")
	}
	if input.EventType == "" || input.Actor == "" {
		return false, errors.New("interaction event type and actor are required")
	}
	if input.Iteration < 0 || input.Sequence < 0 {
		return false, errors.New("interaction iteration and sequence cannot be negative")
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil {
		return false, err
	}

	metadata := input.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return false, fmt.Errorf("encode interaction metadata: %w", err)
	}
	content := input.Content
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil {
			return false, errors.New("refusing to store a sensitive interaction without an encryption key")
		}
		payload, err := json.Marshal(sealedInteraction{Content: content, Metadata: metadata})
		if err != nil {
			return false, fmt.Errorf("encode encrypted interaction: %w", err)
		}
		aad, err := security.AssociatedData("interaction_events", input.ID)
		if err != nil {
			return false, err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return false, fmt.Errorf("encrypt interaction: %w", err)
		}
		content = ""
		metadataJSON = []byte("{}")
		keyID = keyring.KeyID()
	}

	if input.CreatedAt.IsZero() {
		input.CreatedAt = time.Now().UTC()
	}
	var idempotency any
	if input.IdempotencyKey != "" {
		idempotency = input.IdempotencyKey
	}
	const query = "INSERT INTO interaction_events(" +
		"id, conversation_id, turn_id, iteration, sequence, idempotency_key, " +
		"event_type, actor, content, metadata_json, classification, agent_access, " +
		"sealed_payload, encryption_key_id, created_at" +
		") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT(idempotency_key) DO NOTHING"
	result, err := db.sql.ExecContext(ctx, query,
		input.ID, input.ConversationID, input.TurnID, input.Iteration, input.Sequence,
		idempotency, input.EventType, input.Actor, nullableString(content),
		string(metadataJSON), classification, access, nullableBytes(sealed), keyID,
		input.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return false, fmt.Errorf("insert interaction event: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check interaction insert: %w", err)
	}
	return affected > 0, nil
}

// InsertToolRun persists a completed tool invocation and its result.
func (db *DB) InsertToolRun(ctx context.Context, input ToolRunInput, keyring *security.Keyring) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	if strings.TrimSpace(input.ID) == "" || strings.TrimSpace(input.ToolName) == "" {
		return errors.New("tool run ID and tool name are required")
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil {
		return err
	}
	argumentsJSON := input.ArgumentsJSON
	resultText := input.ResultText
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil {
			return errors.New("refusing to store a sensitive tool result without an encryption key")
		}
		payload, err := json.Marshal(sealedToolRun{
			ArgumentsJSON: argumentsJSON,
			ResultText:    resultText,
		})
		if err != nil {
			return fmt.Errorf("encode encrypted tool run: %w", err)
		}
		aad, err := security.AssociatedData("tool_runs", input.ID)
		if err != nil {
			return err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return fmt.Errorf("encrypt tool run: %w", err)
		}
		argumentsJSON = ""
		resultText = ""
		keyID = keyring.KeyID()
	}

	now := time.Now().UTC()
	if input.FinishedAt.IsZero() && input.Status != "running" {
		input.FinishedAt = now
	}
	if input.StartedAt.IsZero() {
		if input.FinishedAt.IsZero() {
			input.StartedAt = now
		} else {
			input.StartedAt = input.FinishedAt
		}
	}
	if !input.FinishedAt.IsZero() && input.FinishedAt.Before(input.StartedAt) {
		return errors.New("tool run finish time cannot be before start time")
	}

	const query = "INSERT INTO tool_runs(" +
		"id, conversation_id, turn_id, source_event_id, tool_name, status, " +
		"classification, agent_access, arguments_json, result_text, " +
		"sealed_payload, encryption_key_id, external_ref, approval_required, " +
		"approval_grant_id, started_at, finished_at" +
		") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING"
	_, err = db.sql.ExecContext(ctx, query,
		input.ID, nullableString(input.ConversationID), nullableString(input.TurnID),
		nullableString(input.SourceEventID), input.ToolName, input.Status,
		classification, access, nullableString(argumentsJSON), nullableString(resultText),
		nullableBytes(sealed), keyID, nullableString(input.ExternalRef),
		boolInt(input.ApprovalNeeded), nullableString(input.ApprovalGrant),
		input.StartedAt.UTC().Format(time.RFC3339Nano),
		nullableTime(input.FinishedAt),
	)
	if err != nil {
		return fmt.Errorf("insert tool run: %w", err)
	}
	return nil
}

func normalizeClassification(classification, access string) (string, string, error) {
	if classification == "" {
		classification = "normal"
	}
	if access == "" {
		switch classification {
		case "sensitive":
			access = "approval"
		case "secret":
			access = "deny"
		default:
			access = "allow"
		}
	}
	switch classification {
	case "normal", "sensitive", "secret":
	default:
		return "", "", fmt.Errorf("invalid data classification %q", classification)
	}
	switch access {
	case "allow", "approval", "deny":
	default:
		return "", "", fmt.Errorf("invalid agent access policy %q", access)
	}
	if classification == "secret" {
		access = "deny"
	}
	return classification, access, nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
