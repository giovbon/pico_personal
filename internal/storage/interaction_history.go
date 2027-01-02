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

var ErrInteractionEventNotFound = errors.New("interaction event not found")

type InteractionEventReference struct {
	ID string
	Classification string
}

type InteractionEventRecord struct {
	ID string
	EventType string
	Actor string
	Content string
	Classification string
	Channel string
	CreatedAt time.Time
}

// ListInteractionEventReferences returns only identifiers and classifications.
// Payloads are deliberately loaded separately, after the caller evaluates policy.
func (db *DB) ListInteractionEventReferences(ctx context.Context, limit, offset int) ([]InteractionEventReference, bool, error) {
	if db == nil || db.sql == nil {
		return nil, false, errors.New("database is not open")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 || offset > 1_000_000 {
		return nil, false, errors.New("interaction history offset must be between 0 and 1000000")
	}

	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, classification
		FROM interaction_events
		WHERE classification IN ('normal', 'sensitive')
		ORDER BY created_at DESC, id DESC
		LIMIT ? OFFSET ?
	`, limit+1, offset)
	if err != nil {
		return nil, false, fmt.Errorf("list interaction history references: %w", err)
	}
	defer rows.Close()

	references := make([]InteractionEventReference, 0, limit+1)
	for rows.Next() {
		var reference InteractionEventReference
		if err := rows.Scan(&reference.ID, &reference.Classification); err != nil {
			return nil, false, fmt.Errorf("scan interaction history reference: %w", err)
		}
		references = append(references, reference)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate interaction history references: %w", err)
	}
	hasMore := len(references) > limit
	if hasMore {
		references = references[:limit]
	}
	return references, hasMore, nil
}

// GetInteractionEvent loads an event after its classification has been
// authorized by the caller. Secret events are never returned by this method.
func (db *DB) GetInteractionEvent(ctx context.Context, id string, keyring *security.Keyring) (InteractionEventRecord, error) {
	if db == nil || db.sql == nil {
		return InteractionEventRecord{}, errors.New("database is not open")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return InteractionEventRecord{}, errors.New("interaction event ID is required")
	}

	var record InteractionEventRecord
	var content, metadataJSON, keyID sql.NullString
	var sealed []byte
	var createdAt string
	err := db.sql.QueryRowContext(ctx, `
		SELECT e.id, e.event_type, e.actor, e.content, e.metadata_json,
		       e.classification, e.sealed_payload, e.encryption_key_id,
		       e.created_at, c.channel
		FROM interaction_events e
		JOIN conversations c ON c.id = e.conversation_id
		WHERE e.id = ?
	`, id).Scan(
		&record.ID, &record.EventType, &record.Actor, &content, &metadataJSON,
		&record.Classification, &sealed, &keyID, &createdAt, &record.Channel,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InteractionEventRecord{}, ErrInteractionEventNotFound
		}
		return InteractionEventRecord{}, fmt.Errorf("read interaction history event: %w", err)
	}

	switch record.Classification {
	case "normal":
		if len(sealed) != 0 || keyID.Valid {
			return InteractionEventRecord{}, errors.New("normal interaction event has unexpected encrypted payload metadata")
		}
		record.Content = content.String
	case "sensitive":
		if keyring == nil || !keyID.Valid || len(sealed) == 0 {
			return InteractionEventRecord{}, errors.New("sensitive interaction event requires its encryption key")
		}
		aad, err := security.AssociatedData("interaction_events", record.ID)
		if err != nil {
			return InteractionEventRecord{}, err
		}
		plain, err := keyring.Decrypt(keyID.String, sealed, aad)
		if err != nil {
			return InteractionEventRecord{}, fmt.Errorf("decrypt interaction history event: %w", err)
		}
		var payload sealedInteraction
		if err := json.Unmarshal(plain, &payload); err != nil {
			return InteractionEventRecord{}, fmt.Errorf("decode encrypted interaction history event: %w", err)
		}
		record.Content = payload.Content
	case "secret":
		return InteractionEventRecord{}, ErrInteractionEventNotFound
	default:
		return InteractionEventRecord{}, errors.New("interaction event has an unsupported privacy classification")
	}

	parsed, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return InteractionEventRecord{}, fmt.Errorf("parse interaction history timestamp: %w", err)
	}
	record.CreatedAt = parsed.UTC()
	return record, nil
}
