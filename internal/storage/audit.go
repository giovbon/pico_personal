package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type AuditFilter struct {
	Principal    string
	Action       string
	ResourceType string
	Decision     string
	Since        *time.Time
	Until        *time.Time
	Limit        int
	Offset       int
}

// SearchAuditEntries returns filtered metadata-only audit rows and the total
// number matching the filter before pagination.
func (db *DB) SearchAuditEntries(ctx context.Context, filter AuditFilter) ([]AuditEntry, int, error) {
	if db == nil || db.sql == nil {
		return nil, 0, errors.New("database is not open")
	}
	filter.Principal = strings.TrimSpace(filter.Principal)
	filter.Action = strings.TrimSpace(filter.Action)
	filter.ResourceType = strings.TrimSpace(filter.ResourceType)
	filter.Decision = strings.TrimSpace(filter.Decision)
	for name, value := range map[string]string{
		"principal": filter.Principal,
		"action": filter.Action,
		"resource type": filter.ResourceType,
	} {
		if err := validateAuditFilterToken(name, value); err != nil {
			return nil, 0, err
		}
	}
	if filter.Decision != "" {
		switch filter.Decision {
		case "allow", "deny", "approval", "success", "failure":
		default:
			return nil, 0, errors.New("invalid audit decision filter")
		}
	}
	if filter.Since != nil && filter.Until != nil && filter.Since.After(*filter.Until) {
		return nil, 0, errors.New("audit since filter must be before until filter")
	}
	if filter.Offset < 0 || filter.Offset > 1000000 {
		return nil, 0, errors.New("audit offset must be between 0 and 1000000")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}

	var since, until any
	if filter.Since != nil {
		since = filter.Since.UTC().Format(time.RFC3339Nano)
	}
	if filter.Until != nil {
		until = filter.Until.UTC().Format(time.RFC3339Nano)
	}
	args := []any{
		filter.Principal, filter.Principal,
		filter.Action, filter.Action,
		filter.ResourceType, filter.ResourceType,
		filter.Decision, filter.Decision,
		since, since, until, until,
	}
	where := "WHERE (? = '' OR principal = ?) " +
		"AND (? = '' OR action = ?) " +
		"AND (? = '' OR resource_type = ?) " +
		"AND (? = '' OR decision = ?) " +
		"AND (? IS NULL OR created_at >= ?) " +
		"AND (? IS NULL OR created_at <= ?)"

	var total int
	countQuery := "SELECT COUNT(*) FROM audit_log " + where
	if err := db.sql.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count filtered audit entries: %w", err)
	}

	query := "SELECT id, principal, action, resource_type, resource_id, decision, reason, " +
		"destination, operation_digest, conversation_id, turn_id, details_json, created_at " +
		"FROM audit_log " + where + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	queryArgs := append(append([]any{}, args...), limit, filter.Offset)
	rows, err := db.sql.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("query filtered audit entries: %w", err)
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0, limit)
	for rows.Next() {
		var entry AuditEntry
		var resourceType, resourceID, reason, destination, digest, conversation, turn sql.NullString
		var createdAt string
		if err := rows.Scan(
			&entry.ID, &entry.Principal, &entry.Action, &resourceType, &resourceID,
			&entry.Decision, &reason, &destination, &digest, &conversation, &turn,
			&entry.DetailsJSON, &createdAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan filtered audit entry: %w", err)
		}
		entry.ResourceType = resourceType.String
		entry.ResourceID = resourceID.String
		entry.Reason = reason.String
		entry.Destination = destination.String
		entry.OperationDigest = digest.String
		entry.ConversationID = conversation.String
		entry.TurnID = turn.String
		entry.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			return nil, 0, fmt.Errorf("parse filtered audit timestamp: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate filtered audit entries: %w", err)
	}
	return entries, total, nil
}

func validateAuditFilterToken(name, value string) error {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		return fmt.Errorf("audit %s filter is too long", name)
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("_-.:/", r) {
			continue
		}
		return fmt.Errorf("audit %s filter must be an opaque identifier", name)
	}
	return nil
}
