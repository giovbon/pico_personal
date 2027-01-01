package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type AccessPolicyRecord struct {
	ID             string
	Principal      string
	ResourceType   string
	ResourceID     string
	Classification string
	Action         string
	Effect         string
	Priority       int
	ConditionsJSON string
	ExpiresAt      *time.Time
}

type ApprovalGrantRecord struct {
	ID              string
	Principal       string
	ScopeJSON       string
	OperationDigest string
	ConversationID  string
	TurnID          string
	IssuedBy        string
	IssuedAt        time.Time
	ExpiresAt       time.Time
	ConsumedAt      *time.Time
	RevokedAt       *time.Time
}

type AuditEntry struct {
	ID              string
	Principal       string
	Action          string
	ResourceType    string
	ResourceID      string
	Decision        string
	Reason          string
	Destination     string
	OperationDigest string
	ConversationID  string
	TurnID          string
	DetailsJSON     string
	CreatedAt       time.Time
}

// SaveAccessPolicy inserts or updates one policy rule.
func (db *DB) SaveAccessPolicy(ctx context.Context, rule AccessPolicyRecord) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	rule.ID = strings.TrimSpace(rule.ID)
	rule.Principal = strings.TrimSpace(rule.Principal)
	rule.ResourceType = strings.TrimSpace(rule.ResourceType)
	rule.Action = strings.TrimSpace(rule.Action)
	if rule.ID == "" || rule.Principal == "" || rule.ResourceType == "" || rule.Action == "" {
		return errors.New("policy ID, principal, resource type and action are required")
	}
	if rule.Effect != "allow" && rule.Effect != "deny" && rule.Effect != "approval" {
		return fmt.Errorf("invalid policy effect %q", rule.Effect)
	}
	if rule.ConditionsJSON == "" {
		rule.ConditionsJSON = "{}"
	}
	var conditionValue map[string]any
	if err := json.Unmarshal([]byte(rule.ConditionsJSON), &conditionValue); err != nil || conditionValue == nil {
		return errors.New("policy conditions must be a JSON object")
	}
	if rule.ExpiresAt != nil && rule.ExpiresAt.IsZero() {
		return errors.New("policy expiry cannot be zero")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.sql.ExecContext(ctx, `
		INSERT INTO access_policies(
			id, principal, resource_type, resource_id, classification, action,
			effect, priority, conditions_json, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			principal = excluded.principal,
			resource_type = excluded.resource_type,
			resource_id = excluded.resource_id,
			classification = excluded.classification,
			action = excluded.action,
			effect = excluded.effect,
			priority = excluded.priority,
			conditions_json = excluded.conditions_json,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at
	`,
		rule.ID, rule.Principal, rule.ResourceType, nullableString(rule.ResourceID),
		nullableString(rule.Classification), rule.Action, rule.Effect, rule.Priority,
		rule.ConditionsJSON, nullableTimeValue(rule.ExpiresAt), now, now,
	)
	if err != nil {
		return fmt.Errorf("save access policy: %w", err)
	}
	return nil
}

// ListApplicableAccessPolicies returns rules matching the request's structural
// dimensions. Destination and purpose conditions are evaluated by the policy
// engine after decoding conditions_json.
func (db *DB) ListApplicableAccessPolicies(
	ctx context.Context,
	principal, resourceType, resourceID, classification, action string,
	at time.Time,
) ([]AccessPolicyRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, principal, resource_type, resource_id, classification, action,
			effect, priority, conditions_json, expires_at
		FROM access_policies
		WHERE principal IN (?, '*')
			AND resource_type IN (?, '*')
			AND (resource_id IS NULL OR resource_id = ?)
			AND (classification IS NULL OR classification = ?)
			AND action = ?
			AND (expires_at IS NULL OR expires_at > ?)
	`, principal, resourceType, nullableString(resourceID), nullableString(classification),
		action, at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("query access policies: %w", err)
	}
	defer rows.Close()

	var rules []AccessPolicyRecord
	for rows.Next() {
		var rule AccessPolicyRecord
		var resourceIDValue, classificationValue, expiresAt sql.NullString
		if err := rows.Scan(
			&rule.ID, &rule.Principal, &rule.ResourceType, &resourceIDValue,
			&classificationValue, &rule.Action, &rule.Effect, &rule.Priority,
			&rule.ConditionsJSON, &expiresAt,
		); err != nil {
			return nil, fmt.Errorf("scan access policy: %w", err)
		}
		rule.ResourceID = resourceIDValue.String
		rule.Classification = classificationValue.String
		if expiresAt.Valid {
			parsed, err := time.Parse(time.RFC3339Nano, expiresAt.String)
			if err != nil {
				return nil, fmt.Errorf("parse policy expiry: %w", err)
			}
			rule.ExpiresAt = &parsed
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate access policies: %w", err)
	}
	return rules, nil
}

// CreateApprovalGrant persists a narrowly scoped, expiring approval grant.
func (db *DB) CreateApprovalGrant(ctx context.Context, grant ApprovalGrantRecord) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	if strings.TrimSpace(grant.ID) == "" || strings.TrimSpace(grant.Principal) == "" ||
		strings.TrimSpace(grant.OperationDigest) == "" || strings.TrimSpace(grant.IssuedBy) == "" {
		return errors.New("grant ID, principal, operation digest and issuer are required")
	}
	if grant.ExpiresAt.IsZero() || grant.IssuedAt.IsZero() || !grant.ExpiresAt.After(grant.IssuedAt) {
		return errors.New("grant expiry must be after its issue time")
	}
	if grant.ScopeJSON == "" {
		return errors.New("grant scope is required")
	}
	var scope map[string]any
	if err := json.Unmarshal([]byte(grant.ScopeJSON), &scope); err != nil || scope == nil {
		return errors.New("grant scope must be a JSON object")
	}
	_, err := db.sql.ExecContext(ctx, `
		INSERT INTO approval_grants(
			id, principal, scope_json, operation_digest, conversation_id, turn_id,
			issued_by, issued_at, expires_at, consumed_at, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
	`,
		grant.ID, grant.Principal, grant.ScopeJSON, grant.OperationDigest,
		nullableString(grant.ConversationID), nullableString(grant.TurnID), grant.IssuedBy,
		grant.IssuedAt.UTC().Format(time.RFC3339Nano),
		grant.ExpiresAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("create approval grant: %w", err)
	}
	return nil
}

// ListApplicableApprovalGrants finds unconsumed grants bound to the same
// principal, operation digest, and optional conversation/turn scope.
func (db *DB) ListApplicableApprovalGrants(
	ctx context.Context,
	principal, operationDigest, conversationID, turnID string,
	at time.Time,
) ([]ApprovalGrantRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, principal, scope_json, operation_digest, conversation_id, turn_id,
			issued_by, issued_at, expires_at, consumed_at, revoked_at
		FROM approval_grants
		WHERE principal = ?
			AND operation_digest = ?
			AND (conversation_id IS NULL OR conversation_id = ?)
			AND (turn_id IS NULL OR turn_id = ?)
			AND consumed_at IS NULL
			AND revoked_at IS NULL
			AND expires_at > ?
		ORDER BY expires_at ASC
	`, principal, operationDigest, nullableString(conversationID), nullableString(turnID),
		at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("query approval grants: %w", err)
	}
	defer rows.Close()

	var grants []ApprovalGrantRecord
	for rows.Next() {
		var grant ApprovalGrantRecord
		var conversation, turn, consumed, revoked sql.NullString
		var issuedAt, expiresAt string
		if err := rows.Scan(
			&grant.ID, &grant.Principal, &grant.ScopeJSON, &grant.OperationDigest,
			&conversation, &turn, &grant.IssuedBy, &issuedAt, &expiresAt, &consumed, &revoked,
		); err != nil {
			return nil, fmt.Errorf("scan approval grant: %w", err)
		}
		grant.ConversationID = conversation.String
		grant.TurnID = turn.String
		grant.IssuedAt, err = time.Parse(time.RFC3339Nano, issuedAt)
		if err != nil {
			return nil, fmt.Errorf("parse grant issue time: %w", err)
		}
		grant.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse grant expiry: %w", err)
		}
		if consumed.Valid {
			parsed, parseErr := time.Parse(time.RFC3339Nano, consumed.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse grant consumption time: %w", parseErr)
			}
			grant.ConsumedAt = &parsed
		}
		if revoked.Valid {
			parsed, parseErr := time.Parse(time.RFC3339Nano, revoked.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse grant revocation time: %w", parseErr)
			}
			grant.RevokedAt = &parsed
		}
		grants = append(grants, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approval grants: %w", err)
	}
	return grants, nil
}

// ConsumeApprovalGrant atomically consumes a grant once.
func (db *DB) ConsumeApprovalGrant(ctx context.Context, id, principal string, at time.Time) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	result, err := db.sql.ExecContext(ctx, `
		UPDATE approval_grants SET consumed_at = ?
		WHERE id = ? AND principal = ? AND consumed_at IS NULL AND revoked_at IS NULL
			AND expires_at > ?
	`,
		at.UTC().Format(time.RFC3339Nano), id, principal,
		at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, fmt.Errorf("consume approval grant: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval grant consumption: %w", err)
	}
	return affected == 1, nil
}

// RevokeApprovalGrant prevents an unconsumed grant from being used.
func (db *DB) RevokeApprovalGrant(ctx context.Context, id string, at time.Time) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	result, err := db.sql.ExecContext(ctx, `
		UPDATE approval_grants SET revoked_at = ?
		WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL
	`, at.UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return false, fmt.Errorf("revoke approval grant: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval grant revocation: %w", err)
	}
	return affected == 1, nil
}

// AppendAuditEntry writes a metadata-only security event. Callers must never
// put content, secret values, or raw credential material in DetailsJSON.
func (db *DB) AppendAuditEntry(ctx context.Context, entry AuditEntry) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Principal) == "" ||
		strings.TrimSpace(entry.Action) == "" || strings.TrimSpace(entry.Decision) == "" {
		return errors.New("audit ID, principal, action and decision are required")
	}
	if entry.DetailsJSON == "" {
		entry.DetailsJSON = "{}"
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(entry.DetailsJSON), &details); err != nil || details == nil {
		return errors.New("audit details must be a JSON object")
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	_, err := db.sql.ExecContext(ctx, `
		INSERT INTO audit_log(
			id, principal, action, resource_type, resource_id, decision, reason,
			destination, operation_digest, conversation_id, turn_id, details_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		entry.ID, entry.Principal, entry.Action, nullableString(entry.ResourceType),
		nullableString(entry.ResourceID), entry.Decision, nullableString(entry.Reason),
		nullableString(entry.Destination), nullableString(entry.OperationDigest),
		nullableString(entry.ConversationID), nullableString(entry.TurnID),
		entry.DetailsJSON, entry.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("append audit entry: %w", err)
	}
	return nil
}

// ListAuditEntries returns metadata-only audit records for administration.
func (db *DB) ListAuditEntries(ctx context.Context, limit int) ([]AuditEntry, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	limit = boundedLimit(limit, 100)
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, principal, action, resource_type, resource_id, decision, reason,
			destination, operation_digest, conversation_id, turn_id, details_json, created_at
		FROM audit_log ORDER BY created_at DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit entries: %w", err)
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var entry AuditEntry
		var resourceType, resourceID, reason, destination, digest, conversation, turn sql.NullString
		var createdAt string
		if err := rows.Scan(
			&entry.ID, &entry.Principal, &entry.Action, &resourceType, &resourceID,
			&entry.Decision, &reason, &destination, &digest, &conversation, &turn,
			&entry.DetailsJSON, &createdAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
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
			return nil, fmt.Errorf("parse audit timestamp: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit entries: %w", err)
	}
	return entries, nil
}

func nullableTimeValue(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}
