package storage

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ApprovalRequestRecord struct {
	ID                       string
	Principal                string
	Action                   string
	ResourceType             string
	ResourceID               string
	Classification           string
	Destination              string
	Purpose                  string
	Tool                     string
	OperationDigest          string
	ConversationID           string
	TurnID                   string
	SealedOperation          []byte
	EncryptionKeyID          string
	Status                   string
	CreatedAt                time.Time
	ExpiresAt                time.Time
	DecidedAt                *time.Time
	DecidedBy                string
	DecisionProof            string
	NotificationAttemptedAt  *time.Time
	TelegramMessageID        *int64
}

// CreateApprovalRequest stores an encrypted operation for owner review. The
// operation payload is deliberately absent from ordinary SQLite text columns.
func (db *DB) CreateApprovalRequest(ctx context.Context, request ApprovalRequestRecord) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	request.ID = strings.TrimSpace(request.ID)
	request.Principal = strings.TrimSpace(request.Principal)
	request.Action = strings.TrimSpace(request.Action)
	request.ResourceType = strings.TrimSpace(request.ResourceType)
	request.ResourceID = strings.TrimSpace(request.ResourceID)
	request.Classification = strings.TrimSpace(request.Classification)
	request.Tool = strings.TrimSpace(request.Tool)
	request.OperationDigest = strings.ToLower(strings.TrimSpace(request.OperationDigest))
	request.ConversationID = strings.TrimSpace(request.ConversationID)
	request.TurnID = strings.TrimSpace(request.TurnID)
	request.EncryptionKeyID = strings.TrimSpace(request.EncryptionKeyID)
	if request.ID == "" || request.Principal == "" || request.Action == "" ||
		request.ResourceType == "" || request.OperationDigest == "" ||
		request.ConversationID == "" || request.EncryptionKeyID == "" ||
		len(request.SealedOperation) == 0 {
		return errors.New("approval request identity, scope, encrypted operation and key ID are required")
	}
	digest, err := hex.DecodeString(request.OperationDigest)
	if err != nil || len(digest) != 32 {
		return errors.New("approval request operation digest must be a SHA-256 hex digest")
	}
	if request.Classification != "normal" && request.Classification != "sensitive" {
		return errors.New("approval requests cannot contain secret-classified operations")
	}
	if request.CreatedAt.IsZero() || request.ExpiresAt.IsZero() ||
		!request.ExpiresAt.After(request.CreatedAt) {
		return errors.New("approval request expiry must be after its creation time")
	}

	_, err = db.sql.ExecContext(ctx, `
		INSERT INTO approval_requests(
			id, principal, action, resource_type, resource_id, classification,
			destination, purpose, tool, operation_digest, conversation_id, turn_id,
			sealed_operation, encryption_key_id, status, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
	`,
		request.ID, request.Principal, request.Action, request.ResourceType,
		nullableString(request.ResourceID), request.Classification,
		nullableString(request.Destination), nullableString(request.Purpose),
		nullableString(request.Tool), request.OperationDigest, request.ConversationID,
		nullableString(request.TurnID), request.SealedOperation, request.EncryptionKeyID,
		request.CreatedAt.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
		request.ExpiresAt.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
	)
	if err != nil {
		return fmt.Errorf("create approval request: %w", err)
	}
	return nil
}

// GetApprovalRequest returns a request's current state and encrypted payload.
func (db *DB) GetApprovalRequest(ctx context.Context, id string) (ApprovalRequestRecord, error) {
	if db == nil || db.sql == nil {
		return ApprovalRequestRecord{}, errors.New("database is not open")
	}
	var request ApprovalRequestRecord
	var resourceID, destination, purpose, tool, turnID, decidedBy sql.NullString
	var decidedAt, decidedProof, notificationAttemptedAt sql.NullString
	var telegramMessageID sql.NullInt64
	var createdAt, expiresAt string
	err := db.sql.QueryRowContext(ctx, `
		SELECT id, principal, action, resource_type, resource_id, classification,
			destination, purpose, tool, operation_digest, conversation_id, turn_id,
			sealed_operation, encryption_key_id, status, created_at, expires_at,
			decided_at, decided_by, decision_proof, notification_attempted_at, telegram_message_id
		FROM approval_requests WHERE id = ?
	`, id).Scan(
		&request.ID, &request.Principal, &request.Action, &request.ResourceType,
		&resourceID, &request.Classification, &destination, &purpose, &tool,
		&request.OperationDigest, &request.ConversationID, &turnID,
		&request.SealedOperation, &request.EncryptionKeyID, &request.Status,
		&createdAt, &expiresAt, &decidedAt, &decidedBy, &decidedProof,
		&notificationAttemptedAt, &telegramMessageID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequestRecord{}, fmt.Errorf("approval request %q was not found", id)
		}
		return ApprovalRequestRecord{}, fmt.Errorf("read approval request: %w", err)
	}
	request.ResourceID = resourceID.String
	request.Destination = destination.String
	request.Purpose = purpose.String
	request.Tool = tool.String
	request.TurnID = turnID.String
	request.DecidedBy = decidedBy.String
	request.DecisionProof = decidedProof.String
	request.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return ApprovalRequestRecord{}, fmt.Errorf("parse approval request creation time: %w", err)
	}
	request.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return ApprovalRequestRecord{}, fmt.Errorf("parse approval request expiry: %w", err)
	}
	if decidedAt.Valid {
		parsed, parseErr := time.Parse(time.RFC3339Nano, decidedAt.String)
		if parseErr != nil {
			return ApprovalRequestRecord{}, fmt.Errorf("parse approval decision time: %w", parseErr)
		}
		request.DecidedAt = &parsed
	}
	if notificationAttemptedAt.Valid {
		parsed, parseErr := time.Parse(time.RFC3339Nano, notificationAttemptedAt.String)
		if parseErr != nil {
			return ApprovalRequestRecord{}, fmt.Errorf("parse approval notification time: %w", parseErr)
		}
		request.NotificationAttemptedAt = &parsed
	}
	if telegramMessageID.Valid {
		value := telegramMessageID.Int64
		request.TelegramMessageID = &value
	}
	return request, nil
}

// ListApprovalRequestsForNotification returns pending requests that have not
// been delivered, or whose last delivery attempt is old enough to retry.
func (db *DB) ListApprovalRequestsForNotification(
	ctx context.Context,
	at time.Time,
	retryAfter time.Duration,
	limit int,
) ([]ApprovalRequestRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	if retryAfter < 0 {
		retryAfter = 0
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	retryBefore := at.UTC().Add(-retryAfter).Format("2006-01-02T15:04:05.000000000Z07:00")
	rows, err := db.sql.QueryContext(ctx, `
		SELECT id, principal, action, resource_type, resource_id, classification,
			destination, purpose, tool, operation_digest, conversation_id, turn_id,
			sealed_operation, encryption_key_id, status, created_at, expires_at,
			notification_attempted_at
		FROM approval_requests
		WHERE status = 'pending' AND expires_at > ?
			AND telegram_message_id IS NULL
			AND (notification_attempted_at IS NULL OR notification_attempted_at <= ?)
		ORDER BY created_at ASC LIMIT ?
	`, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), retryBefore, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending approval notifications: %w", err)
	}
	defer rows.Close()

	var requests []ApprovalRequestRecord
	for rows.Next() {
		var request ApprovalRequestRecord
		var resourceID, destination, purpose, tool, turnID sql.NullString
		var notificationAttemptedAt sql.NullString
		var createdAt, expiresAt string
		if err := rows.Scan(
			&request.ID, &request.Principal, &request.Action, &request.ResourceType,
			&resourceID, &request.Classification, &destination, &purpose, &tool,
			&request.OperationDigest, &request.ConversationID, &turnID,
			&request.SealedOperation, &request.EncryptionKeyID, &request.Status,
			&createdAt, &expiresAt, &notificationAttemptedAt,
		); err != nil {
			return nil, fmt.Errorf("scan pending approval notification: %w", err)
		}
		request.ResourceID = resourceID.String
		request.Destination = destination.String
		request.Purpose = purpose.String
		request.Tool = tool.String
		request.TurnID = turnID.String
		request.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse approval request creation time: %w", err)
		}
		request.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse approval request expiry: %w", err)
		}
		if notificationAttemptedAt.Valid {
			parsed, parseErr := time.Parse(time.RFC3339Nano, notificationAttemptedAt.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse notification attempt time: %w", parseErr)
			}
			request.NotificationAttemptedAt = &parsed
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approval notifications: %w", err)
	}
	return requests, nil
}

// MarkApprovalNotificationAttempt records a delivery attempt. A nil message ID
// means Telegram did not accept the message, so a later retry may be attempted.
func (db *DB) MarkApprovalNotificationAttempt(
	ctx context.Context,
	id string,
	at time.Time,
	messageID *int64,
) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	result, err := db.sql.ExecContext(ctx, `
		UPDATE approval_requests
		SET notification_attempted_at = ?,
			telegram_message_id = COALESCE(?, telegram_message_id)
		WHERE id = ? AND status = 'pending' AND expires_at > ?
			AND telegram_message_id IS NULL
	`, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), nullableInt64(messageID), id,
		at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
	if err != nil {
		return false, fmt.Errorf("record approval notification attempt: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval notification attempt: %w", err)
	}
	return affected == 1, nil
}

// DecideApprovalRequest atomically records the owner's decision and an
// audit event. A callback cannot change a request twice or after expiry.
func (db *DB) DecideApprovalRequest(
	ctx context.Context,
	id, status, decidedBy, auditID, decisionProof, expectedDigest string,
	at time.Time,
) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	if status != "approved" && status != "rejected" {
		return false, errors.New("approval decision must be approved or rejected")
	}
	if strings.TrimSpace(id) == "" || strings.TrimSpace(decidedBy) == "" ||
		strings.TrimSpace(auditID) == "" || strings.TrimSpace(decisionProof) == "" ||
		strings.TrimSpace(expectedDigest) == "" || at.IsZero() {
		return false, errors.New("approval decision identity and timestamp are required")
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin approval decision: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var digest string
	err = tx.QueryRowContext(ctx, `
		SELECT operation_digest FROM approval_requests
		WHERE id = ? AND status = 'pending' AND expires_at > ?
	`, id, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read approval request for decision: %w", err)
	}
	if digest != expectedDigest {
		return false, nil
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE approval_requests
		SET status = ?, decided_at = ?, decided_by = ?, decision_proof = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ? AND operation_digest = ?
	`, status, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), decidedBy,
		decisionProof, id, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), expectedDigest)
	if err != nil {
		return false, fmt.Errorf("update approval request decision: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval decision update: %w", err)
	}
	if affected != 1 {
		return false, nil
	}

	auditDecision := "success"
	reason := "owner approved one pending operation"
	if status == "rejected" {
		auditDecision = "deny"
		reason = "owner rejected one pending operation"
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_log(
			id, principal, action, resource_type, decision, reason,
			operation_digest, details_json, created_at
		) VALUES (?, 'admin', 'telegram_approval_decision', 'approval_request', ?, ?, ?, ?, ?)
	`, auditID, auditDecision, reason, digest,
		`{"channel":"telegram","scope":"one_operation"}`,
		at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
	if err != nil {
		return false, fmt.Errorf("audit Telegram approval decision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit Telegram approval decision: %w", err)
	}
	return true, nil
}

// ExpireApprovalRequest closes a still-pending request after its deadline.
func (db *DB) ExpireApprovalRequest(ctx context.Context, id, auditID string, at time.Time) (bool, error) {
	if db == nil || db.sql == nil {
		return false, errors.New("database is not open")
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin approval expiry: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var digest string
	err = tx.QueryRowContext(ctx, `
		SELECT operation_digest FROM approval_requests
		WHERE id = ? AND status = 'pending' AND expires_at <= ?
	`, id, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read approval request for expiry: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE approval_requests
		SET status = 'expired', decided_at = ?, decided_by = 'system'
		WHERE id = ? AND status = 'pending' AND expires_at <= ?
	`, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), id, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
	if err != nil {
		return false, fmt.Errorf("expire approval request: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval expiry: %w", err)
	}
	if affected != 1 {
		return false, nil
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_log(
			id, principal, action, resource_type, decision, reason,
			operation_digest, details_json, created_at
		) VALUES (?, 'system', 'telegram_approval_expired', 'approval_request', 'failure',
			'owner approval was not received before expiry', ?,
			'{"channel":"telegram","scope":"one_operation"}', ?)
	`, auditID, digest, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
	if err != nil {
		return false, fmt.Errorf("audit Telegram approval expiry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit Telegram approval expiry: %w", err)
	}
	return true, nil
}

func nullableInt64(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}
