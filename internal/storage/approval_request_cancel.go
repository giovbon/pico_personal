package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// CancelApprovalRequest closes a pending request when its waiting hook ends
// before the request deadline. A later Telegram callback will be a no-op.
func (db *DB) CancelApprovalRequest(ctx context.Context, id, auditID string, at time.Time) (bool, error) {
	if db == nil || db.sql == nil {
		return false, fmt.Errorf("database is not open")
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin approval cancellation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var digest string
	err = tx.QueryRowContext(ctx, `
		SELECT operation_digest FROM approval_requests
		WHERE id = ? AND status = 'pending'
	`, id).Scan(&digest)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read approval request for cancellation: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE approval_requests
		SET status = 'cancelled', decided_at = ?, decided_by = 'system'
		WHERE id = ? AND status = 'pending'
	`, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"), id)
	if err != nil {
		return false, fmt.Errorf("cancel approval request: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check approval cancellation: %w", err)
	}
	if affected != 1 {
		return false, nil
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_log(
			id, principal, action, resource_type, decision, reason,
			operation_digest, details_json, created_at
		) VALUES (?, 'system', 'telegram_approval_cancelled', 'approval_request', 'failure',
			'approval wait ended before the owner decision', ?,
			'{"channel":"telegram","scope":"one_operation"}', ?)
	`, auditID, digest, at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
	if err != nil {
		return false, fmt.Errorf("audit Telegram approval cancellation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit Telegram approval cancellation: %w", err)
	}
	return true, nil
}
