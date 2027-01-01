package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

var ErrCaptureFailureNotFound = errors.New("capture failure not found")

type CaptureFailureInput struct {
	ID string
	EventKind string
	Payload []byte
	LastErrorCode string
	NextAttemptAt time.Time
}

type CaptureFailure struct {
	ID string
	EventKind string
	Payload []byte
	Attempts int
	LastErrorCode string
	NextAttemptAt time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

type CaptureHealth struct {
	Pending int
	Retrying int
	Failed int
	Resolved int
	OldestPendingAt *time.Time
	LastFailureAt *time.Time
}

func (db *DB) SaveCaptureFailure(ctx context.Context, input CaptureFailureInput, keyring *security.Keyring) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	input.ID = strings.TrimSpace(input.ID)
	input.EventKind = strings.TrimSpace(input.EventKind)
	input.LastErrorCode = strings.TrimSpace(input.LastErrorCode)
	if input.ID == "" || input.EventKind == "" || len(input.Payload) == 0 {
		return errors.New("capture failure ID, event kind and payload are required")
	}
	if keyring == nil {
		return errors.New("capture failure storage requires the local encryption key")
	}
	if len(input.ID) > 200 || len(input.EventKind) > 100 || len(input.LastErrorCode) > 80 {
		return errors.New("capture failure metadata exceeds its size limit")
	}
	next := input.NextAttemptAt
	if next.IsZero() {
		next = time.Now().UTC().Add(10 * time.Second)
	}
	aad, err := security.AssociatedData("capture_failures", input.ID)
	if err != nil {
		return err
	}
	sealed, err := keyring.Encrypt(input.Payload, aad)
	if err != nil {
		return fmt.Errorf("encrypt failed capture event: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.sql.ExecContext(ctx,
		"INSERT OR IGNORE INTO capture_failures("+
			"id,event_kind,sealed_payload,encryption_key_id,status,attempts,last_error_code,next_attempt_at,lease_until,created_at,updated_at,resolved_at"+
			") VALUES(?,?,?,?, 'pending',0,?,?,NULL,?,?,NULL)",
		input.ID, input.EventKind, sealed, keyring.KeyID(), input.LastErrorCode,
		next.UTC().Format(time.RFC3339Nano), now, now)
	if err != nil {
		return fmt.Errorf("save encrypted capture failure: %w", err)
	}
	return nil
}

func (db *DB) ClaimDueCaptureFailures(ctx context.Context, now time.Time, lease time.Duration, limit int, keyring *security.Keyring) ([]CaptureFailure, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	if keyring == nil {
		return nil, errors.New("capture retries require the local encryption key")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin capture retry claim: %w", err)
	}
	defer tx.Rollback()

	type encryptedRow struct {
		id string
		kind string
		keyID string
		lastError string
		nextAttempt string
		createdAt string
		sealed []byte
		attempts int
	}
	query := "SELECT id,event_kind,sealed_payload,encryption_key_id,attempts,last_error_code,next_attempt_at,created_at "+
		"FROM capture_failures WHERE (status='pending' AND next_attempt_at<=?) "+
		"OR (status='retrying' AND lease_until<=?) ORDER BY next_attempt_at,created_at LIMIT ?"
	rows, err := tx.QueryContext(ctx, query,
		now.UTC().Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, fmt.Errorf("query due capture failures: %w", err)
	}
	encrypted := make([]encryptedRow, 0, limit)
	for rows.Next() {
		var item encryptedRow
		if err := rows.Scan(&item.id,&item.kind,&item.sealed,&item.keyID,&item.attempts,
			&item.lastError,&item.nextAttempt,&item.createdAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read due capture failure: %w", err)
		}
		encrypted = append(encrypted, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate due capture failures: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close due capture failures: %w", err)
	}
	leaseUntil := now.UTC().Add(lease).Format(time.RFC3339Nano)
	leased := make([]encryptedRow, 0, len(encrypted))
	for _, item := range encrypted {
		updated, err := tx.ExecContext(ctx,
			"UPDATE capture_failures SET status='retrying',attempts=attempts+1,lease_until=?,updated_at=? "+
				"WHERE id=? AND ((status='pending' AND next_attempt_at<=?) OR (status='retrying' AND lease_until<=?))",
			leaseUntil, now.UTC().Format(time.RFC3339Nano), item.id,
			now.UTC().Format(time.RFC3339Nano), now.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return nil, fmt.Errorf("lease capture failure: %w", err)
		}
		affected, err := updated.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("check capture failure lease: %w", err)
		}
		if affected == 1 {
			leased = append(leased, item)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit capture retry claim: %w", err)
	}

	claimed := make([]CaptureFailure, 0, len(leased))
	for _, item := range leased {
		aad, err := security.AssociatedData("capture_failures", item.id)
		if err != nil {
			_ = db.FinishCaptureFailure(ctx,item.id,false,"payload_unavailable",now,1)
			continue
		}
		plain, err := keyring.Decrypt(item.keyID,item.sealed,aad)
		if err != nil {
			_ = db.FinishCaptureFailure(ctx,item.id,false,"payload_unavailable",now,1)
			continue
		}
		createdAt, err := parseCaptureFailureTime(item.createdAt)
		if err != nil {
			_ = db.FinishCaptureFailure(ctx,item.id,false,"metadata_unavailable",now,1)
			continue
		}
		nextAttempt, err := parseCaptureFailureTime(item.nextAttempt)
		if err != nil {
			_ = db.FinishCaptureFailure(ctx,item.id,false,"metadata_unavailable",now,1)
			continue
		}
		claimed = append(claimed,CaptureFailure{
			ID:item.id,EventKind:item.kind,Payload:plain,Attempts:item.attempts+1,
			LastErrorCode:item.lastError,NextAttemptAt:nextAttempt,
			CreatedAt:createdAt,UpdatedAt:now.UTC(),
		})
	}
	return claimed,nil
}

// ResolveCaptureFailure clears a previously queued retry after an ordinary
// capture path succeeds. It is intentionally safe when no queued row exists.
func (db *DB) ResolveCaptureFailure(ctx context.Context, id string) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	_, err := db.sql.ExecContext(ctx,
		"UPDATE capture_failures SET status='resolved',sealed_payload=X'',encryption_key_id='',last_error_code='',lease_until=NULL,resolved_at=?,updated_at=? WHERE id=? AND status<>'resolved'",
		time.Now().UTC().Format(time.RFC3339Nano),
		time.Now().UTC().Format(time.RFC3339Nano), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("resolve queued capture failure: %w", err)
	}
	return nil
}

func (db *DB) FinishCaptureFailure(ctx context.Context, id string, succeeded bool, errorCode string, nextAttempt time.Time, maxAttempts int) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("capture failure ID is required")
	}
	now := time.Now().UTC()
	if succeeded {
		result,err:=db.sql.ExecContext(ctx,
			"UPDATE capture_failures SET status='resolved',sealed_payload=X'',encryption_key_id='',last_error_code='',lease_until=NULL,resolved_at=?,updated_at=? WHERE id=? AND status='retrying'",
			now.Format(time.RFC3339Nano),now.Format(time.RFC3339Nano),id)
		if err!=nil{return fmt.Errorf("resolve capture failure: %w",err)}
		affected,err:=result.RowsAffected()
		if err!=nil{return fmt.Errorf("check capture failure resolution: %w",err)}
		if affected==0{return ErrCaptureFailureNotFound}
		return nil
	}
	if maxAttempts<=0 { maxAttempts=5 }
	if errorCode=="" || len(errorCode)>80 { errorCode="capture_retry_failed" }
	if nextAttempt.IsZero(){nextAttempt=now.Add(time.Minute)}
	result,err:=db.sql.ExecContext(ctx,
		"UPDATE capture_failures SET status=CASE WHEN attempts>=? THEN 'failed' ELSE 'pending' END,last_error_code=?,next_attempt_at=?,lease_until=NULL,updated_at=? WHERE id=? AND status='retrying'",
		maxAttempts,errorCode,nextAttempt.UTC().Format(time.RFC3339Nano),now.Format(time.RFC3339Nano),id)
	if err!=nil{return fmt.Errorf("finish failed capture retry: %w",err)}
	affected,err:=result.RowsAffected()
	if err!=nil{return fmt.Errorf("check failed capture retry: %w",err)}
	if affected==0{return ErrCaptureFailureNotFound}
	return nil
}

// RequeueFailedCaptureFailures resets terminal failures for an explicit
// operator-requested retry after the underlying problem has been addressed.
func (db *DB) RequeueFailedCaptureFailures(ctx context.Context) (int64, error) {
	if db == nil || db.sql == nil {
		return 0, errors.New("database is not open")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.sql.ExecContext(ctx,
		"UPDATE capture_failures SET status='pending',attempts=0,last_error_code='manual_retry',next_attempt_at=?,lease_until=NULL,resolved_at=NULL,updated_at=? WHERE status='failed'",
		now, now)
	if err != nil {
		return 0, fmt.Errorf("requeue terminal capture failures: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count requeued capture failures: %w", err)
	}
	return count, nil
}

func (db *DB) CaptureHealth(ctx context.Context) (CaptureHealth,error) {
	if db==nil || db.sql==nil{return CaptureHealth{},errors.New("database is not open")}
	var result CaptureHealth
	if err:=db.sql.QueryRowContext(ctx,
		"SELECT COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0),"+
		"COALESCE(SUM(CASE WHEN status='retrying' THEN 1 ELSE 0 END),0),"+
		"COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0),"+
		"COALESCE(SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END),0) FROM capture_failures").
		Scan(&result.Pending,&result.Retrying,&result.Failed,&result.Resolved);err!=nil{
		return CaptureHealth{},fmt.Errorf("read capture health counts: %w",err)
	}
	var oldest,latest sql.NullString
	if err:=db.sql.QueryRowContext(ctx,
		"SELECT MIN(CASE WHEN status IN ('pending','retrying') THEN created_at END),MAX(CASE WHEN status IN ('pending','retrying','failed') THEN updated_at END) FROM capture_failures").
		Scan(&oldest,&latest);err!=nil{
		return CaptureHealth{},fmt.Errorf("read capture health timestamps: %w",err)
	}
	if oldest.Valid{
		value,err:=parseCaptureFailureTime(oldest.String);if err!=nil{return CaptureHealth{},fmt.Errorf("parse oldest capture failure time: %w",err)}
		result.OldestPendingAt=&value
	}
	if latest.Valid{
		value,err:=parseCaptureFailureTime(latest.String);if err!=nil{return CaptureHealth{},fmt.Errorf("parse latest capture failure time: %w",err)}
		result.LastFailureAt=&value
	}
	return result,nil
}

func parseCaptureFailureTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}
