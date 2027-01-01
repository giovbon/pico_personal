package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

var (
	ErrDocumentNotFound = errors.New("document not found")
	ErrTaskNotFound = errors.New("task not found")
)

type DocumentInput struct {
	ID string
	Title string
	Folder string
	Content string
	Classification string
	AgentAccess string
	SourceToolRunID string
}

type DocumentRecord struct {
	ID string
	Title string
	Folder string
	Content string
	Classification string
	AgentAccess string
	ContentHash string
	SourceToolRunID string
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}

type DocumentFilter struct {
	Folder string
	IncludeDeleted bool
	ExcludeSecret bool
	Limit int
	Offset int
}

type sealedDocument struct {
	Title string
	Folder string
	Content string
}

type contentRowScanner interface {
	Scan(dest ...any) error
}

const documentColumns = "id, title, folder, content, classification, agent_access, content_hash, source_tool_run_id, sealed_payload, encryption_key_id, created_at, updated_at, deleted_at"

func (db *DB) CreateDocument(ctx context.Context, input DocumentInput, keyring *security.Keyring) (DocumentRecord, error) {
	if db == nil || db.sql == nil {
		return DocumentRecord{}, errors.New("database is not open")
	}
	input.ID = strings.TrimSpace(input.ID)
	input.Title = strings.TrimSpace(input.Title)
	if input.ID == "" || input.Title == "" {
		return DocumentRecord{}, errors.New("document ID and title are required")
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil {
		return DocumentRecord{}, err
	}
	title, folder, content := input.Title, strings.TrimSpace(input.Folder), input.Content
	var sealed []byte
	var keyID any
	var contentHash any
	if classification != "normal" {
		if keyring == nil {
			return DocumentRecord{}, errors.New("refusing to store a sensitive document without an encryption key")
		}
		payload, err := json.Marshal(sealedDocument{Title: title, Folder: folder, Content: content})
		if err != nil {
			return DocumentRecord{}, fmt.Errorf("encode encrypted document: %w", err)
		}
		aad, err := security.AssociatedData("documents", input.ID)
		if err != nil {
			return DocumentRecord{}, err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return DocumentRecord{}, fmt.Errorf("encrypt document: %w", err)
		}
		title, folder, content = "", "", ""
		keyID = keyring.KeyID()
	} else {
		sum := sha256.Sum256([]byte(content))
		contentHash = hex.EncodeToString(sum[:])
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.sql.ExecContext(ctx, "INSERT INTO documents(id,title,folder,content,classification,agent_access,content_hash,source_tool_run_id,sealed_payload,encryption_key_id,created_at,updated_at,deleted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?, ?,NULL)",
		input.ID, nullableString(title), nullableString(folder), nullableString(content), classification, access,
		contentHash, nullableString(input.SourceToolRunID), nullableBytes(sealed), keyID, now, now)
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("create document: %w", err)
	}
	return db.GetDocument(ctx, input.ID, keyring)
}

func (db *DB) GetDocument(ctx context.Context, id string, keyring *security.Keyring) (DocumentRecord, error) {
	if db == nil || db.sql == nil {
		return DocumentRecord{}, errors.New("database is not open")
	}
	record, err := scanDocumentContent(db.sql.QueryRowContext(ctx, "SELECT "+documentColumns+" FROM documents WHERE id=? AND deleted_at IS NULL", id), keyring)
	if errors.Is(err, sql.ErrNoRows) {
		return DocumentRecord{}, ErrDocumentNotFound
	}
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("get document: %w", err)
	}
	return record, nil
}

func (db *DB) UpdateDocument(ctx context.Context, input DocumentInput, keyring *security.Keyring) (DocumentRecord, error) {
	if db == nil || db.sql == nil {
		return DocumentRecord{}, errors.New("database is not open")
	}
	input.ID = strings.TrimSpace(input.ID)
	input.Title = strings.TrimSpace(input.Title)
	if input.ID == "" || input.Title == "" {
		return DocumentRecord{}, errors.New("document ID and title are required")
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil {
		return DocumentRecord{}, err
	}
	title, folder, content := input.Title, strings.TrimSpace(input.Folder), input.Content
	var sealed []byte
	var keyID any
	var contentHash any
	if classification != "normal" {
		if keyring == nil {
			return DocumentRecord{}, errors.New("refusing to store a sensitive document without an encryption key")
		}
		payload, err := json.Marshal(sealedDocument{Title: title, Folder: folder, Content: content})
		if err != nil {
			return DocumentRecord{}, fmt.Errorf("encode encrypted document: %w", err)
		}
		aad, err := security.AssociatedData("documents", input.ID)
		if err != nil {
			return DocumentRecord{}, err
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return DocumentRecord{}, fmt.Errorf("encrypt document: %w", err)
		}
		title, folder, content = "", "", ""
		keyID = keyring.KeyID()
	} else {
		sum := sha256.Sum256([]byte(content))
		contentHash = hex.EncodeToString(sum[:])
	}
	result, err := db.sql.ExecContext(ctx, "UPDATE documents SET title=?,folder=?,content=?,classification=?,agent_access=?,content_hash=?,source_tool_run_id=?,sealed_payload=?,encryption_key_id=?,updated_at=? WHERE id=? AND deleted_at IS NULL",
		nullableString(title), nullableString(folder), nullableString(content), classification, access,
		contentHash, nullableString(input.SourceToolRunID), nullableBytes(sealed), keyID,
		time.Now().UTC().Format(time.RFC3339Nano), input.ID)
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("update document: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return DocumentRecord{}, fmt.Errorf("check document update: %w", err)
	}
	if affected == 0 {
		return DocumentRecord{}, ErrDocumentNotFound
	}
	return db.GetDocument(ctx, input.ID, keyring)
}

// DeleteDocument is a soft delete; the FTS trigger removes the row from search.
func (db *DB) DeleteDocument(ctx context.Context, id string) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := db.sql.ExecContext(ctx, "UPDATE documents SET deleted_at=?,updated_at=? WHERE id=? AND deleted_at IS NULL", now, now, id)
	if err != nil {
		return fmt.Errorf("delete document: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check document delete: %w", err)
	}
	if affected == 0 {
		return ErrDocumentNotFound
	}
	return nil
}

func (db *DB) ListDocuments(ctx context.Context, filter DocumentFilter, keyring *security.Keyring) ([]DocumentRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	limit, offset, err := normalizeContentPage(filter.Limit, filter.Offset)
	if err != nil {
		return nil, err
	}
	rows, err := db.sql.QueryContext(ctx, "SELECT "+documentColumns+" FROM documents WHERE (?='' OR folder=?) AND (?=1 OR deleted_at IS NULL) AND (?=0 OR classification <> 'secret') ORDER BY updated_at DESC,id LIMIT ? OFFSET ?",
		filter.Folder, filter.Folder, boolInt(filter.IncludeDeleted), boolInt(filter.ExcludeSecret), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list documents: %w", err)
	}
	defer rows.Close()
	records := make([]DocumentRecord, 0)
	for rows.Next() {
		record, err := scanDocumentContent(rows, keyring)
		if err != nil {
			return nil, fmt.Errorf("read document row: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate documents: %w", err)
	}
	return records, nil
}

func scanDocumentContent(row contentRowScanner, keyring *security.Keyring) (DocumentRecord, error) {
	var record DocumentRecord
	var title, folder, content, hash, sourceID, createdAt, updatedAt, deletedAt, keyID sql.NullString
	var sealed []byte
	if err := row.Scan(&record.ID, &title, &folder, &content, &record.Classification, &record.AgentAccess,
		&hash, &sourceID, &sealed, &keyID, &createdAt, &updatedAt, &deletedAt); err != nil {
		return DocumentRecord{}, err
	}
	if record.Classification == "normal" {
		record.Title, record.Folder, record.Content, record.ContentHash = title.String, folder.String, content.String, hash.String
	} else {
		if keyring == nil || !keyID.Valid || len(sealed) == 0 {
			return DocumentRecord{}, errors.New("encrypted document requires its local encryption key")
		}
		aad, err := security.AssociatedData("documents", record.ID)
		if err != nil {
			return DocumentRecord{}, err
		}
		plain, err := keyring.Decrypt(keyID.String, sealed, aad)
		if err != nil {
			return DocumentRecord{}, fmt.Errorf("decrypt document: %w", err)
		}
		var payload sealedDocument
		if err := json.Unmarshal(plain, &payload); err != nil {
			return DocumentRecord{}, fmt.Errorf("decode encrypted document: %w", err)
		}
		record.Title, record.Folder, record.Content = payload.Title, payload.Folder, payload.Content
	}
	record.SourceToolRunID = sourceID.String
	var err error
	record.CreatedAt, err = parseContentTime(createdAt.String)
	if err != nil { return DocumentRecord{}, fmt.Errorf("parse document creation time: %w", err) }
	record.UpdatedAt, err = parseContentTime(updatedAt.String)
	if err != nil { return DocumentRecord{}, fmt.Errorf("parse document update time: %w", err) }
	if deletedAt.Valid {
		value, err := parseContentTime(deletedAt.String)
		if err != nil { return DocumentRecord{}, fmt.Errorf("parse document deletion time: %w", err) }
		record.DeletedAt = &value
	}
	return record, nil
}

type TaskInput struct {
	ID string
	Title string
	Details string
	Status string
	DueAt time.Time
	CompletedAt time.Time
	SourceEventID string
	Classification string
	AgentAccess string
}

type TaskRecord struct {
	ID string
	Title string
	Details string
	Status string
	DueAt *time.Time
	CompletedAt *time.Time
	SourceEventID string
	Classification string
	AgentAccess string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type TaskFilter struct {
	Status string
	ExcludeSecret bool
	Limit int
	Offset int
}

type sealedTask struct {
	Title string
	Details string
	DueAt string
}

const taskColumns = "id,title,details,status,due_at,completed_at,source_event_id,classification,agent_access,sealed_payload,encryption_key_id,created_at,updated_at"

func (db *DB) CreateTask(ctx context.Context, input TaskInput, keyring *security.Keyring) (TaskRecord, error) {
	if db == nil || db.sql == nil { return TaskRecord{}, errors.New("database is not open") }
	input.ID, input.Title = strings.TrimSpace(input.ID), strings.TrimSpace(input.Title)
	if input.ID == "" || input.Title == "" { return TaskRecord{}, errors.New("task ID and title are required") }
	if input.Status == "" { input.Status = "open" }
	if err := validateContentTaskStatus(input.Status); err != nil { return TaskRecord{}, err }
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil { return TaskRecord{}, err }
	if input.Status == "completed" && input.CompletedAt.IsZero() { input.CompletedAt = time.Now().UTC() }
	if input.Status != "completed" { input.CompletedAt = time.Time{} }
	title, details, dueAt := input.Title, input.Details, nullableTime(input.DueAt)
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil { return TaskRecord{}, errors.New("refusing to store a sensitive task without an encryption key") }
		payload := sealedTask{Title:title, Details:details}
		if !input.DueAt.IsZero() { payload.DueAt = input.DueAt.UTC().Format(time.RFC3339Nano) }
		encoded, err := json.Marshal(payload)
		if err != nil { return TaskRecord{}, fmt.Errorf("encode encrypted task: %w", err) }
		aad, err := security.AssociatedData("tasks", input.ID)
		if err != nil { return TaskRecord{}, err }
		sealed, err = keyring.Encrypt(encoded, aad)
		if err != nil { return TaskRecord{}, fmt.Errorf("encrypt task: %w", err) }
		title, details, dueAt, keyID = "", "", nil, keyring.KeyID()
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.sql.ExecContext(ctx, "INSERT INTO tasks(id,title,details,status,due_at,completed_at,source_event_id,classification,agent_access,sealed_payload,encryption_key_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
		input.ID, nullableString(title), nullableString(details), input.Status, dueAt,
		nullableTime(input.CompletedAt), nullableString(input.SourceEventID), classification, access,
		nullableBytes(sealed), keyID, now, now)
	if err != nil { return TaskRecord{}, fmt.Errorf("create task: %w", err) }
	return db.GetTask(ctx, input.ID, keyring)
}

func (db *DB) GetTask(ctx context.Context, id string, keyring *security.Keyring) (TaskRecord, error) {
	if db == nil || db.sql == nil { return TaskRecord{}, errors.New("database is not open") }
	record, err := scanContentTask(db.sql.QueryRowContext(ctx, "SELECT "+taskColumns+" FROM tasks WHERE id=?", id), keyring)
	if errors.Is(err, sql.ErrNoRows) { return TaskRecord{}, ErrTaskNotFound }
	if err != nil { return TaskRecord{}, fmt.Errorf("get task: %w", err) }
	return record, nil
}

func (db *DB) UpdateTask(ctx context.Context, input TaskInput, keyring *security.Keyring) (TaskRecord, error) {
	if db == nil || db.sql == nil { return TaskRecord{}, errors.New("database is not open") }
	input.ID, input.Title = strings.TrimSpace(input.ID), strings.TrimSpace(input.Title)
	if input.ID == "" || input.Title == "" { return TaskRecord{}, errors.New("task ID and title are required") }
	if err := validateContentTaskStatus(input.Status); err != nil { return TaskRecord{}, err }
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil { return TaskRecord{}, err }
	if input.Status == "completed" && input.CompletedAt.IsZero() { input.CompletedAt = time.Now().UTC() }
	if input.Status != "completed" { input.CompletedAt = time.Time{} }
	title, details, dueAt := input.Title, input.Details, nullableTime(input.DueAt)
	var sealed []byte
	var keyID any
	if classification != "normal" {
		if keyring == nil { return TaskRecord{}, errors.New("refusing to store a sensitive task without an encryption key") }
		payload := sealedTask{Title:title, Details:details}
		if !input.DueAt.IsZero() { payload.DueAt = input.DueAt.UTC().Format(time.RFC3339Nano) }
		encoded, err := json.Marshal(payload)
		if err != nil { return TaskRecord{}, fmt.Errorf("encode encrypted task: %w", err) }
		aad, err := security.AssociatedData("tasks", input.ID)
		if err != nil { return TaskRecord{}, err }
		sealed, err = keyring.Encrypt(encoded, aad)
		if err != nil { return TaskRecord{}, fmt.Errorf("encrypt task: %w", err) }
		title, details, dueAt, keyID = "", "", nil, keyring.KeyID()
	}
	result, err := db.sql.ExecContext(ctx, "UPDATE tasks SET title=?,details=?,status=?,due_at=?,completed_at=?,source_event_id=?,classification=?,agent_access=?,sealed_payload=?,encryption_key_id=?,updated_at=? WHERE id=?",
		nullableString(title), nullableString(details), input.Status, dueAt, nullableTime(input.CompletedAt),
		nullableString(input.SourceEventID), classification, access, nullableBytes(sealed), keyID,
		time.Now().UTC().Format(time.RFC3339Nano), input.ID)
	if err != nil { return TaskRecord{}, fmt.Errorf("update task: %w", err) }
	affected, err := result.RowsAffected()
	if err != nil { return TaskRecord{}, fmt.Errorf("check task update: %w", err) }
	if affected == 0 { return TaskRecord{}, ErrTaskNotFound }
	return db.GetTask(ctx, input.ID, keyring)
}

// ArchiveTask preserves the task and its history while taking it out of active work.
func (db *DB) ArchiveTask(ctx context.Context, id string) error {
	if db == nil || db.sql == nil { return errors.New("database is not open") }
	result, err := db.sql.ExecContext(ctx, "UPDATE tasks SET status='archived',completed_at=NULL,updated_at=? WHERE id=? AND status<>'archived'",
		time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil { return fmt.Errorf("archive task: %w", err) }
	affected, err := result.RowsAffected()
	if err != nil { return fmt.Errorf("check task archive: %w", err) }
	if affected == 0 { return ErrTaskNotFound }
	return nil
}

func (db *DB) ListTasks(ctx context.Context, filter TaskFilter, keyring *security.Keyring) ([]TaskRecord, error) {
	if db == nil || db.sql == nil { return nil, errors.New("database is not open") }
	if filter.Status != "" {
		if err := validateContentTaskStatus(filter.Status); err != nil { return nil, err }
	}
	limit, offset, err := normalizeContentPage(filter.Limit, filter.Offset)
	if err != nil { return nil, err }
	rows, err := db.sql.QueryContext(ctx, "SELECT "+taskColumns+" FROM tasks WHERE (?='' OR status=?) AND (?=0 OR classification <> 'secret') ORDER BY CASE WHEN due_at IS NULL THEN 1 ELSE 0 END,due_at,created_at DESC LIMIT ? OFFSET ?",
		filter.Status, filter.Status, boolInt(filter.ExcludeSecret), limit, offset)
	if err != nil { return nil, fmt.Errorf("list tasks: %w", err) }
	defer rows.Close()
	records := make([]TaskRecord, 0)
	for rows.Next() {
		record, err := scanContentTask(rows, keyring)
		if err != nil { return nil, fmt.Errorf("read task row: %w", err) }
		records = append(records, record)
	}
	if err := rows.Err(); err != nil { return nil, fmt.Errorf("iterate tasks: %w", err) }
	return records, nil
}

func scanContentTask(row contentRowScanner, keyring *security.Keyring) (TaskRecord, error) {
	var record TaskRecord
	var title, details, dueAt, completedAt, sourceID, keyID sql.NullString
	var sealed []byte
	var createdAt, updatedAt string
	if err := row.Scan(&record.ID, &title, &details, &record.Status, &dueAt, &completedAt,
		&sourceID, &record.Classification, &record.AgentAccess, &sealed, &keyID, &createdAt, &updatedAt); err != nil {
		return TaskRecord{}, err
	}
	if record.Classification == "normal" {
		record.Title, record.Details = title.String, details.String
		if dueAt.Valid {
			value, err := parseContentTime(dueAt.String)
			if err != nil { return TaskRecord{}, fmt.Errorf("parse task due date: %w", err) }
			record.DueAt = &value
		}
	} else {
		if keyring == nil || !keyID.Valid || len(sealed) == 0 { return TaskRecord{}, errors.New("encrypted task requires its local encryption key") }
		aad, err := security.AssociatedData("tasks", record.ID)
		if err != nil { return TaskRecord{}, err }
		plain, err := keyring.Decrypt(keyID.String, sealed, aad)
		if err != nil { return TaskRecord{}, fmt.Errorf("decrypt task: %w", err) }
		var payload sealedTask
		if err := json.Unmarshal(plain, &payload); err != nil { return TaskRecord{}, fmt.Errorf("decode encrypted task: %w", err) }
		record.Title, record.Details = payload.Title, payload.Details
		if payload.DueAt != "" {
			value, err := parseContentTime(payload.DueAt)
			if err != nil { return TaskRecord{}, fmt.Errorf("parse encrypted task due date: %w", err) }
			record.DueAt = &value
		}
	}
	if completedAt.Valid {
		value, err := parseContentTime(completedAt.String)
		if err != nil { return TaskRecord{}, fmt.Errorf("parse task completion time: %w", err) }
		record.CompletedAt = &value
	}
	record.SourceEventID = sourceID.String
	var err error
	record.CreatedAt, err = parseContentTime(createdAt)
	if err != nil { return TaskRecord{}, fmt.Errorf("parse task creation time: %w", err) }
	record.UpdatedAt, err = parseContentTime(updatedAt)
	if err != nil { return TaskRecord{}, fmt.Errorf("parse task update time: %w", err) }
	return record, nil
}

func validateContentTaskStatus(status string) error {
	switch status {
	case "open", "in_progress", "completed", "cancelled", "archived":
		return nil
	default:
		return fmt.Errorf("invalid task status %q", status)
	}
}

func normalizeContentPage(limit, offset int) (int, int, error) {
	if offset < 0 { return 0, 0, errors.New("page offset cannot be negative") }
	if limit <= 0 { limit = 100 }
	if limit > 500 { limit = 500 }
	return limit, offset, nil
}

func parseContentTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil { return time.Time{}, err }
	return parsed.UTC(), nil
}
