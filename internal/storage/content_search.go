package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/giovbon/pico_personal/internal/security"
)

var (
	ErrEmptySearchQuery = errors.New("search query must contain at least one word")
	searchWordPattern = regexp.MustCompile("[\\p{L}\\p{N}_]+")
)

const documentSearchColumns = "documents.id, documents.title, documents.folder, documents.content, documents.classification, documents.agent_access, documents.content_hash, documents.source_tool_run_id, documents.sealed_payload, documents.encryption_key_id, documents.created_at, documents.updated_at, documents.deleted_at"
const taskSearchColumns = "tasks.id, tasks.title, tasks.details, tasks.status, tasks.due_at, tasks.completed_at, tasks.source_event_id, tasks.classification, tasks.agent_access, tasks.sealed_payload, tasks.encryption_key_id, tasks.created_at, tasks.updated_at"

// compileFTSQuery converts user input into quoted FTS5 terms, preventing raw
// operators and column syntax from changing the intended search expression.
func compileFTSQuery(query string) (string, error) {
	words := searchWordPattern.FindAllString(strings.TrimSpace(query), -1)
	if len(words) == 0 {
		return "", ErrEmptySearchQuery
	}
	seen := make(map[string]struct{}, len(words))
	terms := make([]string, 0, len(words))
	for _, word := range words {
		key := strings.ToLower(word)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		terms = append(terms, "\""+word+"\"")
	}
	return strings.Join(terms, " AND "), nil
}

func normalizeSearchLimit(limit int) (int, error) {
	if limit < 0 {
		return 0, errors.New("search limit cannot be negative")
	}
	if limit == 0 {
		return 20, nil
	}
	if limit > 100 {
		return 100, nil
	}
	return limit, nil
}

// SearchDocuments searches normal-classification documents only. Encrypted
// content is never added to the plaintext full-text index.
func (db *DB) SearchDocuments(ctx context.Context, query string, limit int, keyring *security.Keyring) ([]DocumentRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	ftsQuery, err := compileFTSQuery(query)
	if err != nil {
		return nil, err
	}
	limit, err = normalizeSearchLimit(limit)
	if err != nil {
		return nil, err
	}
	sqlQuery := "SELECT " + documentSearchColumns +
		" FROM documents_fts JOIN documents ON documents.rowid = documents_fts.rowid" +
		" WHERE documents_fts MATCH ? AND documents.classification = 'normal' AND documents.deleted_at IS NULL" +
		" ORDER BY bm25(documents_fts), documents.updated_at DESC LIMIT ?"
	rows, err := db.sql.QueryContext(ctx, sqlQuery, ftsQuery, limit)
	if err != nil {
		return nil, fmt.Errorf("search documents: %w", err)
	}
	defer rows.Close()
	results := make([]DocumentRecord, 0)
	for rows.Next() {
		record, err := scanDocumentContent(rows, keyring)
		if err != nil {
			return nil, fmt.Errorf("read document search result: %w", err)
		}
		results = append(results, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate document search results: %w", err)
	}
	return results, nil
}

// SearchTasks searches normal-classification tasks. Sensitive and secret
// task text is encrypted and deliberately excluded from the plaintext index.
func (db *DB) SearchTasks(ctx context.Context, query string, limit int, keyring *security.Keyring) ([]TaskRecord, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	ftsQuery, err := compileFTSQuery(query)
	if err != nil {
		return nil, err
	}
	limit, err = normalizeSearchLimit(limit)
	if err != nil {
		return nil, err
	}
	sqlQuery := "SELECT " + taskSearchColumns +
		" FROM tasks_fts JOIN tasks ON tasks.rowid = tasks_fts.rowid" +
		" WHERE tasks_fts MATCH ? AND tasks.classification = 'normal'" +
		" ORDER BY bm25(tasks_fts), tasks.updated_at DESC LIMIT ?"
	rows, err := db.sql.QueryContext(ctx, sqlQuery, ftsQuery, limit)
	if err != nil {
		return nil, fmt.Errorf("search tasks: %w", err)
	}
	defer rows.Close()
	results := make([]TaskRecord, 0)
	for rows.Next() {
		record, err := scanContentTask(rows, keyring)
		if err != nil {
			return nil, fmt.Errorf("read task search result: %w", err)
		}
		results = append(results, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate task search results: %w", err)
	}
	return results, nil
}

// Search returns normal attachment names and media types without reading blobs.
// Sensitive attachment metadata remains encrypted and is not full-text indexed.
func (store *AttachmentStore) Search(ctx context.Context, query string, limit int) ([]AttachmentRecord, error) {
	if store == nil || store.db == nil || store.db.sql == nil {
		return nil, errors.New("attachment store is not initialized")
	}
	ftsQuery, err := compileFTSQuery(query)
	if err != nil {
		return nil, err
	}
	limit, err = normalizeSearchLimit(limit)
	if err != nil {
		return nil, err
	}
	rows, err := store.db.sql.QueryContext(ctx,
		"SELECT attachments.id, attachments.document_id, attachments.storage_key, "+
			"attachments.original_name, attachments.media_type, attachments.size_bytes, "+
			"attachments.sha256, attachments.classification, attachments.agent_access, attachments.created_at "+
			"FROM attachments_fts JOIN attachments ON attachments.rowid = attachments_fts.rowid "+
			"WHERE attachments_fts MATCH ? AND attachments.classification = 'normal' "+
			"ORDER BY bm25(attachments_fts), attachments.created_at DESC LIMIT ?",
		ftsQuery, limit)
	if err != nil {
		return nil, fmt.Errorf("search attachments: %w", err)
	}
	defer rows.Close()
	results := make([]AttachmentRecord, 0)
	for rows.Next() {
		var record AttachmentRecord
		var documentID, fileName, mediaType sql.NullString
		var createdAt string
		if err := rows.Scan(
			&record.ID, &documentID, &record.StorageKey, &fileName, &mediaType,
			&record.SizeBytes, &record.SHA256, &record.Classification,
			&record.AgentAccess, &createdAt,
		); err != nil {
			return nil, fmt.Errorf("read attachment search result: %w", err)
		}
		record.DocumentID, record.FileName, record.MediaType = documentID.String, fileName.String, mediaType.String
		record.CreatedAt, err = parseAttachmentTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse attachment search result time: %w", err)
		}
		results = append(results, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attachment search results: %w", err)
	}
	return results, nil
}
