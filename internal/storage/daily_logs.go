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

var ErrDailyLogEntryConflict = errors.New("daily log entry ID already belongs to another date")

type DailyLogEntryInput struct {
	ID string
	Date string
	Content string
	CreatedAt time.Time
	Classification string
	AgentAccess string
}

// DailyLogDocument uses a stable document ID for each calendar date.
func dailyLogDocumentID(date string) string {
	return "daily-" + date
}

func validateDailyLogDate(value string) (time.Time, error) {
	parsed, err := time.Parse("2006-01-02", strings.TrimSpace(value))
	if err != nil || parsed.Format("2006-01-02") != strings.TrimSpace(value) {
		return time.Time{}, errors.New("daily log date must use YYYY-MM-DD")
	}
	return parsed, nil
}

// GetDailyLog returns the Markdown document for a date. The document is
// created lazily by AppendDailyLogEntry when its first entry is added.
func (db *DB) GetDailyLog(ctx context.Context, date string, keyring *security.Keyring) (DocumentRecord, error) {
	if _, err := validateDailyLogDate(date); err != nil {
		return DocumentRecord{}, err
	}
	return db.GetDocument(ctx, dailyLogDocumentID(date), keyring)
}

// AppendDailyLogEntry appends one timestamped Markdown section. Entry IDs are
// unique, so replaying the same event is idempotent and will not duplicate text.
func (db *DB) AppendDailyLogEntry(ctx context.Context, input DailyLogEntryInput, keyring *security.Keyring) (DocumentRecord, bool, error) {
	return db.appendDailyLogEntry(ctx,input,keyring,false)
}

func (db *DB) AppendAgentDailyLog(ctx context.Context,input DailyLogEntryInput) (DocumentRecord,bool,error) {
 return db.appendDailyLogEntry(ctx,input,nil,true)
}

func (db *DB) appendDailyLogEntry(ctx context.Context,input DailyLogEntryInput,keyring *security.Keyring,agent bool) (DocumentRecord,bool,error) {
	if db == nil || db.sql == nil {
		return DocumentRecord{}, false, errors.New("database is not open")
	}
	input.ID = strings.TrimSpace(input.ID)
	input.Content = strings.TrimSpace(input.Content)
	if input.ID == "" {
		return DocumentRecord{}, false, errors.New("daily log entry ID is required")
	}
	if input.Content == "" {
		return DocumentRecord{}, false, errors.New("daily log entry content is required")
	}
	day, err := validateDailyLogDate(input.Date)
	if err != nil {
		return DocumentRecord{}, false, err
	}
	date := day.Format("2006-01-02")
	documentID := dailyLogDocumentID(date)
	entryTime := input.CreatedAt
	if entryTime.IsZero() {
		entryTime = time.Now()
	}
	entryTime = entryTime.Truncate(time.Second)

	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return DocumentRecord{}, false, fmt.Errorf("begin daily log append: %w", err)
	}
	defer tx.Rollback()

	var previousDocumentID string
	err = tx.QueryRowContext(ctx, "SELECT document_id FROM daily_log_entries WHERE id = ?", input.ID).Scan(&previousDocumentID)
	if err == nil {
		if previousDocumentID != documentID {
			return DocumentRecord{}, false, ErrDailyLogEntryConflict
		}
		record, readErr := scanDocumentContent(tx.QueryRowContext(ctx,
			"SELECT "+documentColumns+" FROM documents WHERE id = ? AND deleted_at IS NULL", documentID), keyring)
		if errors.Is(readErr, sql.ErrNoRows) {
			return DocumentRecord{}, false, ErrDocumentNotFound
		}
		if readErr != nil {
			return DocumentRecord{}, false, fmt.Errorf("read existing daily log: %w", readErr)
		}
		if err := tx.Commit(); err != nil {
			return DocumentRecord{}, false, fmt.Errorf("commit duplicate daily log check: %w", err)
		}
		return record, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DocumentRecord{}, false, fmt.Errorf("check daily log entry id: %w", err)
	}

	record, err := scanDocumentContent(tx.QueryRowContext(ctx,
		"SELECT "+documentColumns+" FROM documents WHERE id = ? AND deleted_at IS NULL", documentID), keyring)
	if errors.Is(err, sql.ErrNoRows) {
		classification, access, classErr := normalizeClassification(input.Classification, input.AgentAccess)
		if classErr != nil {
			return DocumentRecord{}, false, classErr
		}
		title := date
		folder := "journal/" + day.Format("2006") + "/" + day.Format("01")
		now := time.Now().UTC().Format(time.RFC3339Nano)
		var sealed []byte
		var keyID any
		var storedTitle, storedFolder, storedContent any = title, folder, ""
		sum := sha256.Sum256(nil)
		var contentHash any = hex.EncodeToString(sum[:])
		if classification != "normal" {
			if keyring == nil {
				return DocumentRecord{}, false, errors.New("refusing to create a sensitive daily log without an encryption key")
			}
			payload, marshalErr := json.Marshal(sealedDocument{Title: title, Folder: folder, Content: ""})
			if marshalErr != nil {
				return DocumentRecord{}, false, fmt.Errorf("encode encrypted daily log: %w", marshalErr)
			}
			aad, aadErr := security.AssociatedData("documents", documentID)
			if aadErr != nil {
				return DocumentRecord{}, false, aadErr
			}
			sealed, err = keyring.Encrypt(payload, aad)
			if err != nil {
				return DocumentRecord{}, false, fmt.Errorf("encrypt daily log: %w", err)
			}
			storedTitle, storedFolder, storedContent = nil, nil, nil
			contentHash = nil
			keyID = keyring.KeyID()
		}
		_, err = tx.ExecContext(ctx,
			"INSERT INTO documents(id,title,folder,content,classification,agent_access,content_hash,source_tool_run_id,sealed_payload,encryption_key_id,created_at,updated_at,deleted_at) "+
				"VALUES(?,?,?,?,?,?,?,NULL,?,?,?,?,NULL)",
			documentID, storedTitle, storedFolder, storedContent, classification, access,
			contentHash, nullableBytes(sealed), keyID, now, now)
		if err != nil {
			return DocumentRecord{}, false, fmt.Errorf("create daily log document: %w", err)
		}
		record = DocumentRecord{
			ID: documentID, Title: title, Folder: folder, Content: "",
			Classification: classification, AgentAccess: access,
		}
	} else if err != nil {
		return DocumentRecord{}, false, fmt.Errorf("read daily log document: %w", err)
	}

	if record.DeletedAt != nil || (agent && (record.Classification != "normal" || record.AgentAccess != "allow")) {
		return DocumentRecord{}, false, ErrDocumentNotFound
	}
	section := "## " + entryTime.Format("15:04") + "\n\n" + input.Content
	updatedContent := record.Content
	if strings.TrimSpace(updatedContent) != "" {
		updatedContent += "\n\n"
	}
	updatedContent += section

	storedTitle, storedFolder, storedContent := record.Title, record.Folder, updatedContent
	var sealed []byte
	var keyID any
	var contentHash any
	if record.Classification == "normal" {
		sum := sha256.Sum256([]byte(updatedContent))
		contentHash = hex.EncodeToString(sum[:])
	} else {
		if keyring == nil {
			return DocumentRecord{}, false, errors.New("refusing to append to a sensitive daily log without an encryption key")
		}
		payload, marshalErr := json.Marshal(sealedDocument{
			Title: record.Title, Folder: record.Folder, Content: updatedContent,
		})
		if marshalErr != nil {
			return DocumentRecord{}, false, fmt.Errorf("encode updated daily log: %w", marshalErr)
		}
		aad, aadErr := security.AssociatedData("documents", documentID)
		if aadErr != nil {
			return DocumentRecord{}, false, aadErr
		}
		sealed, err = keyring.Encrypt(payload, aad)
		if err != nil {
			return DocumentRecord{}, false, fmt.Errorf("encrypt updated daily log: %w", err)
		}
		storedTitle, storedFolder, storedContent = "", "", ""
		keyID = keyring.KeyID()
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx,
		"UPDATE documents SET title=?,folder=?,content=?,content_hash=?,sealed_payload=?,encryption_key_id=?,updated_at=? "+
			"WHERE id=? AND deleted_at IS NULL",
		nullableString(storedTitle), nullableString(storedFolder), nullableString(storedContent),
		contentHash, nullableBytes(sealed), keyID, now, documentID)
	if err != nil {
		return DocumentRecord{}, false, fmt.Errorf("update daily log document: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO daily_log_entries(id,document_id,created_at) VALUES(?,?,?)",
		input.ID, documentID, now); err != nil {
		return DocumentRecord{}, false, fmt.Errorf("record daily log entry ID: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return DocumentRecord{}, false, fmt.Errorf("commit daily log append: %w", err)
	}
	updated, err := db.GetDocument(ctx, documentID, keyring)
	if err != nil {
		return DocumentRecord{}, false, err
	}
	return updated, true, nil
}

// ListDailyLogs lists daily Markdown documents in a calendar month.
func (db *DB) ListDailyLogs(ctx context.Context, year int, month time.Month, limit, offset int, keyring *security.Keyring) ([]DocumentRecord, error) {
	if year < 1 || month < time.January || month > time.December {
		return nil, errors.New("daily log month is invalid")
	}
	return db.ListDocuments(ctx, DocumentFilter{
		Folder: fmt.Sprintf("journal/%04d/%02d", year, int(month)),
		Limit: limit, Offset: offset,
	}, keyring)
}
