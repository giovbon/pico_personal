package storage

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestDailyLogAppendIsIdempotentAndListedByMonth(t *testing.T) {
	ctx := context.Background()
	db, keyring, _ := openContentTestDB(t)
	firstTime := time.Date(2027, 1, 1, 9, 30, 0, 0, time.FixedZone("BRT", -3*60*60))

	first, appended, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "event-001", Date: "2027-01-01",
		Content: "Reviewed the project roadmap.", CreatedAt: firstTime,
	}, keyring)
	if err != nil {
		t.Fatalf("AppendDailyLogEntry(first) error = %v", err)
	}
	if !appended {
		t.Fatal("first daily log entry was not appended")
	}
	if first.ID != "daily-2027-01-01" || first.Title != "2027-01-01" || first.Folder != "journal/2027/01" {
		t.Fatalf("unexpected daily log document: %+v", first)
	}
	if !strings.Contains(first.Content, "## 09:30\n\nReviewed the project roadmap.") {
		t.Fatalf("daily log content missing timestamped entry: %q", first.Content)
	}

	duplicate, appended, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "event-001", Date: "2027-01-01",
		Content: "This duplicate must not be added.", CreatedAt: firstTime,
	}, keyring)
	if err != nil {
		t.Fatalf("AppendDailyLogEntry(duplicate) error = %v", err)
	}
	if appended {
		t.Fatal("duplicate event ID was appended twice")
	}
	if duplicate.Content != first.Content {
		t.Fatalf("duplicate changed content:\nfirst: %q\nsecond: %q", first.Content, duplicate.Content)
	}
	var entries int
	if err := db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM daily_log_entries WHERE document_id='daily-2027-01-01'").Scan(&entries); err != nil {
		t.Fatalf("count daily log entries: %v", err)
	}
	if entries != 1 {
		t.Fatalf("daily log entry count = %d, want 1", entries)
	}

	second, appended, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "event-002", Date: "2027-01-01",
		Content: "Prepared the release checklist.", CreatedAt: firstTime.Add(2 * time.Hour),
	}, keyring)
	if err != nil {
		t.Fatalf("AppendDailyLogEntry(second) error = %v", err)
	}
	if !appended || !strings.Contains(second.Content, "Prepared the release checklist.") {
		t.Fatalf("second entry not appended: %+v", second)
	}

	logs, err := db.ListDailyLogs(ctx, 2027, time.January, 10, 0, keyring)
	if err != nil {
		t.Fatalf("ListDailyLogs() error = %v", err)
	}
	if len(logs) != 1 || logs[0].ID != "daily-2027-01-01" {
		t.Fatalf("ListDailyLogs() = %+v, want one January log", logs)
	}
	if _, err := db.GetDailyLog(ctx, "2027-01-01", keyring); err != nil {
		t.Fatalf("GetDailyLog() error = %v", err)
	}

	if _, _, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "event-001", Date: "2027-01-02", Content: "Reused event ID.",
	}, keyring); err != ErrDailyLogEntryConflict {
		t.Fatalf("reused entry ID error = %v, want ErrDailyLogEntryConflict", err)
	}
	if _, _, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "event-invalid-date", Date: "2027-1-2", Content: "Invalid date.",
	}, keyring); err == nil {
		t.Fatal("non-canonical daily log date was accepted")
	}
}

func TestSensitiveDailyLogRemainsEncryptedAcrossAppends(t *testing.T) {
	ctx := context.Background()
	db, keyring, _ := openContentTestDB(t)

	record, appended, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "private-event-001", Date: "2027-01-01",
		Content: "Sensitive phrase that must stay encrypted.",
		Classification: "sensitive", AgentAccess: "approval",
	}, keyring)
	if err != nil {
		t.Fatalf("AppendDailyLogEntry(sensitive) error = %v", err)
	}
	if !appended || !strings.Contains(record.Content, "Sensitive phrase") {
		t.Fatalf("sensitive entry not available to local owner: %+v", record)
	}

	var title, folder, content sql.NullString
	var sealed []byte
	if err := db.sql.QueryRowContext(ctx,
		"SELECT title,folder,content,sealed_payload FROM documents WHERE id='daily-2027-01-01'").
		Scan(&title, &folder, &content, &sealed); err != nil {
		t.Fatalf("read sensitive daily log storage: %v", err)
	}
	if title.Valid || folder.Valid || content.Valid || len(sealed) == 0 {
		t.Fatal("sensitive daily log plaintext columns must be NULL and sealed payload must exist")
	}
	if _, err := db.GetDailyLog(ctx, "2027-01-01", nil); err == nil {
		t.Fatal("GetDailyLog without keyring succeeded for encrypted daily log")
	}
	if _, err := db.SearchDocuments(ctx, "Sensitive phrase", 10, keyring); err != nil {
		t.Fatalf("SearchDocuments() error = %v", err)
	} else {
		results, searchErr := db.SearchDocuments(ctx, "Sensitive phrase", 10, keyring)
		if searchErr != nil {
			t.Fatalf("repeat SearchDocuments() error = %v", searchErr)
		}
		if len(results) != 0 {
			t.Fatalf("sensitive daily log leaked into FTS search: %+v", results)
		}
	}

	second, appended, err := db.AppendDailyLogEntry(ctx, DailyLogEntryInput{
		ID: "private-event-002", Date: "2027-01-01",
		Content: "Another private observation.",
	}, keyring)
	if err != nil {
		t.Fatalf("AppendDailyLogEntry(existing sensitive) error = %v", err)
	}
	if !appended || !strings.Contains(second.Content, "Another private observation.") {
		t.Fatalf("sensitive daily log append failed: %+v", second)
	}
	if _, err := db.GetDailyLog(ctx, "2027-01-01", nil); err == nil {
		t.Fatal("updated sensitive daily log became readable without keyring")
	}
}
