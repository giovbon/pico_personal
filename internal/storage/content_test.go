package storage

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

func openContentTestDB(t *testing.T) (*DB, *security.Keyring, string) {
	t.Helper()
	root := t.TempDir()
	db, err := Open(context.Background(), filepath.Join(root, "content.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	keyring, err := security.NewKeyring("content-test-v1", bytes.Repeat([]byte{0x4d}, 32))
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	return db, keyring, root
}

func TestDocumentCRUDEncryptionAndFTS(t *testing.T) {
	ctx := context.Background()
	db, keyring, _ := openContentTestDB(t)

	created, err := db.CreateDocument(ctx, DocumentInput{
		ID: "doc-normal", Title: "Kubernetes notes", Folder: "work",
		Content: "Kubernetes runs container workloads.",
	}, keyring)
	if err != nil {
		t.Fatalf("CreateDocument() error = %v", err)
	}
	if created.Title != "Kubernetes notes" || created.ContentHash == "" {
		t.Fatalf("unexpected created document: %+v", created)
	}

	var matches int
	if err := db.sql.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM documents_fts WHERE documents_fts MATCH 'Kubernetes'").Scan(&matches); err != nil {
		t.Fatalf("query documents FTS: %v", err)
	}
	if matches != 1 {
		t.Fatalf("FTS matches = %d, want 1", matches)
	}

	updated, err := db.UpdateDocument(ctx, DocumentInput{
		ID: "doc-normal", Title: "Container notes", Folder: "work",
		Content: "Pod scheduling and deployment notes.",
	}, keyring)
	if err != nil {
		t.Fatalf("UpdateDocument() error = %v", err)
	}
	if updated.Title != "Container notes" || updated.Content != "Pod scheduling and deployment notes." {
		t.Fatalf("unexpected updated document: %+v", updated)
	}
	if err := db.sql.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM documents_fts WHERE documents_fts MATCH 'Kubernetes'").Scan(&matches); err != nil {
		t.Fatalf("query old FTS term: %v", err)
	}
	if matches != 0 {
		t.Fatalf("old FTS matches = %d, want 0", matches)
	}

	sensitive, err := db.CreateDocument(ctx, DocumentInput{
		ID: "doc-private", Title: "Private journal", Folder: "private",
		Content: "A private phrase that must not be indexed.",
		Classification: "sensitive",
	}, keyring)
	if err != nil {
		t.Fatalf("CreateDocument(sensitive) error = %v", err)
	}
	if sensitive.Title != "Private journal" || sensitive.Content == "" {
		t.Fatalf("sensitive document was not decrypted for owner: %+v", sensitive)
	}

	var title, folder, body sql.NullString
	var sealed []byte
	var keyID sql.NullString
	if err := db.sql.QueryRowContext(ctx,
		"SELECT title,folder,content,sealed_payload,encryption_key_id FROM documents WHERE id='doc-private'").
		Scan(&title, &folder, &body, &sealed, &keyID); err != nil {
		t.Fatalf("read encrypted document columns: %v", err)
	}
	if title.Valid || folder.Valid || body.Valid || len(sealed) == 0 || !keyID.Valid {
		t.Fatal("sensitive document plaintext columns must be NULL and encrypted payload must exist")
	}
	if _, err := db.GetDocument(ctx, "doc-private", nil); err == nil {
		t.Fatal("GetDocument without keyring succeeded for encrypted content")
	}
	if err := db.sql.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM documents_fts WHERE documents_fts MATCH 'journal'").Scan(&matches); err != nil {
		t.Fatalf("query sensitive FTS term: %v", err)
	}
	if matches != 0 {
		t.Fatalf("sensitive FTS matches = %d, want 0", matches)
	}

	if err := db.DeleteDocument(ctx, "doc-normal"); err != nil {
		t.Fatalf("DeleteDocument() error = %v", err)
	}
	if _, err := db.GetDocument(ctx, "doc-normal", keyring); err != ErrDocumentNotFound {
		t.Fatalf("GetDocument after soft delete error = %v, want ErrDocumentNotFound", err)
	}
	all, err := db.ListDocuments(ctx, DocumentFilter{IncludeDeleted: true}, keyring)
	if err != nil {
		t.Fatalf("ListDocuments(include deleted) error = %v", err)
	}
	foundDeleted := false
	for _, item := range all {
		if item.ID == "doc-normal" {
			foundDeleted = item.DeletedAt != nil
		}
	}
	if !foundDeleted {
		t.Fatal("soft-deleted document was not returned with IncludeDeleted")
	}
}

func TestTaskCRUDAndSensitiveFieldsAreEncrypted(t *testing.T) {
	ctx := context.Background()
	db, keyring, _ := openContentTestDB(t)
	due := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)

	created, err := db.CreateTask(ctx, TaskInput{
		ID: "task-private", Title: "Call the accountant", Details: "Discuss private records",
		Status: "open", DueAt: due, Classification: "sensitive",
	}, keyring)
	if err != nil {
		t.Fatalf("CreateTask() error = %v", err)
	}
	if created.Title != "Call the accountant" || created.DueAt == nil || !created.DueAt.Equal(due) {
		t.Fatalf("unexpected decrypted task: %+v", created)
	}

	var title, details, dueAt sql.NullString
	var sealed []byte
	if err := db.sql.QueryRowContext(ctx,
		"SELECT title,details,due_at,sealed_payload FROM tasks WHERE id='task-private'").
		Scan(&title, &details, &dueAt, &sealed); err != nil {
		t.Fatalf("read sensitive task columns: %v", err)
	}
	if title.Valid || details.Valid || dueAt.Valid || len(sealed) == 0 {
		t.Fatal("sensitive task plaintext columns must be NULL and encrypted payload must exist")
	}
	if _, err := db.GetTask(ctx, "task-private", nil); err == nil {
		t.Fatal("GetTask without keyring succeeded for encrypted content")
	}

	updated, err := db.UpdateTask(ctx, TaskInput{
		ID: "task-private", Title: "Call accountant", Details: "Done",
		Status: "completed", Classification: "normal",
	}, keyring)
	if err != nil {
		t.Fatalf("UpdateTask() error = %v", err)
	}
	if updated.Status != "completed" || updated.CompletedAt == nil {
		t.Fatalf("completed task has no completion time: %+v", updated)
	}
	if updated.DueAt != nil {
		t.Fatalf("due date should have been cleared: %+v", updated.DueAt)
	}

	if err := db.ArchiveTask(ctx, "task-private"); err != nil {
		t.Fatalf("ArchiveTask() error = %v", err)
	}
	archived, err := db.GetTask(ctx, "task-private", keyring)
	if err != nil {
		t.Fatalf("GetTask() after archive error = %v", err)
	}
	if archived.Status != "archived" || archived.CompletedAt != nil {
		t.Fatalf("unexpected archived task state: %+v", archived)
	}
	if err := db.ArchiveTask(ctx, "missing"); err != ErrTaskNotFound {
		t.Fatalf("ArchiveTask(missing) error = %v, want ErrTaskNotFound", err)
	}
}

func TestAttachmentStoreEncryptionIntegrityAndRemoval(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	if _, err := db.CreateDocument(ctx, DocumentInput{
		ID: "doc-attachments", Title: "Attachments", Content: "parent",
	}, keyring); err != nil {
		t.Fatalf("create parent document: %v", err)
	}

	directory := filepath.Join(root, "attachments")
	store, err := NewAttachmentStore(db, directory)
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	secretContent := []byte("sensitive attachment payload")
	saved, err := store.Save(ctx, AttachmentInput{
		ID: "attachment-private", DocumentID: "doc-attachments",
		FileName: "private.pdf", MediaType: "application/pdf",
		Content: secretContent, Classification: "sensitive",
	}, keyring)
	if err != nil {
		t.Fatalf("Save(sensitive) error = %v", err)
	}
	if saved.FileName != "" {
		t.Fatal("encrypted attachment filename should not be returned from plaintext metadata")
	}
	rawBlob, err := os.ReadFile(filepath.Join(directory, saved.StorageKey))
	if err != nil {
		t.Fatalf("read stored encrypted blob: %v", err)
	}
	if bytes.Contains(rawBlob, secretContent) {
		t.Fatal("sensitive attachment was stored as plaintext")
	}

	var originalName, mediaType sql.NullString
	var encrypted int
	var sealed []byte
	if err := db.sql.QueryRowContext(ctx,
		"SELECT original_name,media_type,content_encrypted,sealed_metadata FROM attachments WHERE id=?",
		saved.ID).Scan(&originalName, &mediaType, &encrypted, &sealed); err != nil {
		t.Fatalf("read encrypted attachment metadata: %v", err)
	}
	if originalName.Valid || mediaType.Valid || encrypted != 1 || len(sealed) == 0 {
		t.Fatal("sensitive attachment metadata must be encrypted and blob flag must be set")
	}
	if _, err := store.Get(ctx, saved.ID, nil); err == nil {
		t.Fatal("Get() without keyring succeeded for encrypted attachment")
	}

	loaded, err := store.Get(ctx, saved.ID, keyring)
	if err != nil {
		t.Fatalf("Get(sensitive) error = %v", err)
	}
	if loaded.FileName != "private.pdf" || loaded.MediaType != "application/pdf" || !bytes.Equal(loaded.Content, secretContent) {
		t.Fatalf("unexpected loaded attachment: %+v", loaded)
	}
	listed, err := store.ListForDocument(ctx, "doc-attachments", keyring)
	if err != nil {
		t.Fatalf("ListForDocument() error = %v", err)
	}
	if len(listed) != 1 || listed[0].FileName != "private.pdf" {
		t.Fatalf("unexpected attachment listing: %+v", listed)
	}

	if err := os.WriteFile(filepath.Join(directory, saved.StorageKey), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper blob for test: %v", err)
	}
	if _, err := store.Get(ctx, saved.ID, keyring); err == nil || !strings.Contains(err.Error(), "decrypt attachment") {
		t.Fatalf("Get() on tampered encrypted blob error = %v, want decryption error", err)
	}
	if err := store.Remove(ctx, saved.ID); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := store.Get(ctx, saved.ID, keyring); err != ErrAttachmentNotFound {
		t.Fatalf("Get() after Remove() error = %v, want ErrAttachmentNotFound", err)
	}
}
