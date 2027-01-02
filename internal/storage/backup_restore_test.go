package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/giovbon/pico_personal/internal/security"
)

func createSystemBackupRestoreFixture(t *testing.T) (string, *security.Keyring, string) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "source.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(source) error = %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("Migrate(source) error = %v", err)
	}
	keyring, err := security.NewKeyring("restore-test-v1", bytes.Repeat([]byte{0x72}, 32))
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewKeyring() error = %v", err)
	}
	documents := []DocumentInput{
		{ID: "restore-normal", Title: "Normal", Content: "normal restore payload"},
		{ID: "restore-sensitive", Title: "Sensitive", Content: "sensitive restore payload", Classification: "sensitive"},
		{ID: "restore-secret", Title: "Secret", Content: "secret restore payload", Classification: "secret"},
	}
	for _, document := range documents {
		if _, err := db.CreateDocument(ctx, document, keyring); err != nil {
			_ = db.Close()
			t.Fatalf("CreateDocument(%s) error = %v", document.ID, err)
		}
	}
	attachmentDirectory := filepath.Join(root, "source-attachments")
	store, err := NewAttachmentStore(db, attachmentDirectory)
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewAttachmentStore(source) error = %v", err)
	}
	attachments := []AttachmentInput{
		{ID: "restore-normal-attachment", DocumentID: "restore-normal", FileName: "normal.txt", MediaType: "text/plain", Content: []byte("normal attachment payload")},
		{ID: "restore-sensitive-attachment", DocumentID: "restore-sensitive", FileName: "sensitive.txt", MediaType: "text/plain", Content: []byte("sensitive attachment payload"), Classification: "sensitive"},
		{ID: "restore-secret-attachment", DocumentID: "restore-secret", FileName: "secret.txt", MediaType: "text/plain", Content: []byte("secret attachment payload"), Classification: "secret"},
	}
	for _, attachment := range attachments {
		if _, err := store.Save(ctx, attachment, keyring); err != nil {
			_ = db.Close()
			t.Fatalf("AttachmentStore.Save(%s) error = %v", attachment.ID, err)
		}
	}
	var archive bytes.Buffer
	if _, err := store.WriteSystemBackup(ctx, &archive); err != nil {
		_ = db.Close()
		t.Fatalf("WriteSystemBackup() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close source database: %v", err)
	}
	archivePath := filepath.Join(root, "system-backup.zip")
	if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
		t.Fatalf("write source backup: %v", err)
	}
	return archivePath, keyring, root
}

func TestRestoreSystemBackupRestoresDatabaseAndEncryptedAttachments(t *testing.T) {
	ctx := context.Background()
	archivePath, keyring, root := createSystemBackupRestoreFixture(t)
	destination := filepath.Join(root, "restored", "personal-data")

	result, err := RestoreSystemBackup(ctx, archivePath, destination)
	if err != nil {
		t.Fatalf("RestoreSystemBackup() error = %v", err)
	}
	if result.DatabasePath != filepath.Join(destination, "personal.db") ||
		result.AttachmentDirectory != filepath.Join(destination, "attachments") ||
		result.Attachments != 3 || result.SchemaVersion < 1 || result.Bytes <= 0 {
		t.Fatalf("unexpected restore summary: %+v", result)
	}

	rootInfo, err := os.Stat(destination)
	if err != nil {
		t.Fatalf("stat restored directory: %v", err)
	}
	if rootInfo.Mode().Perm() != 0o700 {
		t.Fatalf("restored directory permissions = %o, want 0700", rootInfo.Mode().Perm())
	}
	databaseInfo, err := os.Stat(result.DatabasePath)
	if err != nil {
		t.Fatalf("stat restored database: %v", err)
	}
	if databaseInfo.Mode().Perm() != 0o600 {
		t.Fatalf("restored database permissions = %o, want 0600", databaseInfo.Mode().Perm())
	}
	attachmentInfo, err := os.Stat(result.AttachmentDirectory)
	if err != nil {
		t.Fatalf("stat restored attachment directory: %v", err)
	}
	if attachmentInfo.Mode().Perm() != 0o700 {
		t.Fatalf("restored attachment directory permissions = %o, want 0700", attachmentInfo.Mode().Perm())
	}

	restoredDB, err := Open(ctx, result.DatabasePath)
	if err != nil {
		t.Fatalf("Open(restored) error = %v", err)
	}
	defer restoredDB.Close()
	status, err := restoredDB.Status(ctx)
	if err != nil || !status.Initialized || status.CurrentVersion != result.SchemaVersion {
		t.Fatalf("restored database status = %+v, error = %v", status, err)
	}
	for id, expected := range map[string]string{
		"restore-normal": "normal restore payload",
		"restore-sensitive": "sensitive restore payload",
		"restore-secret": "secret restore payload",
	} {
		document, err := restoredDB.GetDocument(ctx, id, keyring)
		if err != nil || document.Content != expected {
			t.Fatalf("restored document %q = %+v, error = %v", id, document, err)
		}
	}

	restoredStore, err := NewAttachmentStore(restoredDB, result.AttachmentDirectory)
	if err != nil {
		t.Fatalf("NewAttachmentStore(restored) error = %v", err)
	}
	for id, expected := range map[string]string{
		"restore-normal-attachment": "normal attachment payload",
		"restore-sensitive-attachment": "sensitive attachment payload",
		"restore-secret-attachment": "secret attachment payload",
	} {
		attachment, err := restoredStore.Get(ctx, id, keyring)
		if err != nil || string(attachment.Content) != expected {
			t.Fatalf("restored attachment %q = %+v, error = %v", id, attachment, err)
		}
	}
	files, err := os.ReadDir(result.AttachmentDirectory)
	if err != nil {
		t.Fatalf("list restored attachment blobs: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("restored attachment blob count = %d, want 3", len(files))
	}
	for _, file := range files {
		info, err := file.Info()
		if err != nil {
			t.Fatalf("inspect restored blob %q: %v", file.Name(), err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("restored blob %q permissions = %o, want 0600", file.Name(), info.Mode().Perm())
		}
	}
}

func TestRestoreSystemBackupNeverOverwritesExistingDestination(t *testing.T) {
	ctx := context.Background()
	archivePath, _, root := createSystemBackupRestoreFixture(t)
	destination := filepath.Join(root, "existing")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatalf("create existing destination: %v", err)
	}
	marker := filepath.Join(destination, "keep.txt")
	if err := os.WriteFile(marker, []byte("do not replace"), 0o600); err != nil {
		t.Fatalf("write destination marker: %v", err)
	}
	if _, err := RestoreSystemBackup(ctx, archivePath, destination); err == nil {
		t.Fatal("restore overwrote an existing destination")
	}
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "do not replace" {
		t.Fatalf("existing destination marker changed: %q, error = %v", content, err)
	}
}

func TestRestoreSystemBackupRejectsInvalidArchiveWithoutPublishingDestination(t *testing.T) {
	root := t.TempDir()
	archivePath := filepath.Join(root, "invalid.zip")
	if err := os.WriteFile(archivePath, []byte("not a ZIP archive"), 0o600); err != nil {
		t.Fatalf("write invalid archive: %v", err)
	}
	destination := filepath.Join(root, "restored")
	if _, err := RestoreSystemBackup(context.Background(), archivePath, destination); err == nil {
		t.Fatal("restore accepted an invalid archive")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid archive published a restore destination: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("list restore parent after failed restore: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("failed restore left staging artifacts: %+v", entries)
	}
}

func TestRestoreSystemBackupHonorsCancellationBeforeCreatingDestination(t *testing.T) {
	archivePath, _, root := createSystemBackupRestoreFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	destination := filepath.Join(root, "cancelled")
	if _, err := RestoreSystemBackup(ctx, archivePath, destination); !errors.Is(err, context.Canceled) {
		t.Fatalf("RestoreSystemBackup() error = %v, want context.Canceled", err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled restore created a destination: %v", err)
	}
}


func TestRestoreSystemBackupRejectsSymlinkDestination(t *testing.T) {
	ctx := context.Background()
	archivePath, _, root := createSystemBackupRestoreFixture(t)
	actual := filepath.Join(root, "valuable-data")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatalf("create actual data directory: %v", err)
	}
	marker := filepath.Join(actual, "keep.txt")
	if err := os.WriteFile(marker, []byte("preserve this data"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	destination := filepath.Join(root, "restore-link")
	if err := os.Symlink(actual, destination); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if _, err := RestoreSystemBackup(ctx, archivePath, destination); err == nil {
		t.Fatal("restore accepted a symlink destination")
	}
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "preserve this data" {
		t.Fatalf("symlink target data changed: %q, error = %v", content, err)
	}
}
