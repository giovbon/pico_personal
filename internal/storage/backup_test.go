package storage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func readSystemBackup(t *testing.T, data []byte) (map[string][]byte, SystemBackupManifest) {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open system backup ZIP: %v", err)
	}
	files := make(map[string][]byte, len(reader.File))
	for _, entry := range reader.File {
		if _, exists := files[entry.Name]; exists {
			t.Fatalf("duplicate ZIP entry %q", entry.Name)
		}
		file, err := entry.Open()
		if err != nil {
			t.Fatalf("open ZIP entry %q: %v", entry.Name, err)
		}
		content, readErr := io.ReadAll(file)
		closeErr := file.Close()
		if readErr != nil {
			t.Fatalf("read ZIP entry %q: %v", entry.Name, readErr)
		}
		if closeErr != nil {
			t.Fatalf("close ZIP entry %q: %v", entry.Name, closeErr)
		}
		files[entry.Name] = content
	}
	var manifest SystemBackupManifest
	if err := json.Unmarshal(files[systemBackupManifestName], &manifest); err != nil {
		t.Fatalf("decode backup manifest: %v", err)
	}
	return files, manifest
}

func TestWriteSystemBackupContainsConsistentDatabaseAndAllAttachmentBlobs(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(root, "attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}

	documents := []DocumentInput{
		{ID: "backup-normal", Title: "Normal", Content: "normal document content"},
		{ID: "backup-sensitive", Title: "Sensitive", Content: "sensitive plaintext marker", Classification: "sensitive"},
		{ID: "backup-secret", Title: "Secret", Content: "secret plaintext marker", Classification: "secret"},
	}
	for _, input := range documents {
		if _, err := db.CreateDocument(ctx, input, keyring); err != nil {
			t.Fatalf("CreateDocument(%s) error = %v", input.ID, err)
		}
	}
	attachments := []AttachmentInput{
		{ID: "backup-normal-attachment", DocumentID: "backup-normal", FileName: "normal.txt", MediaType: "text/plain", Content: []byte("normal attachment")},
		{ID: "backup-sensitive-attachment", DocumentID: "backup-sensitive", FileName: "sensitive.txt", MediaType: "text/plain", Content: []byte("sensitive attachment plaintext"), Classification: "sensitive"},
		{ID: "backup-secret-attachment", DocumentID: "backup-secret", FileName: "secret.txt", MediaType: "text/plain", Content: []byte("secret attachment plaintext"), Classification: "secret"},
	}
	storageKeys := make(map[string]struct{}, len(attachments))
	for _, input := range attachments {
		record, err := store.Save(ctx, input, keyring)
		if err != nil {
			t.Fatalf("AttachmentStore.Save(%s) error = %v", input.ID, err)
		}
		storageKeys[record.StorageKey] = struct{}{}
	}

	var output bytes.Buffer
	summary, err := store.WriteSystemBackup(ctx, &output)
	if err != nil {
		t.Fatalf("WriteSystemBackup() error = %v", err)
	}
	if summary.Attachments != len(attachments) || summary.SchemaVersion < 1 || summary.Bytes == 0 {
		t.Fatalf("unexpected backup summary: %+v", summary)
	}
	files, manifest := readSystemBackup(t, output.Bytes())
	if manifest.Format != systemBackupFormat || manifest.Version != systemBackupVersion {
		t.Fatalf("unexpected backup format/version: %+v", manifest)
	}
	if manifest.SchemaVersion < 1 || manifest.AppliedMigrations < 1 || manifest.SchemaVersion != summary.SchemaVersion {
		t.Fatalf("backup schema metadata = version %d / %d migrations", manifest.SchemaVersion, manifest.AppliedMigrations)
	}
	if len(manifest.Attachments) != len(attachments) {
		t.Fatalf("manifest attachment count = %d, want %d", len(manifest.Attachments), len(attachments))
	}

	checkManifestFile := func(entry SystemBackupFile) {
		t.Helper()
		content, exists := files[entry.Path]
		if !exists {
			t.Fatalf("manifest file %q is missing from ZIP", entry.Path)
		}
		sum := sha256.Sum256(content)
		if int64(len(content)) != entry.SizeBytes || hex.EncodeToString(sum[:]) != entry.SHA256 {
			t.Fatalf("manifest size/hash mismatch for %q", entry.Path)
		}
	}
	checkManifestFile(manifest.Database)
	for _, entry := range manifest.Attachments {
		checkManifestFile(entry)
		if !strings.HasPrefix(entry.Path, "attachments/") {
			t.Fatalf("attachment path is outside the expected folder: %q", entry.Path)
		}
		key := strings.TrimPrefix(entry.Path, "attachments/")
		if _, exists := storageKeys[key]; !exists {
			t.Fatalf("backup contains an unexpected attachment storage key %q", key)
		}
		delete(storageKeys, key)
	}
	if len(storageKeys) != 0 {
		t.Fatalf("backup omitted attachment blobs: %v", storageKeys)
	}

	// A snapshot must contain all rows, including encrypted sensitive/secret
	// records, but must not bundle their plaintext or the local master key.
	databasePath := filepath.Join(t.TempDir(), "database.sqlite")
	if err := os.WriteFile(databasePath, files["database.sqlite"], 0o600); err != nil {
		t.Fatalf("write extracted database snapshot: %v", err)
	}
	snapshot, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatalf("open extracted database snapshot: %v", err)
	}
	defer snapshot.Close()
	var documentCount, attachmentCount int
	if err := snapshot.QueryRow("SELECT COUNT(*) FROM documents").Scan(&documentCount); err != nil {
		t.Fatalf("count snapshot documents: %v", err)
	}
	if err := snapshot.QueryRow("SELECT COUNT(*) FROM attachments").Scan(&attachmentCount); err != nil {
		t.Fatalf("count snapshot attachments: %v", err)
	}
	if documentCount != len(documents) || attachmentCount != len(attachments) {
		t.Fatalf("snapshot contains %d documents and %d attachments", documentCount, attachmentCount)
	}
	allArchiveContent := ""
	for _, content := range files {
		allArchiveContent += string(content)
	}
	if strings.Contains(allArchiveContent, "sensitive plaintext marker") ||
		strings.Contains(allArchiveContent, "secret plaintext marker") ||
		strings.Contains(allArchiveContent, "sensitive attachment plaintext") ||
		strings.Contains(allArchiveContent, "secret attachment plaintext") {
		t.Fatal("system backup exposed plaintext from sensitive or secret records")
	}
}

func TestWriteSystemBackupFailsWhenSnapshotReferencesMissingAttachment(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(root, "attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	record, err := store.Save(ctx, AttachmentInput{
		ID: "missing-backup-blob", FileName: "missing.bin",
		MediaType: "application/octet-stream", Content: []byte("blob"),
	}, keyring)
	if err != nil {
		t.Fatalf("AttachmentStore.Save() error = %v", err)
	}
	if err := os.Remove(filepath.Join(root, "attachments", record.StorageKey)); err != nil {
		t.Fatalf("remove attachment blob: %v", err)
	}
	var output bytes.Buffer
	if _, err := store.WriteSystemBackup(ctx, &output); err == nil {
		t.Fatal("backup succeeded even though its database snapshot references a missing blob")
	}
}

func TestWriteSystemBackupRejectsInMemoryAndUnmigratedDatabases(t *testing.T) {
	ctx := context.Background()
	memoryDB, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) error = %v", err)
	}
	defer memoryDB.Close()
	if err := memoryDB.Migrate(ctx); err != nil {
		t.Fatalf("Migrate(:memory:) error = %v", err)
	}
	memoryStore, err := NewAttachmentStore(memoryDB, filepath.Join(t.TempDir(), "memory-attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore(:memory:) error = %v", err)
	}
	if _, err := memoryStore.WriteSystemBackup(ctx, io.Discard); err == nil {
		t.Fatal("in-memory database was accepted for a system backup")
	}

	unmigrated, err := Open(ctx, filepath.Join(t.TempDir(), "unmigrated.db"))
	if err != nil {
		t.Fatalf("Open(unmigrated) error = %v", err)
	}
	defer unmigrated.Close()
	unmigratedStore, err := NewAttachmentStore(unmigrated, filepath.Join(t.TempDir(), "unmigrated-attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore(unmigrated) error = %v", err)
	}
	if _, err := unmigratedStore.WriteSystemBackup(ctx, io.Discard); err == nil {
		t.Fatal("unmigrated database was accepted for a system backup")
	}
}


func rebuildSystemBackupForTest(t *testing.T, files map[string][]byte, manifest SystemBackupManifest) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	names := make([]string, 0, len(files))
	for name := range files {
		if name != systemBackupManifestName {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatalf("create ZIP entry %q: %v", name, err)
		}
		if _, err := entry.Write(files[name]); err != nil {
			t.Fatalf("write ZIP entry %q: %v", name, err)
		}
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("encode backup manifest: %v", err)
	}
	entry, err := writer.Create(systemBackupManifestName)
	if err != nil {
		t.Fatalf("create manifest ZIP entry: %v", err)
	}
	if _, err := entry.Write(manifestBytes); err != nil {
		t.Fatalf("write manifest ZIP entry: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close generated ZIP: %v", err)
	}
	return output.Bytes()
}

func writeSystemBackupForVerificationTest(t *testing.T) (string, map[string][]byte, SystemBackupManifest) {
	t.Helper()
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(root, "verify-attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	if _, err := db.CreateDocument(ctx, DocumentInput{
		ID: "verify-document", Title: "Verification", Content: "Backup verification test",
	}, keyring); err != nil {
		t.Fatalf("CreateDocument() error = %v", err)
	}
	if _, err := store.Save(ctx, AttachmentInput{
		ID: "verify-attachment", FileName: "verify.txt",
		MediaType: "text/plain", Content: []byte("verify attachment content"),
	}, keyring); err != nil {
		t.Fatalf("AttachmentStore.Save() error = %v", err)
	}
	var output bytes.Buffer
	if _, err := store.WriteSystemBackup(ctx, &output); err != nil {
		t.Fatalf("WriteSystemBackup() error = %v", err)
	}
	files, manifest := readSystemBackup(t, output.Bytes())
	archivePath := filepath.Join(t.TempDir(), "backup.zip")
	if err := os.WriteFile(archivePath, output.Bytes(), 0o600); err != nil {
		t.Fatalf("write backup archive: %v", err)
	}
	return archivePath, files, manifest
}

func TestVerifySystemBackupChecksContainerSQLiteAndAttachmentInventory(t *testing.T) {
	archivePath, _, manifest := writeSystemBackupForVerificationTest(t)
	result, err := VerifySystemBackup(context.Background(), archivePath)
	if err != nil {
		t.Fatalf("VerifySystemBackup() error = %v", err)
	}
	if result.CreatedAt.IsZero() || !result.CreatedAt.Equal(manifest.CreatedAt) {
		t.Fatalf("verification creation time = %v, want %v", result.CreatedAt, manifest.CreatedAt)
	}
	if result.SchemaVersion != manifest.SchemaVersion || result.AppliedMigrations != manifest.AppliedMigrations {
		t.Fatalf("verification schema metadata = %+v, manifest = %+v", result, manifest)
	}
	if result.Attachments != 1 || result.Files != 2 || result.Bytes <= 0 {
		t.Fatalf("unexpected verification summary: %+v", result)
	}
}

func TestVerifySystemBackupRejectsChangedChecksum(t *testing.T) {
	archivePath, files, manifest := writeSystemBackupForVerificationTest(t)
	manifest.Attachments[0].SHA256 = strings.Repeat("0", 64)
	corruptPath := filepath.Join(t.TempDir(), "checksum-mismatch.zip")
	corrupt := rebuildSystemBackupForTest(t, files, manifest)
	if err := os.WriteFile(corruptPath, corrupt, 0o600); err != nil {
		t.Fatalf("write modified backup: %v", err)
	}
	if _, err := VerifySystemBackup(context.Background(), corruptPath); err == nil {
		t.Fatal("backup with a changed attachment checksum was accepted")
	}
	if _, err := VerifySystemBackup(context.Background(), archivePath); err != nil {
		t.Fatalf("original archive stopped verifying after independent corruption test: %v", err)
	}
}

func TestVerifySystemBackupRejectsAttachmentMissingFromDatabaseSnapshotPackage(t *testing.T) {
	_, files, manifest := writeSystemBackupForVerificationTest(t)
	delete(files, manifest.Attachments[0].Path)
	manifest.Attachments = nil
	archivePath := filepath.Join(t.TempDir(), "missing-blob.zip")
	if err := os.WriteFile(archivePath, rebuildSystemBackupForTest(t, files, manifest), 0o600); err != nil {
		t.Fatalf("write backup missing referenced attachment: %v", err)
	}
	if _, err := VerifySystemBackup(context.Background(), archivePath); err == nil {
		t.Fatal("backup missing a database-referenced attachment was accepted")
	}
}

func TestVerifySystemBackupRejectsUnsafeManifestPaths(t *testing.T) {
	_, files, manifest := writeSystemBackupForVerificationTest(t)
	manifest.Attachments[0].Path = "../outside.blob"
	archivePath := filepath.Join(t.TempDir(), "unsafe-path.zip")
	if err := os.WriteFile(archivePath, rebuildSystemBackupForTest(t, files, manifest), 0o600); err != nil {
		t.Fatalf("write backup with unsafe path: %v", err)
	}
	if _, err := VerifySystemBackup(context.Background(), archivePath); err == nil {
		t.Fatal("backup with a path traversal entry was accepted")
	}
}


func TestWriteSystemBackupRejectsNormalAttachmentBlobThatDiffersFromSQLiteHash(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(root, "attachments"))
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	record, err := store.Save(ctx, AttachmentInput{
		ID: "corrupted-normal-blob",
		FileName: "normal.txt",
		MediaType: "text/plain",
		Content: []byte("original attachment content"),
	}, keyring)
	if err != nil {
		t.Fatalf("AttachmentStore.Save() error = %v", err)
	}
	blobPath, err := store.storagePath(record.StorageKey)
	if err != nil {
		t.Fatalf("storagePath() error = %v", err)
	}
	if err := os.WriteFile(blobPath, []byte("altered attachment content"), 0o600); err != nil {
		t.Fatalf("corrupt attachment blob: %v", err)
	}
	var output bytes.Buffer
	if _, err := store.WriteSystemBackup(ctx, &output); err == nil {
		t.Fatal("backup accepted a normal attachment blob that disagrees with SQLite SHA-256 metadata")
	}
}
