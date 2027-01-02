package storage

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	systemBackupFormat = "pico-personal-system-backup"
	systemBackupVersion = 1
	systemBackupManifestName = "manifest.json"
)

type SystemBackupFile struct {
	Path string `json:"path"`
	SizeBytes int64 `json:"size_bytes"`
	SHA256 string `json:"sha256"`
}

type SystemBackupManifest struct {
	Format string `json:"format"`
	Version int `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	SchemaVersion int `json:"schema_version"`
	AppliedMigrations int `json:"applied_migrations"`
	Database SystemBackupFile `json:"database"`
	Attachments []SystemBackupFile `json:"attachments"`
}

type SystemBackupSummary struct {
	Attachments int
	Bytes int64
	SchemaVersion int
	CreatedAt time.Time
}

type backupContextReader struct {
	ctx context.Context
	reader io.Reader
}

func (reader backupContextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

// WriteSystemBackup writes a consistent SQLite snapshot and every attachment
// blob referenced by that snapshot. Encrypted records remain encrypted; the
// local master key is deliberately never included in the archive.
func (store *AttachmentStore) WriteSystemBackup(ctx context.Context, destination io.Writer) (SystemBackupSummary, error) {
	if store == nil || store.db == nil || store.db.sql == nil {
		return SystemBackupSummary{}, errors.New("attachment store is not initialized")
	}
	if destination == nil {
		return SystemBackupSummary{}, errors.New("backup destination is required")
	}
	if store.db.path == "" {
		return SystemBackupSummary{}, errors.New("system backups require a file-backed SQLite database")
	}
	if err := ctx.Err(); err != nil {
		return SystemBackupSummary{}, err
	}

	status, err := store.db.Status(ctx)
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("inspect database before backup: %w", err)
	}
	if !status.Initialized || status.CurrentVersion == 0 {
		return SystemBackupSummary{}, errors.New("database must be migrated before it can be backed up")
	}

	temporaryDirectory, err := os.MkdirTemp("", "pico-personal-backup-*")
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("create private backup workspace: %w", err)
	}
	defer os.RemoveAll(temporaryDirectory)
	if err := os.Chmod(temporaryDirectory, 0o700); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("secure backup workspace: %w", err)
	}

	snapshotPath := filepath.Join(temporaryDirectory, "database.sqlite")
	// VACUUM INTO produces a standalone, transactionally consistent snapshot,
	// including committed WAL content, without copying a live database file.
	quotedPath := "'" + strings.ReplaceAll(snapshotPath, "'", "''") + "'"
	if _, err := store.db.sql.ExecContext(ctx, "VACUUM INTO "+quotedPath); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("create consistent SQLite snapshot: %w", err)
	}
	if err := os.Chmod(snapshotPath, 0o600); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("secure SQLite snapshot: %w", err)
	}

	snapshotURI := (&url.URL{
		Scheme: "file",
		Path: filepath.ToSlash(snapshotPath),
		RawQuery: "mode=ro",
	}).String()
	snapshotDB, err := sql.Open("sqlite", snapshotURI)
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("open SQLite snapshot for attachment inventory: %w", err)
	}
	defer snapshotDB.Close()

	var snapshotSchemaVersion, snapshotMigrations int
	if err := snapshotDB.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version), 0), COUNT(*) FROM schema_migrations",
	).Scan(&snapshotSchemaVersion, &snapshotMigrations); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("read schema state from SQLite snapshot: %w", err)
	}
	if snapshotSchemaVersion == 0 || snapshotMigrations == 0 {
		return SystemBackupSummary{}, errors.New("SQLite snapshot is not initialized")
	}
	var quickCheck string
	if err := snapshotDB.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&quickCheck); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("check SQLite snapshot integrity: %w", err)
	}
	if quickCheck != "ok" {
		return SystemBackupSummary{}, fmt.Errorf("SQLite snapshot integrity check failed: %s", quickCheck)
	}

	rows, err := snapshotDB.QueryContext(ctx, "SELECT storage_key,size_bytes,sha256,content_encrypted FROM attachments ORDER BY storage_key")
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("read attachment inventory from snapshot: %w", err)
	}
	type attachmentBlobReference struct {
		storageKey string
		sizeBytes int64
		sha256 string
		contentEncrypted bool
	}
	attachments := make([]attachmentBlobReference, 0)
	for rows.Next() {
		var item attachmentBlobReference
		var encrypted int
		if err := rows.Scan(&item.storageKey,&item.sizeBytes,&item.sha256,&encrypted); err != nil {
			_ = rows.Close()
			return SystemBackupSummary{}, fmt.Errorf("read attachment metadata from snapshot: %w", err)
		}
		if item.sizeBytes < 0 || (encrypted != 0 && encrypted != 1) {
			_ = rows.Close()
			return SystemBackupSummary{}, errors.New("snapshot contains invalid attachment integrity metadata")
		}
		item.contentEncrypted = encrypted == 1
		attachments = append(attachments, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return SystemBackupSummary{}, fmt.Errorf("iterate attachment inventory from snapshot: %w", err)
	}
	if err := rows.Close(); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("close snapshot attachment inventory: %w", err)
	}

	zipWriter := zip.NewWriter(destination)
	finalized := false
	defer func() {
		if !finalized {
			_ = zipWriter.Close()
		}
	}()

	manifest := SystemBackupManifest{
		Format: systemBackupFormat,
		Version: systemBackupVersion,
		CreatedAt: time.Now().UTC(),
		SchemaVersion: snapshotSchemaVersion,
		AppliedMigrations: snapshotMigrations,
		Database: SystemBackupFile{Path: "database.sqlite"},
		Attachments: make([]SystemBackupFile, 0, len(attachments)),
	}
	databaseEntry, err := writeSystemBackupFile(ctx, zipWriter, "database.sqlite", snapshotPath)
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("add SQLite snapshot to backup: %w", err)
	}
	manifest.Database = databaseEntry
	summary := SystemBackupSummary{
		Attachments: len(attachments),
		Bytes: databaseEntry.SizeBytes,
		SchemaVersion: snapshotSchemaVersion,
		CreatedAt: manifest.CreatedAt,
	}

	for _, attachment := range attachments {
		if err := ctx.Err(); err != nil {
			return SystemBackupSummary{}, err
		}
		blobPath, err := store.storagePath(attachment.storageKey)
		if err != nil {
			return SystemBackupSummary{}, fmt.Errorf("invalid attachment reference in database snapshot: %w", err)
		}
		entryName := "attachments/" + attachment.storageKey
		entry, err := writeSystemBackupFile(ctx, zipWriter, entryName, blobPath)
		if err != nil {
			return SystemBackupSummary{}, fmt.Errorf("add attachment blob %q to backup: %w", attachment.storageKey, err)
		}
		// For normal attachments, SQLite stores the checksum and size of the
		// stored bytes. Encrypted attachments store plaintext checksums, so
		// their ciphertext is preserved and independently hashed in the ZIP.
		if !attachment.contentEncrypted &&
			(entry.SizeBytes != attachment.sizeBytes || !strings.EqualFold(entry.SHA256, attachment.sha256)) {
			return SystemBackupSummary{}, fmt.Errorf("normal attachment blob %q does not match its SQLite integrity metadata", attachment.storageKey)
		}
		manifest.Attachments = append(manifest.Attachments, entry)
		summary.Bytes += entry.SizeBytes
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return SystemBackupSummary{}, fmt.Errorf("encode system backup manifest: %w", err)
	}
	if err := writeSystemBackupBytes(zipWriter, systemBackupManifestName, manifestBytes); err != nil {
		return SystemBackupSummary{}, err
	}
	summary.Bytes += int64(len(manifestBytes))

	if err := zipWriter.Close(); err != nil {
		return SystemBackupSummary{}, fmt.Errorf("finalize system backup archive: %w", err)
	}
	finalized = true
	return summary, nil
}

func writeSystemBackupFile(ctx context.Context, writer *zip.Writer, entryName, sourcePath string) (SystemBackupFile, error) {
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("inspect source file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return SystemBackupFile{}, errors.New("backup source is not a regular file")
	}
	file, err := os.Open(sourcePath)
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("open source file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("inspect opened source file: %w", err)
	}
	if !os.SameFile(info, openedInfo) {
		return SystemBackupFile{}, errors.New("backup source changed while it was being opened")
	}

	header := &zip.FileHeader{Name: entryName, Method: zip.Deflate}
	header.SetMode(0o600)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("create ZIP entry: %w", err)
	}
	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(entry, hasher), backupContextReader{ctx: ctx, reader: file})
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("copy source into ZIP: %w", err)
	}
	afterInfo, err := file.Stat()
	if err != nil {
		return SystemBackupFile{}, fmt.Errorf("recheck source file: %w", err)
	}
	if written != openedInfo.Size() || afterInfo.Size() != openedInfo.Size() || !afterInfo.ModTime().Equal(openedInfo.ModTime()) {
		return SystemBackupFile{}, errors.New("backup source changed while it was being read")
	}
	return SystemBackupFile{
		Path: entryName,
		SizeBytes: written,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

func writeSystemBackupBytes(writer *zip.Writer, entryName string, content []byte) error {
	header := &zip.FileHeader{Name: entryName, Method: zip.Deflate}
	header.SetMode(0o600)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("create ZIP entry %q: %w", entryName, err)
	}
	if _, err := entry.Write(content); err != nil {
		return fmt.Errorf("write ZIP entry %q: %w", entryName, err)
	}
	return nil
}
