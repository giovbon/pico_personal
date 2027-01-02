package storage

import (
	"archive/zip"
	"bytes"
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
	"path"
	"path/filepath"
	"strings"
)

const (
	maxSystemBackupEntries = 100_001
	maxSystemBackupManifestBytes int64 = 16 << 20
	maxSystemBackupEntryBytes uint64 = 1 << 40
	maxSystemBackupTotalBytes uint64 = 4 << 40
)

type SystemBackupVerification struct {
	CreatedAt time.Time
	SchemaVersion int
	AppliedMigrations int
	Attachments int
	Files int
	Bytes int64
}

// VerifySystemBackup validates a system backup without changing the archive or
// application data. It checks every ZIP entry, manifest checksum, SQLite
// integrity/foreign keys and the exact attachment inventory in the snapshot.
func VerifySystemBackup(ctx context.Context, archivePath string) (SystemBackupVerification, error) {
	if strings.TrimSpace(archivePath) == "" {
		return SystemBackupVerification{}, errors.New("backup archive path is required")
	}
	if err := ctx.Err(); err != nil {
		return SystemBackupVerification{}, err
	}
	info, err := os.Lstat(archivePath)
	if err != nil {
		return SystemBackupVerification{}, fmt.Errorf("inspect backup archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return SystemBackupVerification{}, errors.New("backup archive must be a regular file, not a symbolic link")
	}

	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return SystemBackupVerification{}, fmt.Errorf("open backup ZIP: %w", err)
	}
	defer reader.Close()
	if len(reader.File) < 2 || len(reader.File) > maxSystemBackupEntries {
		return SystemBackupVerification{}, errors.New("backup ZIP has an invalid number of entries")
	}

	zipFiles := make(map[string]*zip.File, len(reader.File))
	for _, file := range reader.File {
		if err := validateSystemBackupZipPath(file.Name); err != nil {
			return SystemBackupVerification{}, err
		}
		if file.FileInfo().IsDir() || file.Mode()&os.ModeSymlink != 0 {
			return SystemBackupVerification{}, fmt.Errorf("backup entry %q is not a regular file", file.Name)
		}
		if _, exists := zipFiles[file.Name]; exists {
			return SystemBackupVerification{}, fmt.Errorf("backup contains duplicate ZIP path %q", file.Name)
		}
		zipFiles[file.Name] = file
	}

	manifestFile, exists := zipFiles[systemBackupManifestName]
	if !exists {
		return SystemBackupVerification{}, errors.New("system backup manifest is missing")
	}
	manifestBytes, err := readSystemBackupManifest(manifestFile)
	if err != nil {
		return SystemBackupVerification{}, err
	}
	var manifest SystemBackupManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return SystemBackupVerification{}, fmt.Errorf("decode system backup manifest: %w", err)
	}
	expectedFiles, attachmentPaths, err := validateSystemBackupManifest(manifest)
	if err != nil {
		return SystemBackupVerification{}, err
	}
	if len(zipFiles) != len(expectedFiles)+1 {
		return SystemBackupVerification{}, errors.New("backup ZIP contains missing or unlisted files")
	}

	var totalBytes uint64
	for name, expected := range expectedFiles {
		file, exists := zipFiles[name]
		if !exists {
			return SystemBackupVerification{}, fmt.Errorf("backup entry %q is missing", name)
		}
		if expected.SizeBytes < 0 || uint64(expected.SizeBytes) != file.UncompressedSize64 {
			return SystemBackupVerification{}, fmt.Errorf("backup entry %q has an invalid declared size", name)
		}
		if file.UncompressedSize64 > maxSystemBackupEntryBytes ||
			totalBytes > maxSystemBackupTotalBytes-file.UncompressedSize64 {
			return SystemBackupVerification{}, errors.New("backup exceeds the supported uncompressed size limit")
		}
		totalBytes += file.UncompressedSize64
	}
	if totalBytes > maxSystemBackupTotalBytes {
		return SystemBackupVerification{}, errors.New("backup exceeds the supported uncompressed size limit")
	}

	temporaryDirectory, err := os.MkdirTemp("", "pico-personal-verify-*")
	if err != nil {
		return SystemBackupVerification{}, fmt.Errorf("create private verification workspace: %w", err)
	}
	defer os.RemoveAll(temporaryDirectory)
	if err := os.Chmod(temporaryDirectory, 0o700); err != nil {
		return SystemBackupVerification{}, fmt.Errorf("secure verification workspace: %w", err)
	}
	databasePath := filepath.Join(temporaryDirectory, "database.sqlite")

	orderedPaths := make([]string, 0, len(expectedFiles))
	orderedPaths = append(orderedPaths, manifest.Database.Path)
	for _, attachment := range manifest.Attachments {
		orderedPaths = append(orderedPaths, attachment.Path)
	}
	var totalVerifiedBytes int64
	for _, name := range orderedPaths {
		if err := ctx.Err(); err != nil {
			return SystemBackupVerification{}, err
		}
		file := zipFiles[name]
		expected := expectedFiles[name]
		var destination io.Writer = io.Discard
		var databaseFile *os.File
		if name == manifest.Database.Path {
			databaseFile, err = os.OpenFile(databasePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return SystemBackupVerification{}, fmt.Errorf("create temporary SQLite snapshot: %w", err)
			}
			destination = databaseFile
		}
		written, checksum, copyErr := copyAndHashSystemBackupEntry(ctx, file, destination)
		if databaseFile != nil {
			if syncErr := databaseFile.Sync(); syncErr != nil && copyErr == nil {
				copyErr = fmt.Errorf("sync temporary SQLite snapshot: %w", syncErr)
			}
			if closeErr := databaseFile.Close(); closeErr != nil && copyErr == nil {
				copyErr = fmt.Errorf("close temporary SQLite snapshot: %w", closeErr)
			}
		}
		if copyErr != nil {
			return SystemBackupVerification{}, fmt.Errorf("read backup entry %q: %w", name, copyErr)
		}
		if written != expected.SizeBytes || !strings.EqualFold(checksum, expected.SHA256) {
			return SystemBackupVerification{}, fmt.Errorf("backup entry %q failed its size or SHA-256 check", name)
		}
		totalVerifiedBytes += written
	}

	if err := verifySystemBackupDatabase(ctx, databasePath, manifest, attachmentPaths); err != nil {
		return SystemBackupVerification{}, err
	}
	if totalVerifiedBytes > int64(maxSystemBackupTotalBytes) {
		return SystemBackupVerification{}, errors.New("verified backup size exceeds the supported limit")
	}
	return SystemBackupVerification{
		CreatedAt: manifest.CreatedAt,
		SchemaVersion: manifest.SchemaVersion,
		AppliedMigrations: manifest.AppliedMigrations,
		Attachments: len(manifest.Attachments),
		Files: len(expectedFiles),
		Bytes: totalVerifiedBytes,
	}, nil
}

func validateSystemBackupZipPath(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "\\") || path.IsAbs(name) {
		return fmt.Errorf("invalid backup ZIP path %q", name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != name {
		return fmt.Errorf("unsafe backup ZIP path %q", name)
	}
	return nil
}

func readSystemBackupManifest(file *zip.File) ([]byte, error) {
	if file.UncompressedSize64 > uint64(maxSystemBackupManifestBytes) {
		return nil, errors.New("system backup manifest exceeds its size limit")
	}
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("open system backup manifest: %w", err)
	}
	content, readErr := io.ReadAll(io.LimitReader(reader, maxSystemBackupManifestBytes+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read system backup manifest: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close system backup manifest: %w", closeErr)
	}
	if int64(len(content)) > maxSystemBackupManifestBytes || uint64(len(content)) != file.UncompressedSize64 {
		return nil, errors.New("system backup manifest has an invalid size")
	}
	return content, nil
}

func validateSystemBackupManifest(manifest SystemBackupManifest) (map[string]SystemBackupFile, map[string]struct{}, error) {
	if manifest.Format != systemBackupFormat || manifest.Version != systemBackupVersion {
		return nil, nil, errors.New("unsupported system backup format or version")
	}
	if manifest.CreatedAt.IsZero() || manifest.SchemaVersion < 1 || manifest.AppliedMigrations < 1 {
		return nil, nil, errors.New("system backup manifest is missing required metadata")
	}
	if manifest.Database.Path != "database.sqlite" || manifest.Database.SizeBytes <= 0 {
		return nil, nil, errors.New("system backup manifest has an invalid database entry")
	}
	if err := validateSystemBackupChecksum(manifest.Database.SHA256); err != nil {
		return nil, nil, fmt.Errorf("system backup database checksum: %w", err)
	}
	if len(manifest.Attachments)+1 > maxSystemBackupEntries-1 {
		return nil, nil, errors.New("system backup manifest contains too many attachments")
	}

	expected := map[string]SystemBackupFile{
		manifest.Database.Path: manifest.Database,
	}
	attachmentPaths := make(map[string]struct{}, len(manifest.Attachments))
	for _, attachment := range manifest.Attachments {
		if !strings.HasPrefix(attachment.Path, "attachments/") {
			return nil, nil, errors.New("system backup attachment path is invalid")
		}
		if err := validateSystemBackupZipPath(attachment.Path); err != nil {
			return nil, nil, err
		}
		storageKey := strings.TrimPrefix(attachment.Path, "attachments/")
		if !validSystemBackupStorageKey(storageKey) || attachment.SizeBytes < 0 {
			return nil, nil, errors.New("system backup attachment metadata is invalid")
		}
		if err := validateSystemBackupChecksum(attachment.SHA256); err != nil {
			return nil, nil, fmt.Errorf("system backup attachment checksum: %w", err)
		}
		if _, exists := expected[attachment.Path]; exists {
			return nil, nil, fmt.Errorf("system backup manifest repeats path %q", attachment.Path)
		}
		expected[attachment.Path] = attachment
		attachmentPaths[storageKey] = struct{}{}
	}
	return expected, attachmentPaths, nil
}

func validateSystemBackupChecksum(value string) error {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return errors.New("checksum must be a 32-byte hexadecimal SHA-256 value")
	}
	return nil
}

func validSystemBackupStorageKey(value string) bool {
	if len(value) != 69 || !strings.HasSuffix(value, ".blob") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimSuffix(value, ".blob"))
	return err == nil && len(decoded) == 32
}

func copyAndHashSystemBackupEntry(ctx context.Context, file *zip.File, destination io.Writer) (int64, string, error) {
	reader, err := file.Open()
	if err != nil {
		return 0, "", fmt.Errorf("open ZIP entry: %w", err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(destination, hasher), backupContextReader{ctx: ctx, reader: reader})
	closeErr := reader.Close()
	if copyErr != nil {
		return written, "", fmt.Errorf("copy ZIP entry: %w", copyErr)
	}
	if closeErr != nil {
		return written, "", fmt.Errorf("close ZIP entry: %w", closeErr)
	}
	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func verifySystemBackupDatabase(ctx context.Context, databasePath string, manifest SystemBackupManifest, attachmentPaths map[string]struct{}) error {
	databaseURI := (&url.URL{
		Scheme: "file",
		Path: filepath.ToSlash(databasePath),
		RawQuery: "mode=ro",
	}).String()
	db, err := sql.Open("sqlite", databaseURI)
	if err != nil {
		return fmt.Errorf("open SQLite backup snapshot: %w", err)
	}
	defer db.Close()

	var quickCheck string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&quickCheck); err != nil {
		return fmt.Errorf("run SQLite quick_check: %w", err)
	}
	if quickCheck != "ok" {
		return errors.New("backup SQLite quick_check reported integrity errors")
	}

	var schemaVersion, appliedMigrations int
	if err := db.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version), 0), COUNT(*) FROM schema_migrations",
	).Scan(&schemaVersion, &appliedMigrations); err != nil {
		return fmt.Errorf("read restored database migration state: %w", err)
	}
	if schemaVersion != manifest.SchemaVersion || appliedMigrations != manifest.AppliedMigrations {
		return errors.New("backup manifest schema metadata does not match its SQLite snapshot")
	}

	foreignKeys, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("run SQLite foreign_key_check: %w", err)
	}
	if foreignKeys.Next() {
		var table string
		var rowID sql.NullInt64
		var parent string
		var foreignKeyID int
		if err := foreignKeys.Scan(&table, &rowID, &parent, &foreignKeyID); err != nil {
			_ = foreignKeys.Close()
			return fmt.Errorf("read SQLite foreign-key violation: %w", err)
		}
		_ = foreignKeys.Close()
		return fmt.Errorf("backup SQLite snapshot has a foreign-key violation in table %q", table)
	}
	if err := foreignKeys.Err(); err != nil {
		_ = foreignKeys.Close()
		return fmt.Errorf("iterate SQLite foreign_key_check: %w", err)
	}
	if err := foreignKeys.Close(); err != nil {
		return fmt.Errorf("close SQLite foreign_key_check: %w", err)
	}

	rows, err := db.QueryContext(ctx, "SELECT storage_key FROM attachments ORDER BY storage_key")
	if err != nil {
		return fmt.Errorf("read SQLite attachment inventory: %w", err)
	}
	seen := make(map[string]struct{}, len(attachmentPaths))
	for rows.Next() {
		var storageKey string
		if err := rows.Scan(&storageKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read SQLite attachment storage key: %w", err)
		}
		if !validSystemBackupStorageKey(storageKey) {
			_ = rows.Close()
			return errors.New("backup SQLite snapshot contains an invalid attachment storage key")
		}
		if _, exists := attachmentPaths[storageKey]; !exists {
			_ = rows.Close()
			return errors.New("backup ZIP is missing an attachment referenced by SQLite")
		}
		seen[storageKey] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate SQLite attachment inventory: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close SQLite attachment inventory: %w", err)
	}
	if len(seen) != len(attachmentPaths) {
		return errors.New("backup ZIP contains attachment blobs not referenced by SQLite")
	}
	return nil
}
