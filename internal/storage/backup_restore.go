package storage

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type SystemBackupRestoreSummary struct {
	DatabasePath string
	AttachmentDirectory string
	Attachments int
	Bytes int64
	SchemaVersion int
}

// RestoreSystemBackup restores a verified archive into a new application data
// directory. It stages and validates all files before creating the destination;
// an existing destination is never overwritten.
func RestoreSystemBackup(ctx context.Context, archivePath, destination string) (SystemBackupRestoreSummary, error) {
	if strings.TrimSpace(archivePath) == "" {
		return SystemBackupRestoreSummary{}, errors.New("backup archive path is required")
	}
	if strings.TrimSpace(destination) == "" {
		return SystemBackupRestoreSummary{}, errors.New("restore destination directory is required")
	}
	if err := ctx.Err(); err != nil {
		return SystemBackupRestoreSummary{}, err
	}

	// Complete pre-validation happens before any destination or staging files
	// are created. The second pass below rechecks each extracted file's hash.
	verified, err := VerifySystemBackup(ctx, archivePath)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("refuse to restore an invalid backup: %w", err)
	}

	archiveInfo, err := os.Lstat(archivePath)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("inspect backup archive before restore: %w", err)
	}
	if archiveInfo.Mode()&os.ModeSymlink != 0 || !archiveInfo.Mode().IsRegular() {
		return SystemBackupRestoreSummary{}, errors.New("backup archive must be a regular file, not a symbolic link")
	}
	archiveFile, err := os.Open(archivePath)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("reopen verified backup archive: %w", err)
	}
	defer archiveFile.Close()
	openedInfo, err := archiveFile.Stat()
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("inspect opened backup archive: %w", err)
	}
	if !os.SameFile(archiveInfo, openedInfo) {
		return SystemBackupRestoreSummary{}, errors.New("backup archive changed between verification and restore")
	}
	archiveReader, err := zip.NewReader(archiveFile, openedInfo.Size())
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("reopen verified backup ZIP: %w", err)
	}
	if len(archiveReader.File) < 2 || len(archiveReader.File) > maxSystemBackupEntries {
		return SystemBackupRestoreSummary{}, errors.New("backup archive changed to an invalid number of entries")
	}

	zipFiles := make(map[string]*zip.File, len(archiveReader.File))
	for _, file := range archiveReader.File {
		if err := validateSystemBackupZipPath(file.Name); err != nil {
			return SystemBackupRestoreSummary{}, err
		}
		if !file.Mode().IsRegular() {
			return SystemBackupRestoreSummary{}, fmt.Errorf("backup entry %q is not a regular file", file.Name)
		}
		if _, exists := zipFiles[file.Name]; exists {
			return SystemBackupRestoreSummary{}, fmt.Errorf("backup contains duplicate ZIP path %q", file.Name)
		}
		zipFiles[file.Name] = file
	}

	manifestFile, exists := zipFiles[systemBackupManifestName]
	if !exists {
		return SystemBackupRestoreSummary{}, errors.New("system backup manifest is missing")
	}
	manifestBytes, err := readSystemBackupManifest(manifestFile)
	if err != nil {
		return SystemBackupRestoreSummary{}, err
	}
	var manifest SystemBackupManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("decode system backup manifest: %w", err)
	}
	expectedFiles, attachmentPaths, err := validateSystemBackupManifest(manifest)
	if err != nil {
		return SystemBackupRestoreSummary{}, err
	}
	if len(zipFiles) < 2 || len(zipFiles) > maxSystemBackupEntries ||
		len(zipFiles) != len(expectedFiles)+1 ||
		manifest.SchemaVersion != verified.SchemaVersion ||
		manifest.AppliedMigrations != verified.AppliedMigrations ||
		!manifest.CreatedAt.Equal(verified.CreatedAt) ||
		len(manifest.Attachments) != verified.Attachments {
		return SystemBackupRestoreSummary{}, errors.New("backup archive changed after verification")
	}
	var totalUncompressed uint64
	for name, expected := range expectedFiles {
		file, exists := zipFiles[name]
		if !exists || expected.SizeBytes < 0 || uint64(expected.SizeBytes) != file.UncompressedSize64 {
			return SystemBackupRestoreSummary{}, fmt.Errorf("backup entry %q changed after verification", name)
		}
		if file.UncompressedSize64 > maxSystemBackupEntryBytes ||
			totalUncompressed > maxSystemBackupTotalBytes-file.UncompressedSize64 {
			return SystemBackupRestoreSummary{}, errors.New("backup archive changed to exceed restore size limits")
		}
		totalUncompressed += file.UncompressedSize64
	}

	absoluteDestination, err := filepath.Abs(destination)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("resolve restore destination: %w", err)
	}
	if filepath.Base(absoluteDestination) == string(os.PathSeparator) ||
		absoluteDestination == filepath.Dir(absoluteDestination) {
		return SystemBackupRestoreSummary{}, errors.New("restore destination must be a new directory below a parent directory")
	}
	parent := filepath.Dir(absoluteDestination)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("create restore destination parent: %w", err)
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("resolve restore destination parent: %w", err)
	}
	finalDirectory := filepath.Join(resolvedParent, filepath.Base(absoluteDestination))
	if _, err := os.Lstat(finalDirectory); err == nil {
		return SystemBackupRestoreSummary{}, errors.New("restore destination already exists; choose a new empty path")
	} else if !errors.Is(err, os.ErrNotExist) {
		return SystemBackupRestoreSummary{}, fmt.Errorf("inspect restore destination: %w", err)
	}

	staging, err := os.MkdirTemp(resolvedParent, ".pico-personal-restore-*")
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("create private restore staging directory: %w", err)
	}
	defer os.RemoveAll(staging)
	if err := os.Chmod(staging, 0o700); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("secure restore staging directory: %w", err)
	}

	databasePath := filepath.Join(staging, "personal.db")
	databaseEntry := zipFiles[manifest.Database.Path]
	databaseFile, err := os.OpenFile(databasePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("create restored SQLite database: %w", err)
	}
	written, checksum, copyErr := copyAndHashSystemBackupEntry(ctx, databaseEntry, databaseFile)
	if syncErr := databaseFile.Sync(); syncErr != nil && copyErr == nil {
		copyErr = fmt.Errorf("sync restored SQLite database: %w", syncErr)
	}
	if closeErr := databaseFile.Close(); closeErr != nil && copyErr == nil {
		copyErr = fmt.Errorf("close restored SQLite database: %w", closeErr)
	}
	if copyErr != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("extract restored SQLite database: %w", copyErr)
	}
	if written != manifest.Database.SizeBytes || !strings.EqualFold(checksum, manifest.Database.SHA256) {
		return SystemBackupRestoreSummary{}, errors.New("restored SQLite database failed its size or SHA-256 check")
	}

	attachmentDirectory := filepath.Join(staging, "attachments")
	if err := os.Mkdir(attachmentDirectory, 0o700); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("create restored attachment directory: %w", err)
	}
	var totalBytes = written
	for _, attachment := range manifest.Attachments {
		if err := ctx.Err(); err != nil {
			return SystemBackupRestoreSummary{}, err
		}
		storageKey := strings.TrimPrefix(attachment.Path, "attachments/")
		if !validSystemBackupStorageKey(storageKey) {
			return SystemBackupRestoreSummary{}, errors.New("backup contains an invalid attachment storage key")
		}
		targetPath := filepath.Join(attachmentDirectory, storageKey)
		targetFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return SystemBackupRestoreSummary{}, fmt.Errorf("create restored attachment blob: %w", err)
		}
		file := zipFiles[attachment.Path]
		written, checksum, copyErr := copyAndHashSystemBackupEntry(ctx, file, targetFile)
		if syncErr := targetFile.Sync(); syncErr != nil && copyErr == nil {
			copyErr = fmt.Errorf("sync restored attachment blob: %w", syncErr)
		}
		if closeErr := targetFile.Close(); closeErr != nil && copyErr == nil {
			copyErr = fmt.Errorf("close restored attachment blob: %w", closeErr)
		}
		if copyErr != nil {
			return SystemBackupRestoreSummary{}, fmt.Errorf("extract attachment %q: %w", storageKey, copyErr)
		}
		if written != attachment.SizeBytes || !strings.EqualFold(checksum, attachment.SHA256) {
			return SystemBackupRestoreSummary{}, fmt.Errorf("restored attachment %q failed its size or SHA-256 check", storageKey)
		}
		totalBytes += written
	}
	if err := verifySystemBackupDatabase(ctx, databasePath, manifest, attachmentPaths); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("verify staged restored database: %w", err)
	}
	if err := syncDirectory(attachmentDirectory); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("sync restored attachment directory: %w", err)
	}
	if err := syncDirectory(staging); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("sync restore staging directory: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return SystemBackupRestoreSummary{}, err
	}

	// Reserve the final path exclusively. The staged contents are then moved
	// into this owner-only directory; failures remove only this new destination.
	if err := os.Mkdir(finalDirectory, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return SystemBackupRestoreSummary{}, errors.New("restore destination already exists; choose a new empty path")
		}
		return SystemBackupRestoreSummary{}, fmt.Errorf("reserve restore destination: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(finalDirectory)
		}
	}()
	if err := os.Rename(databasePath, filepath.Join(finalDirectory, "personal.db")); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("publish restored SQLite database: %w", err)
	}
	if err := os.Rename(attachmentDirectory, filepath.Join(finalDirectory, "attachments")); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("publish restored attachment directory: %w", err)
	}
	if err := syncDirectory(finalDirectory); err != nil {
		return SystemBackupRestoreSummary{}, fmt.Errorf("sync published restore directory: %w", err)
	}
	published = true
	return SystemBackupRestoreSummary{
		DatabasePath: filepath.Join(finalDirectory, "personal.db"),
		AttachmentDirectory: filepath.Join(finalDirectory, "attachments"),
		Attachments: len(manifest.Attachments),
		Bytes: totalBytes,
		SchemaVersion: manifest.SchemaVersion,
	}, nil
}

func syncDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}
