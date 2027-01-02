package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Managed archives live next to the active database. The HTTP surface accepts
// only generated base names and never exposes absolute filesystem paths.
var (
	archiveName          = regexp.MustCompile(`^backup-[0-9a-f]{32}\.zip$`)
	recoveryName         = regexp.MustCompile(`^recovery-[0-9a-f]{32}$`)
	ErrBackupUnavailable = errors.New("managed backup unavailable")
)

type BackupEntry struct {
	Name     string    `json:"name"`
	Modified time.Time `json:"modified"`
	Bytes    int64     `json:"bytes"`
}

func (store *AttachmentStore) backupDirectory(create bool) (string, error) {
	if store.db.path == "" {
		return "", ErrBackupUnavailable
	}
	db, err := filepath.EvalSymlinks(store.db.path)
	if err != nil {
		return "", err
	}
	dir := db + ".backups"
	attachments, err := filepath.EvalSymlinks(store.directory)
	if err != nil {
		return "", err
	}
	if dir == attachments || strings.HasPrefix(dir, attachments+string(os.PathSeparator)) || strings.HasPrefix(attachments, dir+string(os.PathSeparator)) {
		return "", ErrBackupUnavailable
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", ErrBackupUnavailable
	}
	return dir, nil
}

func (store *AttachmentStore) ListBackups() ([]BackupEntry, error) {
	entries := []BackupEntry{}
	dir, err := store.backupDirectory(false)
	if errors.Is(err, os.ErrNotExist) {
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if !archiveName.MatchString(file.Name()) {
			continue
		}
		info, err := file.Info()
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 {
			entries = append(entries, BackupEntry{Name: file.Name(), Modified: info.ModTime().UTC(), Bytes: info.Size()})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Modified.After(entries[j].Modified) })
	return entries, nil
}

// CreateManagedBackup verifies the staged file before publishing it. Linking
// is atomic and never replaces an existing backup, including a symlink.
func (store *AttachmentStore) CreateManagedBackup(ctx context.Context, name string) (SystemBackupVerification, error) {
	var empty SystemBackupVerification
	if !archiveName.MatchString(name) {
		return empty, ErrBackupUnavailable
	}
	dir, err := store.backupDirectory(true)
	if err != nil {
		return empty, err
	}
	f, err := os.CreateTemp(dir, ".creating-*")
	if err != nil {
		return empty, err
	}
	defer os.Remove(f.Name())
	_, err = store.WriteSystemBackup(ctx, f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return empty, err
	}
	verified, err := VerifySystemBackup(ctx, f.Name())
	if err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := os.Link(f.Name(), filepath.Join(dir, name)); err != nil {
		return empty, err
	}
	return verified, nil
}

func (store *AttachmentStore) archivePath(name string) (string, error) {
	if !archiveName.MatchString(name) {
		return "", ErrBackupUnavailable
	}
	dir, err := store.backupDirectory(false)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", ErrBackupUnavailable
	}
	return path, nil
}

func (store *AttachmentStore) VerifyManagedBackup(ctx context.Context, name string) (SystemBackupVerification, error) {
	path, err := store.archivePath(name)
	if err != nil {
		return SystemBackupVerification{}, err
	}
	return VerifySystemBackup(ctx, path)
}

// The approval is bound to the exact ZIP, even if another valid archive
// replaces it between preview and execution.
func (store *AttachmentStore) BackupDigest(ctx context.Context, name string, dst io.Writer) (string, error) {
	path, err := store.archivePath(name)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "", ErrBackupUnavailable
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h, dst), backupContextReader{ctx: ctx, reader: f}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (store *AttachmentStore) RestoreManagedBackup(ctx context.Context, name, digest, target string) (SystemBackupRestoreSummary, error) {
	var empty SystemBackupRestoreSummary
	if !recoveryName.MatchString(target) {
		return empty, ErrBackupUnavailable
	}
	dir, err := store.backupDirectory(false)
	if err != nil {
		return empty, err
	}
	// Restore only from a private copy whose bytes match the approved preview.
	f, err := os.CreateTemp(dir, ".restoring-*")
	if err != nil {
		return empty, err
	}
	defer os.Remove(f.Name())
	actual, err := store.BackupDigest(ctx, name, f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return empty, err
	}
	if actual != digest {
		return empty, ErrBackupUnavailable
	}
	return RestoreSystemBackup(ctx, f.Name(), filepath.Join(dir, target))
}
