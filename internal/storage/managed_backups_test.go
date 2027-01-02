package storage

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

const (
	managedName   = "backup-0123456789abcdef0123456789abcdef.zip"
	managedTarget = "recovery-0123456789abcdef0123456789abcdef"
)

func TestManagedBackupUsesApprovedSnapshot(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(t.TempDir(), "attachments"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateManagedBackup(ctx, managedName); err != nil {
		t.Fatal(err)
	}
	digest, err := store.BackupDigest(ctx, managedName, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	current := ConsoleSettings{SearchLimit: 7, HybridSearch: false}
	if err := db.SetConsoleSettings(ctx, current); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateManagedBackup(ctx, managedName); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwriting archive: %v", err)
	}
	restored, err := store.RestoreManagedBackup(ctx, managedName, digest, managedTarget)
	if err != nil {
		t.Fatal(err)
	}
	copyDB, err := Open(ctx, restored.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	if settings, err := copyDB.ConsoleSettings(ctx); err != nil || settings != (ConsoleSettings{SearchLimit: 20, HybridSearch: true}) {
		t.Fatalf("restored settings %+v, %v", settings, err)
	}
	if settings, err := db.ConsoleSettings(ctx); err != nil || settings != current {
		t.Fatalf("live settings %+v, %v", settings, err)
	}

	const other = "backup-11111111111111111111111111111111.zip"
	const newTarget = "recovery-11111111111111111111111111111111"
	dir := db.path + ".backups"
	path := filepath.Join(dir, managedName)
	if _, err := store.CreateManagedBackup(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, other), path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RestoreManagedBackup(ctx, managedName, digest, newTarget); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("accepted a different valid ZIP: %v", err)
	}
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyManagedBackup(ctx, managedName); err == nil {
		t.Fatal("verified corrupt archive")
	}
	bad, err := store.BackupDigest(ctx, managedName, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RestoreManagedBackup(ctx, managedName, bad, newTarget); err == nil {
		t.Fatal("restored corrupt archive")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 || files[0].Name() != managedName || files[1].Name() != managedTarget {
		t.Fatalf("unexpected files after failure: %v, %v", files, err)
	}
}

func TestManagedBackupsRejectUnsafePaths(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	store, err := NewAttachmentStore(db, filepath.Join(t.TempDir(), "attachments"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateManagedBackup(ctx, "../"+managedName); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal("accepted unsafe archive name")
	}
	if _, err := store.RestoreManagedBackup(ctx, managedName, "", "../"+managedTarget); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal("accepted unsafe recovery path")
	}
	if _, err := store.CreateManagedBackup(ctx, managedName); err != nil {
		t.Fatal(err)
	}
	dir := db.path + ".backups"
	path := filepath.Join(dir, managedName)
	link := "backup-22222222222222222222222222222222.zip"
	if err := os.Symlink(path, filepath.Join(dir, link)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if items, err := store.ListBackups(); err != nil || len(items) != 0 {
		t.Fatalf("unsafe list %v, %v", items, err)
	}
	for _, name := range []string{link, managedName} {
		if _, err := store.VerifyManagedBackup(ctx, name); !errors.Is(err, ErrBackupUnavailable) {
			t.Fatalf("unsafe file %s: %v", name, err)
		}
	}
	if err := os.Rename(dir, dir+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+".real", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListBackups(); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal("accepted directory symlink")
	}
}
