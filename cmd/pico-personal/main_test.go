package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestBackupCreatePublishesPrivateArchiveWithoutOverwriting(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "data", "personal.db")
	attachmentPath := filepath.Join(root, "data", "attachments")
	outputPath := filepath.Join(root, "backups", "first.zip")

	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("db.Migrate() error = %v", err)
	}
	keyring, err := security.NewKeyring("backup-cli-test-v1", bytes.Repeat([]byte{0x61}, 32))
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewKeyring() error = %v", err)
	}
	if _, err := db.CreateDocument(ctx, storage.DocumentInput{
		ID: "backup-cli-document", Title: "Backup CLI", Content: "backup payload",
	}, keyring); err != nil {
		_ = db.Close()
		t.Fatalf("CreateDocument() error = %v", err)
	}
	store, err := storage.NewAttachmentStore(db, attachmentPath)
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	if _, err := store.Save(ctx, storage.AttachmentInput{
		ID: "backup-cli-attachment", FileName: "file.txt",
		MediaType: "text/plain", Content: []byte("attachment payload"),
	}, keyring); err != nil {
		_ = db.Close()
		t.Fatalf("AttachmentStore.Save() error = %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close source database: %v", err)
	}

	args := []string{"create", "--db", dbPath, "--attachments", attachmentPath, "--output", outputPath}
	if err := runBackup(ctx, args); err != nil {
		t.Fatalf("runBackup() error = %v", err)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatalf("stat generated backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file permissions = %o, want 0600", info.Mode().Perm())
	}
	file, err := os.Open(outputPath)
	if err != nil {
		t.Fatalf("open generated backup: %v", err)
	}
	stat, err := file.Stat()
	if err != nil {
		_ = file.Close()
		t.Fatalf("stat generated backup: %v", err)
	}
	reader, err := zip.NewReader(file, stat.Size())
	if err != nil {
		_ = file.Close()
		t.Fatalf("generated backup is not a valid ZIP: %v", err)
	}
	_ = file.Close()
	entries := make(map[string]bool)
	for _, entry := range reader.File {
		entries[entry.Name] = true
	}
	if !entries["manifest.json"] || !entries["database.sqlite"] {
		t.Fatalf("backup is missing required entries: %v", entries)
	}
	attachmentEntries := 0
	for name := range entries {
		if strings.HasPrefix(name, "attachments/") {
			attachmentEntries++
		}
	}
	if attachmentEntries != 1 {
		t.Fatalf("attachment entry count = %d, want 1", attachmentEntries)
	}
	if err := runBackup(ctx, []string{"verify", "--input", outputPath}); err != nil {
		t.Fatalf("backup verify rejected a backup created by the same CLI: %v", err)
	}
	invalidPath := filepath.Join(root, "backups", "invalid.zip")
	if err := os.WriteFile(invalidPath, []byte("not a ZIP archive"), 0o600); err != nil {
		t.Fatalf("write invalid archive: %v", err)
	}
	if err := runBackup(ctx, []string{"verify", "--input", invalidPath}); err == nil {
		t.Fatal("backup verify accepted an invalid ZIP archive")
	}
	restoreDirectory := filepath.Join(root, "restored-data")
	if err := runBackup(ctx, []string{"restore", "--input", outputPath, "--directory", restoreDirectory}); err != nil {
		t.Fatalf("backup restore rejected a valid archive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDirectory, "personal.db")); err != nil {
		t.Fatalf("CLI restore did not publish the SQLite database: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDirectory, "attachments")); err != nil {
		t.Fatalf("CLI restore did not publish the attachment directory: %v", err)
	}
	if err := runBackup(ctx, []string{"restore", "--input", outputPath, "--directory", restoreDirectory}); err == nil {
		t.Fatal("backup restore overwrote an existing destination")
	}

	original, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read generated backup: %v", err)
	}
	if err := runBackup(ctx, args); err == nil {
		t.Fatal("backup command overwrote an existing destination")
	}
	after, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read backup after overwrite attempt: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("existing backup changed after overwrite was rejected")
	}
}

func TestBackupRejectsOutputThroughSymlinkIntoAttachmentDirectory(t *testing.T) {
	root := t.TempDir()
	attachments := filepath.Join(root, "attachments")
	alias := filepath.Join(root, "external")
	if err := os.MkdirAll(attachments, 0o700); err != nil {
		t.Fatalf("create attachment directory: %v", err)
	}
	if err := os.Symlink(attachments, alias); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	output := filepath.Join(alias, "backup.zip")
	err := runBackup(context.Background(), []string{
		"create",
		"--db", filepath.Join(root, "not-created.db"),
		"--attachments", attachments,
		"--output", output,
	})
	if err == nil || !strings.Contains(err.Error(), "inside the attachment storage directory") {
		t.Fatalf("runBackup() error = %v, want attachment-directory rejection", err)
	}
	if _, err := os.Lstat(filepath.Join(attachments, "backup.zip")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup was created inside attachment storage: %v", err)
	}
}

func TestPathIsWithin(t *testing.T) {
	root := filepath.Join(string(os.PathSeparator), "var", "lib", "pico-personal", "attachments")
	tests := []struct {
		name string
		candidate string
		want bool
	}{
		{name: "directory itself", candidate: root, want: true},
		{name: "child", candidate: filepath.Join(root, "backup.zip"), want: true},
		{name: "sibling prefix", candidate: root + "-other/backup.zip", want: false},
		{name: "parent", candidate: filepath.Dir(root), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := pathIsWithin(root, test.candidate); got != test.want {
				t.Fatalf("pathIsWithin(%q, %q) = %v, want %v", root, test.candidate, got, test.want)
			}
		})
	}
}

func TestAPIListenAddressRequiresLoopbackByDefault(t *testing.T) {
	tests := []struct {
		name string
		address string
		allowRemote bool
		wantErr bool
	}{
		{name:"IPv4 loopback", address:"127.0.0.1:8787"},
		{name:"IPv6 loopback", address:"[::1]:8787"},
		{name:"wildcard requires explicit opt-in", address:"0.0.0.0:8787", wantErr:true},
		{name:"remote accepted only with opt-in", address:"0.0.0.0:8787", allowRemote:true},
		{name:"hostname rejected", address:"localhost:8787", wantErr:true},
		{name:"invalid address rejected", address:"not-an-address", wantErr:true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAPIListenAddress(test.address, test.allowRemote)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateAPIListenAddress(%q, %v) error = %v, wantErr %v",
					test.address, test.allowRemote, err, test.wantErr)
			}
		})
	}
}

func TestMCPCredentialProcessEnvironmentIsIsolatedByDefault(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"HOME=/home/owner",
		"LANG=pt_BR.UTF-8",
		"OPENAI_API_KEY=parent-provider-secret",
		"PICO_PERSONAL_API_TOKEN=owner-api-secret",
		"CUSTOM_SETTING=custom-value",
		"CALENDAR_API_TOKEN=old-parent-value",
	}
	credentials := map[string][]byte{
		"CALENDAR_API_TOKEN": []byte("vault-calendar-secret"),
		"GOOGLE_REFRESH_TOKEN": []byte("vault-refresh-secret"),
	}
	env, err := buildCredentialProcessEnvironment(parent, credentials, false, nil)
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment() error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["PATH"] != "/usr/bin" || values["HOME"] != "/home/owner" || values["LANG"] != "pt_BR.UTF-8" {
		t.Fatalf("safe process baseline missing: %+v", values)
	}
	if values["CALENDAR_API_TOKEN"] != "vault-calendar-secret" ||
		values["GOOGLE_REFRESH_TOKEN"] != "vault-refresh-secret" {
		t.Fatalf("vault credentials not injected into child environment: %+v", values)
	}
	if _, ok := values["OPENAI_API_KEY"]; ok {
		t.Fatal("unrelated model provider secret was inherited by the MCP child")
	}
	if _, ok := values["PICO_PERSONAL_API_TOKEN"]; ok {
		t.Fatal("PicoPersonal API bearer token was inherited by the MCP child")
	}
	if values["CUSTOM_SETTING"] != "" {
		t.Fatal("non-allowlisted parent setting was inherited without opt-in")
	}
}

func TestMCPCredentialProcessEnvironmentSupportsExplicitPassThrough(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"CUSTOM_SETTING=custom-value",
		"OPENAI_API_KEY=parent-provider-secret",
	}
	credentials := map[string][]byte{"CALENDAR_API_TOKEN":[]byte("vault-secret")}
	env, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"CUSTOM_SETTING"})
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment(pass-env) error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["CUSTOM_SETTING"] != "custom-value" {
		t.Fatalf("explicit pass-through missing: %+v", values)
	}
	if _, ok := values["OPENAI_API_KEY"]; ok {
		t.Fatal("unrequested provider secret was inherited")
	}
	if values["CALENDAR_API_TOKEN"] != "vault-secret" {
		t.Fatal("vault credential was not injected")
	}
	if _, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"PATH"}); err == nil {
		t.Fatal("reserved PATH was accepted as an explicit pass-through")
	}
	if _, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"MISSING_SETTING"}); err == nil {
		t.Fatal("missing pass-through variable was silently ignored")
	}
}

func TestMCPCredentialProcessEnvironmentRequiresExplicitFullInheritance(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"OPENAI_API_KEY=parent-provider-secret",
		"PICO_PERSONAL_API_TOKEN=owner-api-secret",
	}
	env, err := buildCredentialProcessEnvironment(parent, nil, true, nil)
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment(inherit) error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["OPENAI_API_KEY"] != "parent-provider-secret" ||
		values["PICO_PERSONAL_API_TOKEN"] != "owner-api-secret" {
		t.Fatalf("explicit full inheritance did not preserve parent environment: %+v", values)
	}
}

func TestMCPCredentialProcessEnvironmentRejectsInvalidCredentialValues(t *testing.T) {
	parent := []string{"PATH=/usr/bin"}
	for name, value := range map[string][]byte{
		"LD_PRELOAD": []byte("bad"),
		"CALENDAR_API_TOKEN": []byte{'a', 0, 'b'},
		"EMPTY_TOKEN": nil,
	} {
		if _, err := buildCredentialProcessEnvironment(parent, map[string][]byte{name:value}, false, nil); err == nil {
			t.Errorf("invalid credential %q was accepted", name)
		}
	}
}

func parseEnvironmentForTest(entries []string) map[string]string {
	values := make(map[string]string)
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}

func TestCredentialSetImportsFromEnvironmentAndEncryptsValue(t *testing.T) {
	t.Setenv("PICO_IMPORT_CALENDAR_TOKEN", "calendar-token-from-environment")
	root := t.TempDir()
	dbPath := filepath.Join(root, "credentials.db")
	keyPath := filepath.Join(root, "config", "master.key")
	const keyID = "credential-cli-test-v1"

	err := runCredentialSet(context.Background(), []string{
		"--provider", "calendar",
		"--name", "CALENDAR_API_TOKEN",
		"--from-env", "PICO_IMPORT_CALENDAR_TOKEN",
		"--db", dbPath,
		"--key-file", keyPath,
		"--key-id", keyID,
	})
	if err != nil {
		t.Fatalf("runCredentialSet() error = %v", err)
	}
	if _, ok := os.LookupEnv("PICO_IMPORT_CALENDAR_TOKEN"); ok {
		t.Fatal("temporary credential import environment variable was not cleared")
	}

	db, err := storage.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	defer db.Close()
	keyring, err := security.LoadOrCreate(keyPath, keyID)
	if err != nil {
		t.Fatalf("LoadOrCreate() error = %v", err)
	}
	values, err := db.ResolveCredentialEnvironment(context.Background(), "calendar", keyring)
	if err != nil {
		t.Fatalf("ResolveCredentialEnvironment() error = %v", err)
	}
	defer wipeCredentialMap(values)
	if !bytes.Equal(values["CALENDAR_API_TOKEN"], []byte("calendar-token-from-environment")) {
		t.Fatal("credential CLI did not import the expected environment value")
	}
}
