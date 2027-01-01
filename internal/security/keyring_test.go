package security

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	ring, err := NewKeyring("test-v1", key)
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	aad, err := AssociatedData("memories", "memory-123")
	if err != nil {
		t.Fatalf("AssociatedData() error = %v", err)
	}
	plaintext := []byte("a private project detail")

	sealed, err := ring.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if bytes.Contains(sealed, plaintext) {
		t.Fatal("ciphertext contains the plaintext")
	}

	opened, err := ring.Decrypt(ring.KeyID(), sealed, aad)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", opened, plaintext)
	}
}

func TestEncryptionUsesFreshNonce(t *testing.T) {
	ring, err := NewKeyring("test-v1", bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	first, err := ring.Encrypt([]byte("same text"), []byte("same aad"))
	if err != nil {
		t.Fatalf("first Encrypt() error = %v", err)
	}
	second, err := ring.Encrypt([]byte("same text"), []byte("same aad"))
	if err != nil {
		t.Fatalf("second Encrypt() error = %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two encryptions of the same plaintext produced identical ciphertext")
	}
}

func TestDecryptRejectsWrongKeyIDAndAAD(t *testing.T) {
	ring, err := NewKeyring("test-v1", bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	sealed, err := ring.Encrypt([]byte("sensitive"), []byte("documents:doc-1"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	if _, err := ring.Decrypt("other-key", sealed, []byte("documents:doc-1")); err == nil {
		t.Fatal("Decrypt() accepted an incorrect key ID")
	}
	if _, err := ring.Decrypt("test-v1", sealed, []byte("documents:doc-2")); err == nil {
		t.Fatal("Decrypt() accepted different associated data")
	}
}

func TestNewKeyringRejectsInvalidKey(t *testing.T) {
	if _, err := NewKeyring("test-v1", []byte("too short")); err == nil {
		t.Fatal("NewKeyring() accepted a key shorter than 32 bytes")
	}
	if _, err := NewKeyring("", bytes.Repeat([]byte{0x33}, 32)); err == nil {
		t.Fatal("NewKeyring() accepted an empty key ID")
	}
}

func TestLoadOrCreatePersistsKeyWithRestrictedPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permission semantics are not available on Windows")
	}

	path := filepath.Join(t.TempDir(), "keys", "master.key")
	first, err := LoadOrCreate(path, "local-v1")
	if err != nil {
		t.Fatalf("LoadOrCreate() first call error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("master key permissions = %04o, want 0600", info.Mode().Perm())
	}

	second, err := LoadOrCreate(path, "local-v1")
	if err != nil {
		t.Fatalf("LoadOrCreate() second call error = %v", err)
	}
	if _, err := LoadOrCreate(path, "different-key-id"); err == nil {
		t.Fatal("LoadOrCreate() accepted a different key ID for an existing key file")
	}
	aad := []byte("test-record")
	sealed, err := first.Encrypt([]byte("persisted"), aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	opened, err := second.Decrypt("local-v1", sealed, aad)
	if err != nil {
		t.Fatalf("Decrypt() with reloaded key error = %v", err)
	}
	if string(opened) != "persisted" {
		t.Fatalf("reloaded key decrypted %q, want persisted", opened)
	}
}

func TestLoadOrCreateRejectsOverlyPermissiveKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permission semantics are not available on Windows")
	}

	path := filepath.Join(t.TempDir(), "private", "master.key")
	if _, err := LoadOrCreate(path, "local-v1"); err != nil {
		t.Fatalf("LoadOrCreate() error = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	if _, err := LoadOrCreate(path, "local-v1"); err == nil {
		t.Fatal("LoadOrCreate() accepted a key file readable by group/others")
	}
}

func TestLoadOrCreateRejectsInvalidKeyID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	if _, err := LoadOrCreate(path, "bad\nkey"); err == nil {
		t.Fatal("LoadOrCreate() accepted a key ID containing a newline")
	}
}

func TestLoadOrCreateRejectsOverlyPermissiveKeyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permission semantics are not available on Windows")
	}

	root := t.TempDir()
	dir := filepath.Join(root, "keys")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	if _, err := LoadOrCreate(filepath.Join(dir, "master.key"), "local-v1"); err == nil {
		t.Fatal("LoadOrCreate() accepted a key directory readable by group/others")
	}
}
