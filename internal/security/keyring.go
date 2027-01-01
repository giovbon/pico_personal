package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const keyFileHeader = "PICO-PERSONAL-MASTER-KEY-V1"

// Keyring encrypts sensitive application payloads with AES-256-GCM.
// The key itself is loaded from a file outside the SQLite database.
type Keyring struct {
	keyID       string
	aead        cipher.AEAD
	identityKey []byte
}

// NewKeyring creates an in-memory keyring from a 32-byte master key.
func NewKeyring(keyID string, masterKey []byte) (*Keyring, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || strings.ContainsAny(keyID, "\r\n") {
		return nil, errors.New("encryption key ID is required and must be a single line")
	}
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("AES-256 master key must contain 32 bytes, got %d", len(masterKey))
	}

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	// Domain-separate the pseudonymous identifier key from the AES key.
	// The same master key can therefore protect ciphertext and stable local
	// identifiers without reusing raw key material for both purposes.
	deriver := hmac.New(sha256.New, masterKey)
	_, _ = deriver.Write([]byte("pico-personal:identity-hmac:v1"))
	identityKey := deriver.Sum(nil)
	return &Keyring{keyID: keyID, aead: aead, identityKey: identityKey}, nil
}

// KeyID returns the identifier that must be stored beside the ciphertext.
func (k *Keyring) KeyID() string {
	if k == nil {
		return ""
	}
	return k.keyID
}

// Token returns a stable, keyed pseudonym for an external identifier. The
// domain string prevents the same input from correlating across resource types.
func (k *Keyring) Token(domain, value string) (string, error) {
	if k == nil || len(k.identityKey) == 0 {
		return "", errors.New("identity key is not initialized")
	}
	domain = strings.TrimSpace(domain)
	if domain == "" || value == "" {
		return "", errors.New("token domain and value are required")
	}
	mac := hmac.New(sha256.New, k.identityKey)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	return k.keyID + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

// Encrypt seals plaintext with a fresh random nonce and caller-supplied AAD.
// The returned byte slice is nonce || ciphertext || authentication tag.
func (k *Keyring) Encrypt(plaintext, associatedData []byte) ([]byte, error) {
	if k == nil || k.aead == nil {
		return nil, errors.New("encryption keyring is not initialized")
	}

	nonce := make([]byte, k.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	return k.aead.Seal(nonce, nonce, plaintext, associatedData), nil
}

// Decrypt authenticates and opens a payload. The key ID is checked before
// decryption so a payload cannot silently be opened with the wrong key.
func (k *Keyring) Decrypt(keyID string, sealed, associatedData []byte) ([]byte, error) {
	if k == nil || k.aead == nil {
		return nil, errors.New("encryption keyring is not initialized")
	}
	if keyID != k.keyID {
		return nil, fmt.Errorf("encryption key ID mismatch: payload uses %q, loaded key is %q", keyID, k.keyID)
	}
	if len(sealed) < k.aead.NonceSize()+k.aead.Overhead() {
		return nil, errors.New("encrypted payload is too short")
	}

	nonce := sealed[:k.aead.NonceSize()]
	ciphertext := sealed[k.aead.NonceSize():]
	plaintext, err := k.aead.Open(nil, nonce, ciphertext, associatedData)
	if err != nil {
		return nil, errors.New("encrypted payload authentication failed")
	}
	return plaintext, nil
}

// AssociatedData binds ciphertext to its table/entity and record ID. This
// prevents a valid encrypted payload from being copied to a different row.
func AssociatedData(entity, recordID string) ([]byte, error) {
	entity = strings.TrimSpace(entity)
	recordID = strings.TrimSpace(recordID)
	if entity == "" || recordID == "" {
		return nil, errors.New("associated-data entity and record ID are required")
	}
	return []byte("pico-personal:v1:" + entity + ":" + recordID), nil
}

// LoadOrCreate loads a key file or creates one with mode 0600. The file is
// deliberately outside SQLite. Losing it makes encrypted records unrecoverable.
func LoadOrCreate(path, keyID string) (*Keyring, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("master key file path is required")
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || strings.ContainsAny(keyID, "\r\n") {
		return nil, errors.New("encryption key ID is required and must be a single line")
	}

	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve master key path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("create master key directory: %w", err)
	}
	if err := validateKeyDirectory(filepath.Dir(absolute)); err != nil {
		return nil, err
	}

	key, storedKeyID, err := readKeyFile(absolute)
	if err == nil {
		if storedKeyID != keyID {
			wipe(key)
			return nil, fmt.Errorf("master key file uses key ID %q, requested %q", storedKeyID, keyID)
		}
		ring, keyErr := NewKeyring(keyID, key)
		wipe(key)
		return ring, keyErr
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		wipe(key)
		return nil, fmt.Errorf("generate master key: %w", err)
	}

	file, err := os.OpenFile(absolute, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		// Another process may have initialized the key at the same time.
		existing, storedKeyID, readErr := readKeyFile(absolute)
		if readErr != nil {
			return nil, readErr
		}
		if storedKeyID != keyID {
			wipe(existing)
			return nil, fmt.Errorf("master key file uses key ID %q, requested %q", storedKeyID, keyID)
		}
		ring, keyErr := NewKeyring(keyID, existing)
		wipe(existing)
		return ring, keyErr
	}
	if err != nil {
		return nil, fmt.Errorf("create master key file: %w", err)
	}

	encoded := make([]byte, 0, len(keyFileHeader)+len(keyID)+48)
	encoded = append(encoded, keyFileHeader...)
	encoded = append(encoded, '\n')
	encoded = append(encoded, keyID...)
	encoded = append(encoded, '\n')
	encoded = base64.StdEncoding.AppendEncode(encoded, key)
	encoded = append(encoded, '\n')
	if _, err := file.Write(encoded); err != nil {
		wipe(encoded)
		_ = file.Close()
		_ = os.Remove(absolute)
		wipe(key)
		return nil, fmt.Errorf("write master key file: %w", err)
	}
	wipe(encoded)
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(absolute)
		wipe(key)
		return nil, fmt.Errorf("sync master key file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(absolute)
		wipe(key)
		return nil, fmt.Errorf("close master key file: %w", err)
	}

	ring, keyErr := NewKeyring(keyID, key)
	wipe(key)
	return ring, keyErr
}

func validateKeyDirectory(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect master key directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("master key parent path is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("master key directory permissions are too broad (%04o); expected 0700 or stricter", info.Mode().Perm())
	}
	return nil
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func readKeyFile(path string) ([]byte, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", errors.New("master key path must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return nil, "", errors.New("master key path must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, "", fmt.Errorf("master key file permissions are too broad (%04o); expected 0600 or stricter", info.Mode().Perm())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read master key file: %w", err)
	}
	defer wipe(raw)
	if len(raw) > 256 {
		return nil, "", errors.New("master key file is unexpectedly large")
	}

	lines := bytes.Split(bytes.TrimSpace(raw), []byte{'\n'})
	if len(lines) != 3 || !bytes.Equal(lines[0], []byte(keyFileHeader)) || len(bytes.TrimSpace(lines[1])) == 0 {
		return nil, "", errors.New("invalid master key file format")
	}
	keyIDBytes := bytes.TrimSpace(lines[1])
	if bytes.IndexAny(keyIDBytes, "\r\n") >= 0 {
		return nil, "", errors.New("invalid key ID in master key file")
	}
	keyID := string(keyIDBytes)

	encodedKey := bytes.TrimSpace(lines[2])
	key := make([]byte, base64.StdEncoding.DecodedLen(len(encodedKey)))
	n, err := base64.StdEncoding.Decode(key, encodedKey)
	if err != nil {
		wipe(key)
		return nil, "", fmt.Errorf("decode master key file: %w", err)
	}
	if n != 32 {
		wipe(key)
		return nil, "", fmt.Errorf("master key file must contain a 32-byte key, got %d bytes", n)
	}
	return key[:n], keyID, nil
}
