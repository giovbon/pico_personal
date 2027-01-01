package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ValidateToken requires a 256-bit URL-safe base64 bearer token.
func ValidateToken(token string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil || len(decoded) != 32 {
		return errors.New("API token must be a 256-bit base64url token")
	}
	return nil
}

// LoadOrCreateToken loads an existing API credential or creates a new one.
// The token file is owner-only and is separate from the database encryption key.
func LoadOrCreateToken(filePath string) (token string, created bool, err error) {
	if strings.TrimSpace(filePath) == "" {
		return "", false, errors.New("API token file path is required")
	}
	absolute, err := filepath.Abs(filePath)
	if err != nil {
		return "", false, fmt.Errorf("resolve API token path: %w", err)
	}
	directory := filepath.Dir(absolute)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", false, fmt.Errorf("create API token directory: %w", err)
	}
	dirInfo, err := os.Lstat(directory)
	if err != nil {
		return "", false, fmt.Errorf("inspect API token directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return "", false, errors.New("API token directory must be a real directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return "", false, fmt.Errorf("secure API token directory: %w", err)
	}

	readExisting := func() (string, error) {
		info, err := os.Lstat(absolute)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", errors.New("API token path must be a regular file, not a symbolic link")
		}
		if err := os.Chmod(absolute, 0o600); err != nil {
			return "", fmt.Errorf("secure API token file: %w", err)
		}
		content, err := os.ReadFile(absolute)
		if err != nil {
			return "", fmt.Errorf("read API token file: %w", err)
		}
		value := strings.TrimSpace(string(content))
		if err := ValidateToken(value); err != nil {
			return "", fmt.Errorf("invalid API token file: %w", err)
		}
		return value, nil
	}

	token, err = readExisting()
	if err == nil {
		return token, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}

	random := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return "", false, fmt.Errorf("generate API token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(random)
	file, err := os.OpenFile(absolute, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		value, readErr := readExisting()
		return value, false, readErr
	}
	if err != nil {
		return "", false, fmt.Errorf("create API token file: %w", err)
	}
	if _, err := file.WriteString(token + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(absolute)
		return "", false, fmt.Errorf("write API token file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(absolute)
		return "", false, fmt.Errorf("sync API token file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(absolute)
		return "", false, fmt.Errorf("close API token file: %w", err)
	}
	return token, true, nil
}
