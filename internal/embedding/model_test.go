package embedding

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectStandaloneBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.bin")
	if err := os.WriteFile(path, []byte("unsupported"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("accepted standalone binary")
	}
}
