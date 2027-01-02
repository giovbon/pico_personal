package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddingDiscovery(t *testing.T) {
	const name = "PICO_PERSONAL_EMBEDDING_MODEL"
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Setenv("XDG_DATA_HOME", root)
	if embeddingPath() != "" {
		t.Fatal("expected lexical fallback before installation")
	}
	path := filepath.Join(root, "pico-personal", "models", "pititinga-1")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if embeddingPath() != path {
		t.Fatal("installation not detected")
	}
	bp := filepath.Join(filepath.Dir(path), "pt.wiki.bpe.vs25000.d100.w2v.bin")
	if err := os.WriteFile(bp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if embeddingPath() != path+string(os.PathListSeparator)+bp {
		t.Fatal("dual discovery failed")
	}
	for _, override := range []string{"custom.bin", ""} {
		t.Setenv(name, override)
		if embeddingPath() != override {
			t.Fatal("ignored explicit override")
		}
	}
}
