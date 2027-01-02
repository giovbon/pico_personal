package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEmbeddingModelsFallback(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tiny.bin")
	bad := filepath.Join(dir, "pt.wiki.bpe.vs25000.d100.w2v.bin")
	for _, path := range []string{f, bad} {
		if err := os.WriteFile(path, []byte("1 1\ncarro \x00\x00\x80\x3f"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	sep := string(os.PathListSeparator)
	if got := loadEmbeddingModels(bad + sep + dir); len(got) != 0 {
		t.Fatal("unverified models")
	}
	if got := loadEmbeddingModels(""); len(got) != 0 {
		t.Fatal("expected lexical fallback")
	}
	if got := loadEmbeddingModels(dir + sep + f + sep + f); len(got) != 1 || got[0].Dimensions() != 1 {
		t.Fatal("expected one valid encoder")
	}
}
