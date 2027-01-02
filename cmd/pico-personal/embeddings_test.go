package main

import "testing"

func TestLoadEmbeddingModelFallback(t *testing.T) {
	for _, path := range []string{"", t.TempDir()} {
		if loadEmbeddingModel(path) != nil {
			t.Fatal("expected lexical fallback for missing or incomplete model")
		}
	}
}
