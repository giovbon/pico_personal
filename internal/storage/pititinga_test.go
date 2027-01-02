package storage

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/testdata"
)

func TestPititingaReindexAndContextBoundary(t *testing.T) {
	dir := os.Getenv("PICO_PITITINGA_TEST_DIR")
	if dir == "" {
		t.Skip("set PICO_PITITINGA_TEST_DIR to the verified export")
	}
	m, err := embedding.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.CreatePendingMemory(ctx, MemoryInput{ID: "one", Type: "fact", Content: "Seguro do automóvel"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.ConfirmMemory(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if n, err := db.IndexMemories(ctx, testdata.Encoder("1")); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	now := time.Now()
	if hits, err := db.SearchHybridMemoriesAt(ctx, "carro", now, 10, m); err != nil || len(hits) != 0 {
		t.Fatal("old vectors used", err)
	}
	for _, want := range []int{1, 0} {
		if n, err := db.IndexMemories(ctx, m); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	if hits, err := db.SearchHybridMemoriesAt(ctx, "carro", now, 10, m); err != nil || len(hits) != 1 {
		t.Fatal("missing semantic result", err)
	}
	if hits, err := db.SearchContextMemoriesAt(ctx, "carro", now, m); err != nil || len(hits) != 0 {
		t.Fatal("lowered context threshold", err)
	}
	if hits, err := db.SearchContextMemoriesAt(ctx, "automóvel", now, m); err != nil || len(hits) != 1 {
		t.Fatal("missing context result", err)
	}
}
