package storage

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/testdata"
)

func pititingaModel(t testing.TB) *embedding.Model {
	t.Helper()
	path := os.Getenv("PICO_PITITINGA_TEST_DIR")
	if path == "" {
		t.Skip("set PICO_PITITINGA_TEST_DIR")
	}
	m, err := embedding.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// BenchmarkPititingaMemorySearch measures warm SQLite retrieval on a file-backed
// synthetic corpus. Repeat one unrelated vector to isolate scan cost. Neither
// corpus generation nor indexing is part of the timed loop.
func BenchmarkPititingaMemorySearch(b *testing.B) {
	m := pititingaModel(b)
	ctx := context.Background()
	for _, size := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			db, err := Open(ctx, b.TempDir()+"/bench.db")
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			if err := db.Migrate(ctx); err != nil {
				b.Fatal(err)
			}
			_, err = db.sql.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
				INSERT INTO memories(id,memory_type,content,state,created_at,updated_at)
				SELECT printf('note-%08d',i),'fact','Lista de livros','confirmed','2025-01-01T00:00:00Z','2025-01-01T00:00:00Z' FROM n`, size)
			if err != nil {
				b.Fatal(err)
			}
			v := m.Embed("Lista de livros")
			data := make([]byte, len(v)*4)
			for j, x := range v {
				binary.LittleEndian.PutUint32(data[j*4:], math.Float32bits(x))
			}
			_, err = db.sql.ExecContext(ctx, `INSERT INTO memory_embeddings(memory_id,model_id,model_version,dimensions,vector_format,normalized,vector,created_at)
					SELECT id,?,?,?,'fp32',1,?,created_at FROM memories`, m.ID(), m.Version(), len(v), data)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if _, err := db.SearchHybridMemoriesAt(ctx, "carro", time.Now(), 20, m); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSearchBudget(t *testing.T) {
	db := testDB(t)
	m := testdata.Encoder("1")
	lex := []MemoryRecord{{ID: "literal"}}
	query := memoryQuery{text: "carro"}
	got, err := db.rankWithin(context.Background(), query, time.Now(), 1, 3, m, lex, 0)
	if err != nil || len(got) != 1 || got[0].ID != "literal" {
		t.Fatal("lost literal fallback", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := db.rankWithin(ctx, query, time.Now(), 1, 3, m, lex, 0); err != context.Canceled {
		t.Fatal("ignored cancellation", err)
	}
}

func TestPititingaPortugueseSearch(t *testing.T) {
	m := pititingaModel(t)
	ctx := context.Background()
	for name, pairs := range map[string][][2]string{"words": testdata.Words, "questions": testdata.Questions} {
		t.Run(name, func(t *testing.T) {
			db := testDB(t)
			for i, pair := range pairs {
				id := fmt.Sprint(i)
				if _, err := db.CreatePendingMemory(ctx, MemoryInput{ID: id, Type: "fact", Content: pair[1]}, nil); err != nil {
					t.Fatal(err)
				}
				if err := db.ConfirmMemory(ctx, id); err != nil {
					t.Fatal(err)
				}
			}
			for _, want := range []int{len(pairs), 0} {
				n, err := db.IndexMemories(ctx, m)
				if err != nil || n != want {
					t.Fatalf("%s indexed %d, expected %d: %v", m.ID(), n, want, err)
				}
			}
			var count, bytes int
			if err := db.sql.QueryRow("SELECT count(*),sum(length(vector)) FROM memory_embeddings").Scan(&count, &bytes); err != nil || count != len(pairs) || bytes != 1536*len(pairs) {
				t.Fatal(count, bytes, err)
			}
			correct := 0
			for i, pair := range pairs {
				hits, err := db.SearchHybridMemoriesAt(ctx, pair[0], time.Now(), 20, m)
				if err != nil {
					t.Fatal(err)
				}
				seen := map[string]bool{}
				for _, h := range hits {
					if seen[h.ID] {
						t.Fatal("duplicate result", h.ID)
					}
					seen[h.ID] = true
				}
				if len(hits) > 0 && hits[0].ID == fmt.Sprint(i) {
					correct++
				}
			}
			if (name == "words" && correct < 4) || (name == "questions" && correct < 14) {
				t.Errorf("retrieval regression on %s: %d first hits", name, correct)
			}
			t.Logf("%s first hit %d/%d", name, correct, len(pairs))
			if _, err := db.sql.Exec("UPDATE memories SET agent_access='deny'"); err != nil {
				t.Fatal(err)
			}
			for _, pair := range pairs {
				if hits, err := db.SearchContextMemoriesAt(ctx, pair[0], time.Now(), m); err != nil || len(hits) != 0 {
					t.Fatal("agent access revoked", err, hits)
				}
				if hits, err := db.SearchHybridMemoriesAt(ctx, pair[1], time.Now(), 20, m); err != nil || len(hits) != 0 {
					t.Fatal("revoked memory", err, hits)
				}
			}
		})
	}
}
