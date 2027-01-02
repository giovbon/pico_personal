package storage

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/testdata"
)

func dualModels(t testing.TB) []*embedding.Model {
	t.Helper()
	var models []*embedding.Model
	for _, key := range []string{"PICO_PITITINGA_TEST_DIR", "PICO_BPEMB_TEST_FILE"} {
		path := os.Getenv(key)
		if path == "" {
			t.Skip("install both models and set PICO_PITITINGA_TEST_DIR and PICO_BPEMB_TEST_FILE")
		}
		m, err := embedding.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		models = append(models, m)
	}
	return models
}

// BenchmarkDualMemorySearch measures warm SQLite retrieval on a file-backed
// synthetic corpus. Repeat one unrelated vector to isolate scan cost. Neither
// corpus generation nor indexing is part of the timed loop.
func BenchmarkDualMemorySearch(b *testing.B) {
	models := dualModels(b)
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
			for _, m := range models {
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
			}
			for _, n := range []int{1, 2} {
				b.Run(fmt.Sprintf("%d-models", n), func(b *testing.B) {
					for b.Loop() {
						if _, err := db.SearchHybridMemoriesAt(ctx, "carro", time.Now(), 20, models[:n]...); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}

func TestDualRankingAndBudget(t *testing.T) {
	for _, tc := range []struct {
		query  string
		weight float64
		winner string
	}{
		{"carro?", 0.25, "word"}, {"seguro carro", 0.5, "phrase"}, {"meu carro azul", 0.75, "phrase"}, {"Onde estacionar", 0.75, "phrase"}, {"garagem aberta?", 0.75, "phrase"},
	} {
		w := pititingaWeight(tc.query)
		if w != tc.weight {
			t.Errorf("%q weight %v", tc.query, w)
		}
		rankings := []semanticRanking{
			{hits: []scoredMemory{{id: "phrase"}}, weight: w},
			{hits: []scoredMemory{{id: "word"}}, weight: 1 - w},
		}
		ids := fuse([]MemoryRecord{{ID: "literal"}}, rankings, 3)
		if len(ids) != 3 || ids[0] != "literal" || ids[1] != tc.winner {
			t.Errorf("%q ranking %v", tc.query, ids)
		}
		rankings[1].hits[0].id = "phrase"
		if ids := fuse([]MemoryRecord{{ID: "literal"}}, rankings, 3); !slices.Equal(ids, []string{"literal", "phrase"}) {
			t.Fatal("tie or duplicate", ids)
		}
	}
	db := testDB(t)
	m := searchModel(t, 1)
	lex := []MemoryRecord{{ID: "literal"}}
	query := memoryQuery{text: "carro", pititingaWeight: 0.25}
	got, err := db.rankWithin(context.Background(), query, time.Now(), 1, 3, []*embedding.Model{m}, lex, 0)
	if err != nil || len(got) != 1 || got[0].ID != "literal" {
		t.Fatal("lost literal fallback", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := db.rankWithin(ctx, query, time.Now(), 1, 3, []*embedding.Model{m}, lex, 0); err != context.Canceled {
		t.Fatal("ignored cancellation", err)
	}
}

func TestDualPortugueseSearch(t *testing.T) {
	models := dualModels(t)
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
			for _, m := range models {
				for _, want := range []int{len(pairs), 0} {
					n, err := db.IndexMemories(ctx, m)
					if err != nil || n != want {
						t.Fatalf("%s indexed %d, expected %d: %v", m.Label(), n, want, err)
					}
				}
			}
			var count, bytes int
			if err := db.sql.QueryRow("SELECT count(*),sum(length(vector)) FROM memory_embeddings").Scan(&count, &bytes); err != nil || count != 2*len(pairs) || bytes != 1936*len(pairs) {
				t.Fatal(count, bytes, err)
			}
			for _, set := range [][]*embedding.Model{models[:1], models[1:], models} {
				correct := 0
				for i, pair := range pairs {
					hits, err := db.SearchHybridMemoriesAt(ctx, pair[0], time.Now(), 20, set...)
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
				if len(set) == 2 && (name == "words" && correct < 11 || name == "questions" && correct < 14) {
					t.Errorf("dual ranking regressed on the fixed %s fixture: %d", name, correct)
				}
				t.Logf("%s (%d model(s)) first hit %d/%d", set[0].Label(), len(set), correct, len(pairs))
			}
			if _, err := db.sql.Exec("UPDATE memories SET agent_access='deny'"); err != nil {
				t.Fatal(err)
			}
			for _, pair := range pairs {
				if hits, err := db.SearchContextMemoriesAt(ctx, pair[0], time.Now(), models...); err != nil || len(hits) != 0 {
					t.Fatal("agent access revoked", err, hits)
				}
				if hits, err := db.SearchHybridMemoriesAt(ctx, pair[1], time.Now(), 20, models...); err != nil || len(hits) != 0 {
					t.Fatal("revoked memory", err, hits)
				}
			}
		})
	}
}
