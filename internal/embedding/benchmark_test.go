package embedding

import (
	"math"
	"os"
	"testing"

	"github.com/giovbon/pico_personal/internal/testdata"
	"github.com/x448/float16"
)

func benchmarkData(t testing.TB) ([][]float32, [][]float32, [][]float16.Float16, float64) {
	t.Helper()
	path := os.Getenv("PICO_BENCH_MODEL")
	if path == "" {
		t.Skip("set PICO_BENCH_MODEL to the Pititinga-1 directory or word2vec binary")
	}
	model, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var queries, full [][]float32
	var half [][]float16.Float16
	for _, pair := range testdata.Words {
		q, v := model.Embed(pair[0]), model.Embed(pair[1])
		if q == nil || v == nil {
			t.Fatalf("missing model coverage for %v", pair)
		}
		h := make([]float16.Float16, len(v))
		for i, x := range v {
			h[i] = float16.Fromfloat32(x)
		}
		queries = append(queries, q)
		full = append(full, v)
		half = append(half, h)
	}
	return queries, full, half, model.OwnerCutoff()
}

// Both scans keep the query and accumulator at the same precision. Only the
// stored memory representation changes.
func nearest(q []float32, full [][]float32, half [][]float16.Float16) (int, float64) {
	best, score := -1, math.Inf(-1)
	for i := range full {
		var dot float64
		if half == nil {
			for j, x := range full[i] {
				dot += float64(q[j]) * float64(x)
			}
		} else {
			for j, x := range half[i] {
				dot += float64(q[j]) * float64(x.Float32())
			}
		}
		if dot > score {
			best, score = i, dot
		}
	}
	return best, score
}

func TestPortugueseRetrieval(t *testing.T) {
	queries, full, half, cutoff := benchmarkData(t)
	var agree, hit32, hit16, correct int
	var delta float64
	for i, q := range queries {
		a, x := nearest(q, full, nil)
		b, y := nearest(q, full, half)
		if a == b {
			agree++
		}
		if a == i {
			correct++
		}
		if a == i && x >= cutoff {
			hit32++
		}
		if b == i && y >= cutoff {
			hit16++
		}
		delta = max(delta, math.Abs(x-y))
	}
	t.Logf("correct first result %d, cutoff %.2f", correct, cutoff)
	t.Logf("%d queries, top-1 agreement %d, correct above threshold FP32 %d FP16 %d, max top score drift %.7f", len(queries), agree, hit32, hit16, delta)
	if agree != len(queries) || hit32 != hit16 {
		t.Error("retrieval changed under FP16")
	}
}

func BenchmarkPortugueseRetrieval(b *testing.B) {
	queries, full, half, _ := benchmarkData(b)
	for _, format := range []string{"fp32", "fp16"} {
		b.Run(format, func(b *testing.B) {
			stored := half
			if format == "fp32" {
				stored = nil
			}
			for b.Loop() {
				for _, q := range queries {
					nearest(q, full, stored)
				}
			}
		})
	}
}

// TestPortuguesePhrases measures top-1 vector retrieval independently of
// lexical matches and the single-word queries used to choose the cutoff.
func TestPortuguesePhrases(t *testing.T) {
	path := os.Getenv("PICO_BENCH_MODEL")
	if path == "" {
		t.Skip("set PICO_BENCH_MODEL to a local embedding model")
	}
	m, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pairs := testdata.Questions
	var docs [][]float32
	for _, pair := range pairs {
		docs = append(docs, m.Embed(pair[1]))
	}
	var first, kept int
	for i, pair := range pairs {
		best, score := nearest(m.Embed(pair[0]), docs, nil)
		if best == i {
			first++
			if score >= m.OwnerCutoff() {
				kept++
			}
		}
	}
	t.Logf("%d questions, correct first %d, above %.2f cutoff %d", len(pairs), first, m.OwnerCutoff(), kept)
}
