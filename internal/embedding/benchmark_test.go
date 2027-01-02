package embedding

import (
	"math"
	"os"
	"testing"

	"github.com/x448/float16"
)

// Each query targets the corresponding example memory. Use synthetic facts
// so this experiment is reproducible without reading a personal database.
var examples = [][2]string{
	{"carro", "Seguro do automóvel"},
	{"cachorro", "Passeio com meu cão"},
	{"ensino", "Matrícula na escola"},
	{"emprego", "Novo contrato de trabalho"},
	{"esporte", "Treino de futebol"},
	{"mar", "Férias na praia"},
	{"médico", "Consulta no hospital"},
	{"leitura", "Lista de livros"},
	{"comida", "Receita para o jantar"},
	{"viagem", "Reserva no hotel"},
	{"computador", "Manutenção do sistema"},
	{"dinheiro", "Conta no banco"},
	{"música", "Aula de piano"},
	{"filme", "Ingresso de cinema"},
	{"chuva", "Previsão do tempo"},
	{"avião", "Chegada ao aeroporto"},
}

func benchmarkData(t testing.TB) ([][]float32, [][]float32, [][]float16.Float16) {
	t.Helper()
	path := os.Getenv("PICO_BENCH_MODEL")
	if path == "" {
		t.Skip("set PICO_BENCH_MODEL to the Portuguese word2vec binary")
	}
	model, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var queries, full [][]float32
	var half [][]float16.Float16
	for _, pair := range examples {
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
	return queries, full, half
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
	queries, full, half := benchmarkData(t)
	var agree, hit32, hit16 int
	var delta float64
	for i, q := range queries {
		a, x := nearest(q, full, nil)
		b, y := nearest(q, full, half)
		if a == b {
			agree++
		}
		if a == i && x >= 0.4 {
			hit32++
		}
		if b == i && y >= 0.4 {
			hit16++
		}
		delta = max(delta, math.Abs(x-y))
	}
	t.Logf("%d queries, top-1 agreement %d, correct above threshold FP32 %d FP16 %d, max top score drift %.7f", len(queries), agree, hit32, hit16, delta)
	if agree != len(queries) || hit32 != hit16 {
		t.Error("retrieval changed under FP16")
	}
}

func BenchmarkPortugueseRetrieval(b *testing.B) {
	queries, full, half := benchmarkData(b)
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
