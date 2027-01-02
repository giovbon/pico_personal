package embedding

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSururuSplit(t *testing.T) {
	text := "I'm   aqui!\r\n  1234567 🇧🇷"
	for _, want := range []string{"I", "'m", "  ", " aqui", "!\r\n", " ", " ", "123", "456", "7", " 🇧🇷"} {
		if got := splitPiece(text); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		text = text[len(want):]
	}
	if text != "" {
		t.Fatal(text)
	}
}

func TestSururuMerge(t *testing.T) {
	// Competing and overlapping merges exercise invalidated heap entries.
	tok := sururu{ranks: map[pair]int{{1, 1}: 320, {1, 2}: 321, {320, 320}: 322, {320, 2}: 323}, special: map[string]int{"<|user|>": 3}}
	tok.bytes['a'] = 1
	tok.bytes['b'] = 2
	tok.bytes[0xc3] = 4
	tok.bytes[0xa9] = 5
	if got := tok.encode("aaaaaab<|user|>e\u0301"); !slices.Equal(got, []int{322, 323, 3, 4, 5}) {
		t.Fatal(got)
	}
}

func TestPititingaPooling(t *testing.T) {
	tok := &sururu{}
	tok.bytes['a'] = 1
	tok.bytes['b'] = 2
	p := pititinga{tokenizer: tok, weights: make([]byte, 3*dim*4)}
	binary.LittleEndian.PutUint32(p.weights[dim*4:], math.Float32bits(3))
	binary.LittleEndian.PutUint32(p.weights[(2*dim+1)*4:], math.Float32bits(4))
	if got := p.embed("ab"); len(got) != 384 || got[0] != 0.6 || got[1] != 0.8 {
		t.Fatal("expected normalized mean of raw rows")
	}
	if p.embed(" ") != nil || p.embed("c") != nil {
		t.Fatal("expected lexical fallback")
	}
}

func TestRejectUnverifiedPititinga(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tokenizer.json"), make([]byte, 1065765), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("accepted unverified tokenizer")
	}
}

func TestPititingaReference(t *testing.T) {
	dir := os.Getenv("PICO_PITITINGA_TEST_DIR")
	if dir == "" {
		t.Skip("set PICO_PITITINGA_TEST_DIR to the verified export")
	}
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID() != PititingaID || m.Dimensions() != 384 || len(m.Version()) != 64 {
		t.Fatal("wrong model metadata")
	}
	// Hugging Face tokenizers 0.22.2, then NumPy mean and L2 normalization.
	for _, tc := range []struct {
		text   string
		ids    []int
		prefix []float32
	}{
		{"O IBGE calcula o IPCA em 12 meses.", []int{110, 16315, 30747, 340, 6695, 3482, 377, 284, 1081, 2043, 77}, []float32{0.04616171, 0.1033968, -0.06046964, -0.13298845, -0.00262735}},
		{"Saúde, ac\u0327a\u0303o! 🇧🇷 1234567\r\n   carro", []int{17921, 75, 2017, 64, 14363, 293, 164, 9912, 293, 179, 284, 15371, 3469, 85, 86, 265, 262, 284, 284, 2677}, []float32{0.04931756, 0.02686979, -0.08505181, -0.07181657, -0.02180345}},
		{"<|user|>I'm   aqui!", []int{3, 104, 70, 140, 284, 284, 1252, 64}, []float32{-0.09674671, -0.04943369, -0.12329299, -0.04461132, 0.04394979}},
	} {
		if ids := m.piti.tokenizer.encode(tc.text); !slices.Equal(ids, tc.ids) {
			t.Errorf("%q: %v", tc.text, ids)
		}
		v := m.Embed(tc.text)
		if len(v) != 384 {
			t.Fatal("wrong dimensions")
		}
		for i, want := range tc.prefix {
			if math.Abs(float64(v[i]-want)) > 1e-6 {
				t.Errorf("element %d: %g, want %g", i, v[i], want)
			}
		}
	}
}
