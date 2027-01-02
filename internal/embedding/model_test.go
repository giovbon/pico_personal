package embedding

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func TestModel(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("3 2\n▁cão ")
	binary.Write(&b, binary.LittleEndian, []float32{3, 0})
	b.WriteString("\n▁livros ")
	binary.Write(&b, binary.LittleEndian, []float32{0, 4})
	b.WriteString("fragmento ")
	binary.Write(&b, binary.LittleEndian, []float32{1, 0})
	m, err := Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	got := m.Embed("CÃO, livros!")
	if m.Dimensions() != 2 || len(m.Version()) != 64 || len(got) != 2 || math.Abs(float64(got[0])-math.Sqrt(.5)) > 1e-6 || got[0] != got[1] {
		t.Fatalf("unexpected mean %v", got)
	}
	if m.Embed("fragmento desconhecido") != nil {
		t.Fatal("matched a continuation piece")
	}
}

func TestRejectBadModels(t *testing.T) {
	for _, data := range []string{"", "1 -1\n", "1000000 300\n", "1 3\na ", "1 1\na \x00\x00\x00\x00", "1 1\na \x00\x00\x80\x7f", "1 1\na \x00\x00\xc0\x7f", "1 1\na \x00\x00\x80\x3fextra"} {
		if _, err := Read(strings.NewReader(data)); err == nil {
			t.Errorf("accepted %q", data)
		}
	}
}
