package testdata

import "strings"

// Encoder supplies deterministic vectors for offline search and policy tests.
type Encoder string

func (Encoder) ID() string        { return "test" }
func (e Encoder) Version() string { return string(e) }
func (Encoder) Dimensions() int   { return 2 }
func (Encoder) Embed(text string) []float32 {
	for _, word := range strings.Fields(text) {
		switch word {
		case "automóvel", "carro", "auto":
			return []float32{1, 0}
		case "livro":
			return []float32{0, 1}
		}
	}
	return nil
}
