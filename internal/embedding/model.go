// Package embedding provides local Pititinga-1 embeddings.
package embedding

import (
	"errors"
	"math"
	"os"
	"path/filepath"
)

type Encoder interface {
	ID() string
	Version() string
	Dimensions() int
	Embed(string) []float32
}

const OwnerCutoff = 0.25

type Model struct {
	id         string
	piti       *pititinga
	version    string
	dimensions int
}

func (m *Model) ID() string      { return m.id }
func (m *Model) Version() string { return m.version }
func (m *Model) Dimensions() int { return m.dimensions }

func Load(path string) (*Model, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return loadPititinga(path)
	}
	if filepath.Base(path) == "model.safetensors" {
		return loadPititinga(filepath.Dir(path))
	}
	return nil, errors.New("expected a Pititinga-1 directory or model.safetensors")
}

func normalize(v []float32) bool {
	var squared float64
	for _, x := range v {
		squared += float64(x) * float64(x)
	}
	if squared == 0 || math.IsNaN(squared) || math.IsInf(squared, 0) {
		return false
	}
	length := math.Sqrt(squared)
	for i, x := range v {
		v[i] = float32(float64(x) / length)
	}
	return true
}

// Embed returns a unit vector or nil for lexical fallback.
func (m *Model) Embed(text string) []float32 {
	return m.piti.embed(text)
}
