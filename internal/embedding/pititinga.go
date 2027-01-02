package embedding

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// The loader targets the exact FP32 export of altomar-br/pititinga-1 at
// 3049cbc5b064851de495418a5769fa16136401cd. Pinning both files also pins
// the SafeTensors layout, byte alphabet, merge order and preprocessing.
const (
	PititingaID  = "altomar-br/pititinga-1"
	weightsSHA   = "825584e3ea370bdb46873ae1b888602954e721f1e1aa7675f3e7b7b928aa0f4b"
	tokenizerSHA = "0bfc300b77c58e0b187f25f322360b43b58b1e2945170b2772d2a660266eaf08"
	dim          = 384
	vocabSize    = 32768
)

type pititinga struct {
	tokenizer *sururu
	weights   []byte
}

func pinnedFile(dir, name, want string, size int64) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != size {
		return nil, fmt.Errorf("unexpected size or type for %s", name)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != want {
		return nil, fmt.Errorf("invalid Pititinga-1 checksum for %s", name)
	}
	return data, nil
}

func loadPititinga(dir string) (*Model, error) {
	raw, err := pinnedFile(dir, "tokenizer.json", tokenizerSHA, 1065765)
	if err != nil {
		return nil, err
	}
	tok, err := newSururu(raw)
	if err != nil {
		return nil, err
	}
	data, err := pinnedFile(dir, "model.safetensors", weightsSHA, 50331736)
	if err != nil {
		return nil, err
	}
	// The verified export contains only the little-endian embeddings
	// matrix. Retain its raw bytes to avoid a second 48 MiB allocation.
	offset := 8 + binary.LittleEndian.Uint64(data)
	if offset != uint64(len(data)-4*dim*vocabSize) {
		return nil, errors.New("unexpected Pititinga-1 tensor layout")
	}
	version := sha256.Sum256([]byte("sururu-mean-l2-v1:" + tokenizerSHA + ":" + weightsSHA))
	return &Model{id: PititingaID, version: hex.EncodeToString(version[:]), dimensions: dim,
		piti: &pititinga{tokenizer: tok, weights: data[offset:]}}, nil
}

func (p *pititinga) embed(text string) []float32 {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	sum := make([]float32, dim)
	for _, id := range p.tokenizer.encode(text) {
		row := p.weights[id*dim*4:][:dim*4]
		for j := range sum {
			sum[j] += math.Float32frombits(binary.LittleEndian.Uint32(row[j*4:]))
		}
	}
	// Mean pooling followed by L2 normalization cancels the token count.
	if !normalize(sum) {
		return nil
	}
	return sum
}

func newSururu(raw []byte) (*sururu, error) {
	var file struct {
		Model struct {
			Vocab  map[string]int
			Merges [][2]string
		}
		Added []struct {
			Content string
			ID      int
		} `json:"added_tokens"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	t := &sururu{ranks: make(map[pair]int, len(file.Model.Merges)), special: make(map[string]int)}
	for _, s := range file.Added {
		t.special[s.Content] = s.ID
	}
	vocab := file.Model.Vocab
	// Hugging Face ByteLevel uses the GPT-2 byte-to-Unicode alphabet.
	next := rune(256)
	for b := range t.bytes {
		r := rune(b)
		if b < 33 || (b > 126 && b < 161) || b == 173 {
			r = next
			next++
		}
		t.bytes[b] = vocab[string(r)]
	}
	for i, merge := range file.Model.Merges {
		a, b := merge[0], merge[1]
		id := vocab[a+b]
		if id != i+len(t.bytes)+len(t.special) {
			return nil, errors.New("unexpected Sururu merge order")
		}
		t.ranks[pair{vocab[a], vocab[b]}] = id
	}
	return t, nil
}
