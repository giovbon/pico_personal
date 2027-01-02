// Package embedding provides offline, immutable word-vector models.
package embedding

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ID includes the pooling/tokenization revision. Changes require re-indexing.
const word2vecID = "word2vec-mean-v1"
const bpembSHA = "171558ff62d4ca0094e0264d1d6f4e1125c6b1ddcf8e788e1cdd28cd3e4d23cc"

// Label identifies the verified BPEmb export without changing the existing
// word2vec index key. Custom binaries retain a generic label.
func (m *Model) Label() string {
	if m.version == bpembSHA {
		return "BPEmb pt"
	}
	return m.id
}

// Active keeps at most one encoder of each kind. Duplicate paths or versions
// must never vote twice or multiply the cost of a memory search.
func Active(models ...*Model) []*Model {
	var active []*Model
	seen := make(map[string]bool)
	for _, m := range models {
		if m != nil && !seen[m.id] {
			active = append(active, m)
			seen[m.id] = true
		}
	}
	return active
}

type Model struct {
	id         string
	piti       *pititinga
	version    string
	dimensions int
	words      map[string][]float32
	prefix     string
}

func (m *Model) ID() string      { return m.id }
func (m *Model) Version() string { return m.version }
func (m *Model) Dimensions() int { return m.dimensions }

// OwnerCutoff is for console retrieval only. Agent context keeps its own
// stricter minimum regardless of the loaded model.
func (m *Model) OwnerCutoff() float64 {
	if m.id == PititingaID {
		return 0.25
	}
	return 0.4
}

// Load accepts a local Pititinga-1 directory or a legacy word2vec binary.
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
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	model, err := Read(f)
	if err == nil && filepath.Base(path) == "pt.wiki.bpe.vs25000.d100.w2v.bin" && model.version != bpembSHA {
		return nil, errors.New("invalid BPEmb checksum")
	}
	return model, err
}

func Read(input io.Reader) (*Model, error) {
	digest := sha256.New()
	r := bufio.NewReader(io.TeeReader(input, digest))
	header, err := r.ReadSlice('\n')
	if err != nil {
		return nil, errors.New("invalid word2vec header")
	}
	fields := strings.Fields(string(header))
	if len(fields) != 2 {
		return nil, errors.New("expected vocabulary size and dimensions")
	}
	count, err := strconv.Atoi(fields[0])
	if err != nil || count < 1 || count > 1_000_000 {
		return nil, errors.New("invalid word2vec vocabulary size")
	}
	dim, err := strconv.Atoi(fields[1])
	if err != nil || dim < 1 || dim > 4096 || int64(count)*int64(dim) > 128<<20 {
		return nil, errors.New("invalid or oversized word2vec model")
	}
	m := &Model{id: word2vecID, dimensions: dim, words: make(map[string][]float32)}
	raw := make([]byte, 4*dim)
	for i := 0; i < count; i++ {
		token, err := r.ReadSlice(' ')
		if err != nil || !utf8.Valid(token) {
			return nil, fmt.Errorf("invalid token at row %d", i+1)
		}
		word := strings.TrimLeft(string(token[:len(token)-1]), "\r\n")
		if word == "" || strings.ContainsAny(word, "\n\r\t") {
			return nil, fmt.Errorf("empty or invalid token at row %d", i+1)
		}
		if _, err := io.ReadFull(r, raw); err != nil {
			return nil, fmt.Errorf("read word vector %d: %w", i+1, err)
		}
		v := make([]float32, dim)
		for j := range v {
			v[j] = math.Float32frombits(binary.LittleEndian.Uint32(raw[j*4:]))
		}
		if !normalize(v) {
			return nil, fmt.Errorf("invalid word vector at row %d", i+1)
		}
		if strings.HasPrefix(word, "▁") {
			m.prefix = "▁"
		}
		m.words[word] = v
	}
	for {
		b, err := r.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil || (b != '\n' && b != '\r') {
			return nil, errors.New("unexpected data after word vectors")
		}
	}
	m.version = hex.EncodeToString(digest.Sum(nil))
	return m, nil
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
	if m.piti != nil {
		return m.piti.embed(text)
	}
	sum := make([]float32, m.dimensions)
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }) {
		// Common Portuguese function words otherwise dominate short notes.
		word = strings.ToLower(word)
		switch word {
		case "a", "o", "as", "os", "um", "uma", "de", "do", "da", "dos", "das", "em", "no", "na", "nos", "nas", "por", "para", "com", "e", "meu", "minha":
			continue
		}
		for i, x := range m.words[m.prefix+word] {
			sum[i] += x
		}
	}
	if !normalize(sum) {
		return nil
	}
	return sum
}
