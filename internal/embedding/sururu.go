package embedding

import (
	"container/heap"
	"regexp"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

type pair struct{ left, right int }
type sururu struct {
	bytes   [256]int
	ranks   map[pair]int
	special map[string]int
}

// Sururu-32k splits text before byte-level BPE. Go's RE2 lacks negative
// lookahead, so the trailing whitespace rule is handled by splitPiece.
const spaceChars = `\p{Z}\t\n\v\f\r\x{85}`

var piecePattern = regexp.MustCompile(`^(?:(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^` + spaceChars + `\p{L}\p{N}]+[\r\n]*|[` + spaceChars + `]*[\r\n]+|[` + spaceChars + `]+)`)
var specialPattern = regexp.MustCompile(`<\|/?[a-z0-9_]+\|>`)

func splitPiece(s string) string {
	piece := piecePattern.FindString(s)
	if len(piece) < len(s) {
		last, n := utf8.DecodeLastRuneInString(piece)
		if len(piece) > n && last != '\n' && last != '\r' && unicode.IsSpace(last) {
			// Leave the last space available as a prefix of the next word.
			return piece[:len(piece)-n]
		}
	}
	return piece
}

func (t *sururu) encode(text string) []int {
	var ids []int
	encodePart := func(s string) {
		for s = norm.NFC.String(s); len(s) > 0; {
			part := splitPiece(s)
			ids = t.merge(ids, part)
			s = s[len(part):]
		}
	}
	start := 0
	for _, span := range specialPattern.FindAllStringIndex(text, -1) {
		if id, ok := t.special[text[span[0]:span[1]]]; ok {
			encodePart(text[start:span[0]])
			ids = append(ids, id)
			start = span[1]
		}
	}
	encodePart(text[start:])
	return ids
}

// Adjacent pairs merge by rank (the output token ID in this vocabulary),
// then left-to-right. A heap avoids quadratic rescans of long repeated text.
type candidate struct{ pos, rank int }
type candidates []candidate

func (c candidates) Len() int { return len(c) }
func (c candidates) Less(i, j int) bool {
	if c[i].rank == c[j].rank {
		return c[i].pos < c[j].pos
	}
	return c[i].rank < c[j].rank
}
func (c candidates) Swap(i, j int) { c[i], c[j] = c[j], c[i] }
func (c *candidates) Push(x any)   { *c = append(*c, x.(candidate)) }
func (c *candidates) Pop() any {
	i := len(*c) - 1
	item := (*c)[i]
	*c = (*c)[:i]
	return item
}

func (t *sururu) merge(out []int, part string) []int {
	if len(part) == 1 {
		return append(out, t.bytes[part[0]])
	}
	type node struct{ id, prev, next int }
	nodes := make([]node, len(part))
	for i := range nodes {
		nodes[i] = node{t.bytes[part[i]], i - 1, i + 1}
	}
	var q candidates
	rank := func(i int) int {
		if i < 0 || nodes[i].id < 0 || nodes[i].next >= len(nodes) {
			return 0
		}
		return t.ranks[pair{nodes[i].id, nodes[nodes[i].next].id}]
	}
	queue := func(i int) {
		if r := rank(i); r != 0 {
			heap.Push(&q, candidate{i, r})
		}
	}
	for i := range nodes {
		queue(i)
	}
	for len(q) > 0 {
		item := heap.Pop(&q).(candidate)
		i := item.pos
		if rank(i) != item.rank {
			continue
		} // invalidated by a neighboring merge
		j := nodes[i].next
		nodes[i].id = item.rank
		nodes[i].next = nodes[j].next
		nodes[j].id = -1
		if next := nodes[i].next; next < len(nodes) {
			nodes[next].prev = i
		}
		queue(nodes[i].prev)
		queue(i)
	}
	for i := 0; i < len(nodes); i = nodes[i].next {
		out = append(out, nodes[i].id)
	}
	return out
}
