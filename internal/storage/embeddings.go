package storage

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
)

// Superseded versions are needed for historical queries and for corrections
// whose new value does not take effect until a future instant.
const indexableMemory = `m.classification='normal' AND m.agent_access='allow'
	AND (m.state='confirmed' OR (m.state='superseded' AND m.valid_until IS NOT NULL))`

// UTC RFC3339Nano omits trailing fractional zeros. Strip the terminal Z so
// timestamps on exact seconds sort before fractions of that same second.
const validMemory = indexableMemory + `
	AND (m.valid_from IS NULL OR rtrim(m.valid_from,'Z') <= @instant)
	AND (m.valid_until IS NULL OR rtrim(m.valid_until,'Z') > @instant)`

func memoryInstant(at time.Time) sql.NamedArg {
	return sql.Named("instant", strings.TrimSuffix(at.UTC().Format(time.RFC3339Nano), "Z"))
}

type embeddingSource struct {
	id, topic, content string
	data               []byte
}

// IndexMemories runs outside the hook. Missing vectors form a durable backlog.
// Close each page before encoding and recheck eligibility at write time.
func (db *DB) IndexMemories(ctx context.Context, model embedding.Encoder) (int, error) {
	if model == nil {
		return 0, errors.New("missing embedding model")
	}
	indexed := 0
	// Walk the rowid B-tree directly. Sorting the remaining rows by ID
	// on every page makes the initial index build quadratic.
	after := int64(math.MinInt64)
	for {
		rows, err := db.sql.QueryContext(ctx, `
			SELECT m.rowid, m.id, coalesce(m.topic,''), coalesce(m.content,'')
			FROM memories m NOT INDEXED WHERE `+indexableMemory+` AND m.rowid > ?
			AND NOT EXISTS (SELECT 1 FROM memory_embeddings e WHERE e.memory_id=m.id
				AND e.model_id=? AND e.model_version=?)
			ORDER BY m.rowid LIMIT 32`, after, model.ID(), model.Version())
		if err != nil {
			return indexed, err
		}
		var batch []embeddingSource
		for rows.Next() {
			var src embeddingSource
			if err := rows.Scan(&after, &src.id, &src.topic, &src.content); err != nil {
				rows.Close()
				return indexed, err
			}
			batch = append(batch, src)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return indexed, err
		}
		if len(batch) == 0 {
			return indexed, nil
		}
		var ready []embeddingSource
		for _, src := range batch {
			if err := ctx.Err(); err != nil {
				return indexed, err
			}
			v := model.Embed(strings.TrimSpace(src.topic + " " + src.content))
			if v == nil {
				continue
			}
			src.data = make([]byte, 4*len(v))
			for i, x := range v {
				binary.LittleEndian.PutUint32(src.data[i*4:], math.Float32bits(x))
			}
			ready = append(ready, src)
		}
		if len(ready) > 0 {
			n, err := db.saveEmbeddingPage(ctx, model, ready)
			if err != nil {
				return indexed, err
			}
			indexed += n
		}
	}
}

// Keep encoding outside the write transaction. Reuse one insert and commit
// at most 32 vectors per transaction so other requests can run between pages.
func (db *DB) saveEmbeddingPage(ctx context.Context, model embedding.Encoder, page []embeddingSource) (int, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO memory_embeddings
		(memory_id,model_id,model_version,dimensions,vector_format,normalized,vector,created_at)
		SELECT m.id,?,?,?,'fp32',1,?,? FROM memories m WHERE m.id=? AND `+indexableMemory+`
		AND coalesce(m.topic,'')=? AND coalesce(m.content,'')=?
		ON CONFLICT(memory_id,model_id,model_version) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var n int
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, src := range page {
		result, err := stmt.ExecContext(ctx, model.ID(), model.Version(), model.Dimensions(), src.data, now, src.id, src.topic, src.content)
		if err != nil {
			return 0, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		n += int(count)
	}
	return n, tx.Commit()
}

type scoredMemory struct {
	id    string
	score float64
}

func higher(a, b scoredMemory) bool {
	if a.score == b.score {
		return a.id < b.id
	}
	return a.score > b.score
}

func similarity(query []float32, raw []byte) float64 {
	if len(raw) != len(query)*4 {
		return 0
	}
	var dot, norm float64
	for i, q := range query {
		x := float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[i*4:])))
		dot += float64(q) * x
		norm += x * x
	}
	if math.IsNaN(norm) || math.Abs(norm-1) > 0.001 {
		return 0
	}
	return dot
}

func (db *DB) nearestMemories(ctx context.Context, model embedding.Encoder, query []float32, at time.Time, limit int, cutoff float64) ([]scoredMemory, error) {
	rows, err := db.sql.QueryContext(ctx, `
		SELECT m.id, e.vector FROM memory_embeddings e
		JOIN memories m ON m.id=e.memory_id
		WHERE e.model_id=? AND e.model_version=? AND e.dimensions=?
			AND e.vector_format='fp32' AND e.normalized=1 AND `+validMemory,
		model.ID(), model.Version(), len(query), memoryInstant(at))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	best := make([]scoredMemory, 0, limit+1)
	for rows.Next() {
		var hit scoredMemory
		var raw sql.RawBytes
		if err := rows.Scan(&hit.id, &raw); err != nil {
			return nil, err
		}
		hit.score = similarity(query, raw)
		if hit.score < cutoff {
			continue
		}
		pos := sort.Search(len(best), func(i int) bool { return higher(hit, best[i]) })
		if pos >= limit {
			continue
		}
		best = append(best, scoredMemory{})
		copy(best[pos+1:], best[pos:])
		best[pos] = hit
		if len(best) > limit {
			best = best[:limit]
		}
	}
	return best, rows.Err()
}

func fuse(lexical []MemoryRecord, hits []scoredMemory, limit int) []string {
	const rankOffset = 60
	exact := make(map[string]bool, len(lexical))
	scores := make(map[string]float64)
	for i, m := range lexical {
		exact[m.ID] = true
		scores[m.ID] += 1 / float64(rankOffset+1+i)
	}
	for i, m := range hits {
		scores[m.id] += 1 / float64(rankOffset+1+i)
	}
	ranked := make([]scoredMemory, 0, len(scores))
	for id, score := range scores {
		ranked = append(ranked, scoredMemory{id, score})
	}
	// Prefer exact matches over vector-only hits at equal ranks.
	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.score == b.score && exact[a.id] != exact[b.id] {
			return exact[a.id]
		}
		return higher(a, b)
	})
	ids := make([]string, 0, limit)
	for _, m := range ranked[:min(limit, len(ranked))] {
		ids = append(ids, m.id)
	}
	return ids
}

// SearchHybridMemoriesAt combines lexical and local vector matches.
// No model, unknown terms or an empty index preserve the lexical path.
func (db *DB) SearchHybridMemoriesAt(ctx context.Context, query string, at time.Time, limit int, model embedding.Encoder) ([]MemoryRecord, error) {
	limit = boundedLimit(limit, 10)
	if model == nil {
		return db.SearchMemoriesAt(ctx, query, at, limit)
	}
	depth := min(100, limit*3)
	lexical, err := db.SearchMemoriesAt(ctx, query, at, depth)
	if err != nil {
		return nil, err
	}
	return db.combineMemories(ctx, memoryQuery{text: query}, at, limit, depth, model, lexical)
}

// SearchContextMemoriesAt accepts natural questions. Match individual quoted
// terms instead of requiring the entire question to appear verbatim.
func (db *DB) SearchContextMemoriesAt(ctx context.Context, query string, at time.Time, model embedding.Encoder) ([]MemoryRecord, error) {
	if at.IsZero() {
		return nil, errors.New("memory search timestamp is required")
	}
	const maxTerms = 12
	terms := make([]string, 0, maxTerms)
	seen := make(map[string]bool)
	for _, word := range searchWordPattern.FindAllString(strings.ToLower(query), -1) {
		switch word {
		case "a", "à", "o", "as", "os", "um", "uma", "de", "do", "da", "dos", "das",
			"em", "no", "na", "nos", "nas", "por", "para", "com", "e", "meu", "minha", "meus", "minhas",
			"eu", "me", "que", "qual", "quais", "quanto", "onde", "quando", "quem", "como", "é", "era", "foi", "está", "são", "sobre", "lembra", "você",
			"the", "my", "is", "what", "how", "when", "where", "of", "in", "to", "i", "and", "are":
			continue
		}
		if !seen[word] && len(word) <= 128 {
			terms = append(terms, word)
			seen[word] = true
			if len(terms) == maxTerms {
				break
			}
		}
	}
	if len(terms) == 0 {
		return nil, nil
	}
	const limit = 16
	fts := `"` + strings.Join(terms, `" OR "`) + `"`
	lexical, err := db.searchMemoryFTS(ctx, fts, at, limit)
	if err != nil || model == nil {
		return lexical, err
	}
	return db.combineMemories(ctx, memoryQuery{text: strings.Join(terms, " "), agent: true}, at, limit, limit, model, lexical)
}

type memoryQuery struct {
	text  string
	agent bool
}

func (db *DB) combineMemories(ctx context.Context, query memoryQuery, at time.Time, limit, depth int, model embedding.Encoder, lexical []MemoryRecord) ([]MemoryRecord, error) {
	// Allow enough of the hook's 750 ms deadline for policy and disclosure
	// checks. Only complete rankings are safe to use after a slow scan.
	budget := time.Second
	if query.agent {
		budget = 450 * time.Millisecond
	}
	return db.rankWithin(ctx, query, at, limit, depth, model, lexical, budget)
}

func (db *DB) rankWithin(ctx context.Context, query memoryQuery, at time.Time, limit, depth int, model embedding.Encoder, lexical []MemoryRecord, budget time.Duration) ([]MemoryRecord, error) {
	scan, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var hits []scoredMemory
	if scan.Err() == nil {
		if v := model.Embed(query.text); v != nil {
			cutoff := embedding.OwnerCutoff
			if query.agent {
				cutoff = 0.4
			}
			var err error
			hits, err = db.nearestMemories(scan, model, v, at, depth, cutoff)
			if scan.Err() != nil {
				hits = nil
			} else if err != nil {
				return nil, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(hits) == 0 {
		return lexical[:min(limit, len(lexical))], nil
	}
	// Recheck eligibility after fusion. Fetch only the winning records.
	return db.EligibleMemoriesAt(ctx, fuse(lexical, hits, limit), at)
}

// EligibleMemoriesAt reloads a bounded ranking, including after a cache hit.
// Revocation and validity transitions take effect on the next model call.
func (db *DB) EligibleMemoriesAt(ctx context.Context, ranked []string, at time.Time) ([]MemoryRecord, error) {
	if len(ranked) == 0 {
		return nil, nil
	}
	if len(ranked) > 100 || at.IsZero() {
		return nil, errors.New("invalid ranked memory request")
	}
	ids, err := json.Marshal(ranked)
	if err != nil {
		return nil, err
	}
	rows, err := db.sql.QueryContext(ctx, `
		SELECT `+memoryColumns+`
		FROM json_each(?) AS ranks JOIN memories m ON m.id=ranks.value
		WHERE `+validMemory+` ORDER BY ranks.key`, string(ids), memoryInstant(at))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return readMemoryResults(rows)
}
