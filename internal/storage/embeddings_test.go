package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/embedding"
)

func searchModel(t *testing.T, x float32) *embedding.Model {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("3 2\n")
	for _, row := range []struct {
		word string
		a, b float32
	}{{"carro", x, 0}, {"automóvel", 1, 0}, {"livro", 0, 1}} {
		b.WriteString(row.word + " ")
		if err := binary.Write(&b, binary.LittleEndian, []float32{row.a, row.b}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := embedding.Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMemoryIndexEligibilityAndVersioning(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := searchModel(t, 1)
	for _, id := range []string{"normal", "pending", "discarded", "sensitive", "secret", "deny", "approval", "unknown"} {
		in := MemoryInput{ID: id, Type: "fact", Content: "carro"}
		switch id {
		case "sensitive", "secret":
			in.Classification = id
		case "deny", "approval":
			in.AgentAccess = id
		case "unknown":
			in.Content = "Debian"
		}
		if _, err := db.CreatePendingMemory(ctx, in, testKeyring(t)); err != nil {
			t.Fatal(err)
		}
		switch id {
		case "pending":
		case "discarded":
			if err := db.DiscardMemory(ctx, id); err != nil {
				t.Fatal(err)
			}
		default:
			if err := db.ConfirmMemory(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, want := range []int{1, 0} {
		if n, err := db.IndexMemories(ctx, m); err != nil || n != want {
			t.Fatalf("indexed %d, want %d: %v", n, want, err)
		}
	}
	var id string
	if err := db.sql.QueryRow("SELECT memory_id FROM memory_embeddings").Scan(&id); err != nil || id != "normal" {
		t.Fatalf("indexed %q: %v", id, err)
	}
	check := func(query string, model *embedding.Model, want string) {
		t.Helper()
		got, err := db.SearchHybridMemoriesAt(ctx, query, time.Now(), 10, model)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" && len(got) == 0 {
			return
		}
		if len(got) != 1 || got[0].ID != want {
			t.Fatalf("%q: got %+v, want %q", query, got, want)
		}
	}
	check("automóvel", m, "normal")
	check("carro", m, "normal")
	check("carro", nil, "normal")
	check("Debian", m, "unknown")
	check("livro", m, "")
	check("automóvel", searchModel(t, 2), "")
	if _, err := db.sql.Exec("UPDATE memories SET agent_access='deny' WHERE id='normal'"); err != nil {
		t.Fatal(err)
	}
	check("automóvel", m, "")
	check("carro", m, "")
}

func TestHybridTemporalBoundaryAndPagination(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := searchModel(t, 1)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cut := start.Add(500 * time.Millisecond)
	for i := 0; i < 35; i++ {
		in := MemoryInput{ID: fmt.Sprintf("a%02d", i), Type: "fact", Content: "livro", ValidFrom: start}
		if i == 34 {
			in.Content = "carro"
		}
		if _, err := db.CreatePendingMemory(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
		if err := db.ConfirmMemory(ctx, in.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SupersedeMemory(ctx, "a34", MemoryInput{ID: "new", Type: "fact", Content: "carro azul", ValidFrom: cut}, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := db.IndexMemories(ctx, m); err != nil || n != 36 {
		t.Fatalf("indexed %d: %v", n, err)
	}
	for _, query := range []string{"automóvel", "carro"} {
		for at, want := range map[time.Time]string{start: "a34", cut.Add(-time.Nanosecond): "a34", cut: "new"} {
			got, err := db.SearchHybridMemoriesAt(ctx, query, at, 5, m)
			if err != nil || len(got) != 1 || got[0].ID != want {
				t.Fatalf("%q at %v: got %+v, want %s: %v", query, at, got, want, err)
			}
		}
	}
	got, err := db.SearchHybridMemoriesAt(ctx, "livro", cut, 2, m)
	if err != nil || len(got) != 2 {
		t.Fatalf("limit: %v %v", got, err)
	}
}

func TestMemoryFusion(t *testing.T) {
	got := fuse([]MemoryRecord{{ID: "z"}, {ID: "b"}}, []semanticRanking{{hits: []scoredMemory{{id: "c"}, {id: "b"}}, weight: 0.25}}, 3)
	if !slices.Equal(got, []string{"b", "z", "c"}) {
		t.Fatalf("ranked %v", got)
	}
}
