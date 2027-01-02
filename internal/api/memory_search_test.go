package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestMemorySearchHonorsLocalPolicy(t *testing.T) {
	service, db, _ := newAPITestServer(t)
	ctx := context.Background()
	model, err := embedding.Read(strings.NewReader("2 1\ncarro \x00\x00\x80\x3fauto \x00\x00\x80\x3f"))
	if err != nil {
		t.Fatal(err)
	}
	service.models = []*embedding.Model{model}
	for _, id := range []string{"visible", "blocked"} {
		if _, err := db.CreatePendingMemory(ctx, storage.MemoryInput{ID: id, Type: "fact", Content: "carro " + id}, nil); err != nil {
			t.Fatal(err)
		}
		if err := db.ConfirmMemory(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := db.IndexMemories(ctx, model); err != nil || n != 2 {
		t.Fatalf("indexed %d: %v", n, err)
	}
	digest := sha256.Sum256([]byte("blocked"))
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "deny-result", Principal: "admin", ResourceType: "memory", ResourceID: "r." + hex.EncodeToString(digest[:16]),
		Classification: "normal", Action: "local_read", Effect: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	handler := service.Handler()
	path := "/api/v1/search?q=auto"
	if r := apiRequest(handler, http.MethodGet, path, nil, false); r.Code != 401 {
		t.Fatalf("unauthorized status %d", r.Code)
	}
	r := apiRequest(handler, http.MethodGet, path, nil, true)
	var got searchResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &got) != nil || !got.SemanticEnabled || len(got.Memories) != 1 || got.Memories[0].Content != "carro visible" || strings.Contains(r.Body.String(), "blocked") {
		t.Fatalf("unexpected response %d %s", r.Code, r.Body.String())
	}
	if err := db.SetConsoleSettings(ctx, storage.ConsoleSettings{SearchLimit: 20, HybridSearch: false}); err != nil {
		t.Fatal(err)
	}
	r = apiRequest(handler, http.MethodGet, path, nil, true)
	got = searchResponse{}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &got) != nil || got.SemanticEnabled || len(got.Memories) != 0 {
		t.Fatalf("semantic search remained active: %d %s", r.Code, r.Body.String())
	}
}

func TestOwnerCreatesPendingMemory(t *testing.T) {
	service, db, ring := newAPITestServer(t)
	handler := service.Handler()
	const path = "/api/v1/memories/pending"
	const body = `{"topic":"pet","content":"cão","classification":"normal"}`
	if r := apiRequest(handler, http.MethodPost, path, strings.NewReader(body), false); r.Code != 401 {
		t.Fatal(r.Code)
	}
	for _, bad := range []string{`{"content":"x"}`, `{"classification":"secret","content":"x"}`, `{"classification":"normal","content":" "}`, `{"classification":"normal","content":"x","state":"confirmed"}`} {
		if r := apiRequest(handler, http.MethodPost, path, strings.NewReader(bad), true); r.Code != 400 {
			t.Fatalf("bad input %v: %d", bad, r.Code)
		}
	}
	for _, class := range []string{"normal", "sensitive"} {
		input := strings.Replace(body, "normal", class, 1)
		r := apiRequest(handler, http.MethodPost, path, strings.NewReader(input), true)
		var result struct {
			ID string `json:"id"`
		}
		if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &result) != nil || strings.Contains(r.Body.String(), "cão") {
			t.Fatalf("create response %d %s", r.Code, r.Body.String())
		}
		record, err := db.GetMemory(context.Background(), result.ID, ring)
		if err != nil || record.State != "pending" || record.Content != "cão" || record.Classification != class {
			t.Fatalf("candidate %+v %v", record, err)
		}
	}
	if err := db.SaveAccessPolicy(context.Background(), storage.AccessPolicyRecord{
		ID: "deny-creation", Principal: "admin", ResourceType: "memory", Action: "local_write", Effect: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	if r := apiRequest(handler, http.MethodPost, path, strings.NewReader(body), true); r.Code != 403 {
		t.Fatalf("denied creation status %d: %s", r.Code, r.Body.String())
	}
}
