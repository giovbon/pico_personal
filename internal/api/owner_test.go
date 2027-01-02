package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestPrivateOwnerSearch(t *testing.T) {
	s, db, ring := newAPITestServer(t)
	h := s.Handler()
	ctx := t.Context()
	for id, class := range map[string]string{"visivel": "sensitive", "oculto": "sensitive", "comum": "normal", "restrito": "secret"} {
		if _, err := db.CreateDocument(ctx, storage.DocumentInput{ID: id, Title: id, Content: "Ação [1]", Classification: class}, ring); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "deny", Principal: "admin", ResourceType: "document", ResourceID: policy.ResourceRef("oculto"), Classification: "sensitive", Action: "local_read", Effect: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTask(ctx, storage.TaskInput{ID: "task", Title: "Ação [1]", Classification: "sensitive"}, ring); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreatePendingMemory(ctx, storage.MemoryInput{ID: "memory", Type: "fact", Content: "Ação [1]", Classification: "sensitive"}, ring); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []string{"oculto", "visivel"} {
		if _, err := s.attachments.Save(ctx, storage.AttachmentInput{ID: "attachment-" + parent, DocumentID: parent, FileName: parent + " Ação [1].txt", MediaType: "text/plain", Content: []byte("body-only"), Classification: "sensitive"}, ring); err != nil {
			t.Fatal(err)
		}
	}
	const endpoint = "/api/v1/search/private"
	const body = `{"query":"AÇÃO [1]"}`
	if r := apiRequest(h, "POST", endpoint, strings.NewReader(body), false); r.Code != 401 {
		t.Fatal(r.Code)
	}
	r := apiRequest(h, "POST", endpoint, strings.NewReader(body), true)
	var page struct{ Items []privateHit }
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil || len(page.Items) != 4 || strings.Contains(r.Body.String(), "oculto") || strings.Contains(r.Body.String(), "body-only") || strings.Count(r.Body.String(), "visivel") != 2 {
		t.Fatal(r.Code, r.Body.String())
	}
}

func TestSkillsOwner(t *testing.T) {
	s, _, _ := newAPITestServer(t)
	dir := t.TempDir()
	if err := s.SetSkillsDirectory(dir); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	const url = "/api/v1/skills/resumo"
	item := skill{Name: "resumo", Content: "---\nname: resumo\ndescription: Resumir\n---\nListe as tarefas."}
	put := func(v skill, want int) skill {
		t.Helper()
		data, _ := json.Marshal(v)
		r := apiRequest(h, "PUT", url, strings.NewReader(string(data)), true)
		if r.Code != want {
			t.Fatal(r.Code, r.Body.String())
		}
		var got skill
		if want == 200 && (json.Unmarshal(r.Body.Bytes(), &got) != nil || got.Revision == "" || got.Enabled != v.Enabled) {
			t.Fatal(r.Body.String())
		}
		return got
	}
	if r := apiRequest(h, "GET", url, nil, false); r.Code != 401 {
		t.Fatal(r.Code)
	}
	saved := put(item, 200)
	put(item, 409)
	saved.Enabled = true
	active := put(saved, 200)
	path := filepath.Join(dir, item.Name, "SKILL.md")
	if b, err := os.ReadFile(path); err != nil || string(b) != item.Content {
		t.Fatal(err)
	}
	active.Enabled = false
	put(active, 200)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	if r := apiRequest(h, "GET", "/api/v1/skills/outside", nil, true); r.Code != 404 {
		t.Fatal(r.Code)
	}
}
