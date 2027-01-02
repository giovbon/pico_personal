package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestAttachmentPagesAndParentAccess(t *testing.T) {
	s, db, ring := newAPITestServer(t)
	h := s.Handler()
	ctx := context.Background()
	if _, err := db.CreateDocument(ctx, storage.DocumentInput{ID: "doc", Title: "Parent"}, ring); err != nil {
		t.Fatal(err)
	}
	for _, in := range []storage.AttachmentInput{
		{ID: "linked", DocumentID: "doc", FileName: "relatorio.pdf", Classification: "normal"},
		{ID: "hidden", DocumentID: "doc", FileName: "confidencial.pdf", Classification: "sensitive"},
		{ID: "private", FileName: "never.pdf", Classification: "secret"},
		{ID: "single", FileName: "avulso.pdf", Classification: "normal"},
	} {
		in.Content = []byte("unique-body")
		in.MediaType = "application/pdf"
		if _, err := s.attachments.Save(ctx, in, ring); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/v1/attachments"
	get := func(url string, status int) string {
		t.Helper()
		r := apiRequest(h, "GET", url, nil, true)
		if r.Code != status {
			t.Fatalf("%s %d: %s", url, r.Code, r.Body)
		}
		return r.Body.String()
	}
	if r := apiRequest(h, "GET", path, nil, false); r.Code != 401 {
		t.Fatal(r.Code)
	}
	get(path+"?limit=201", 400)
	get(path+"?offset=-1", 400)
	var page struct {
		Items []attachmentResponse `json:"items"`
		More  bool                 `json:"has_more"`
	}
	for i, off := range []string{"0", "1"} {
		body := get(path+"?document_id=doc&limit=1&offset="+off, 200)
		if json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 1 || page.More != (i == 0) || page.Items[0].DocumentID != "doc" {
			t.Fatal(body)
		}
	}
	body := get(path, 200)
	if strings.Contains(body, "never.pdf") || strings.Contains(body, "unique-body") || strings.Contains(body, "storage_key") || !strings.Contains(body, "confidencial.pdf") || !strings.Contains(body, "avulso.pdf") {
		t.Fatal(body)
	}
	if get(path+"/hidden", 200) != "unique-body" {
		t.Fatal("bad download")
	}
	get(path+"/private", 403)
	deny := func(kind, id, class string) {
		t.Helper()
		if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "deny-" + id, Principal: "admin", ResourceType: kind, ResourceID: policy.ResourceRef(id), Classification: class, Action: "local_read", Effect: "deny"}); err != nil {
			t.Fatal(err)
		}
	}
	deny("attachment", "hidden", "sensitive")
	if body := get(path, 200); strings.Contains(body, "confidencial.pdf") || !strings.Contains(body, "relatorio.pdf") {
		t.Fatal(body)
	}
	get(path+"/hidden", 403)
	if body := get("/api/v1/search?q=relatorio", 200); !strings.Contains(body, "relatorio.pdf") {
		t.Fatal(body)
	}
	deny("document", "doc", "normal")
	for _, url := range []string{path, path + "?document_id=doc", "/api/v1/search?q=relatorio"} {
		if body := get(url, 200); strings.Contains(body, "relatorio.pdf") {
			t.Fatal(body)
		}
	}
	get(path+"/linked", 403)
	if err := db.DeleteDocument(ctx, "doc"); err != nil {
		t.Fatal(err)
	}
	get(path+"/linked", 403)
}
