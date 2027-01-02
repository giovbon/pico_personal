package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/storage"
)

func adminRequest(t *testing.T, h http.Handler, method, path, body string, status int, dst any) {
	t.Helper()
	r := apiRequest(h, method, "/api/v1/"+path, strings.NewReader(body), true)
	if r.Code != status {
		t.Fatalf("%s %s: got %d, expected %d: %s", method, path, r.Code, status, r.Body.String())
	}
	if strings.Contains(r.Body.String(), testAPIToken) || strings.Contains(r.Body.String(), "/tmp/") {
		t.Fatal("exposed token or path")
	}
	if dst != nil {
		if err := json.Unmarshal(r.Body.Bytes(), dst); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemAdministration(t *testing.T) {
	s, db, _ := newAPITestServer(t)
	ctx := context.Background()
	h := s.Handler()
	for p, method := range map[string]string{
		"system": "GET", "system/settings": "PUT", "system/check": "POST",
		"backups": "GET", "backups/preview": "POST", "backups/confirm": "POST", "backups/file/verify": "POST",
	} {
		if r := apiRequest(h, method, "/api/v1/"+p, nil, false); r.Code != 401 {
			t.Fatal("unprotected endpoint", p)
		}
	}
	var system systemResponse
	adminRequest(t, h, "GET", "system", "", 200, &system)
	if system.DatabaseBytes <= 0 || system.Settings.SearchLimit != 20 || !system.Settings.HybridSearch || system.Schema != 10 {
		t.Fatalf("bad system response %+v", system)
	}
	var check struct{ OK bool }
	adminRequest(t, h, "POST", "system/check", "", 200, &check)
	if !check.OK {
		t.Fatal("check failed")
	}
	for _, input := range []string{`{"search_limit":0,"hybrid_search":true}`, `{"search_limit":101,"hybrid_search":false}`, `{"search_limit":2}`, `{"search_limit":20,"hybrid_search":true,"token":"abc"}`} {
		adminRequest(t, h, "PUT", "system/settings", input, 400, nil)
	}
	adminRequest(t, h, "PUT", "system/settings", `{"search_limit":1,"hybrid_search":false}`, 200, nil)
	for _, id := range []string{"one", "two"} {
		if _, err := db.CreateDocument(ctx, storage.DocumentInput{ID: id, Title: "Fixture " + id, Content: "document"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	var results searchResponse
	adminRequest(t, h, "GET", "search?q=Fixture", "", 200, &results)
	if len(results.Documents) != 1 {
		t.Fatalf("search limit ignored: %+v", results)
	}
	adminRequest(t, h, "GET", "search?q=Fixture&limit=2", "", 200, &results)
	if len(results.Documents) != 2 {
		t.Fatal("explicit limit ignored")
	}
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "deny-settings", Principal: "admin", ResourceType: "settings", Action: "local_write", Effect: "deny"}); err != nil {
		t.Fatal(err)
	}
	adminRequest(t, h, "PUT", "system/settings", `{"search_limit":5,"hybrid_search":true}`, 403, nil)
	adminRequest(t, h, "GET", "system", "", 200, &system)
	if system.Settings.SearchLimit != 1 || system.Settings.HybridSearch {
		t.Fatal("denied setting changed")
	}
}

func TestBackupOwnerWorkflow(t *testing.T) {
	s, db, key := newAPITestServer(t)
	ctx := context.Background()
	h := s.Handler()
	if _, err := s.attachments.Save(ctx, storage.AttachmentInput{FileName: "private.txt", Content: []byte("test contents"), Classification: "sensitive"}, key); err != nil {
		t.Fatal(err)
	}
	var p backupPreview
	var result backupReport
	var items []storage.BackupEntry
	preview := func() { adminRequest(t, h, "POST", "backups/preview", `{"operation":"create"}`, 200, &p) }
	confirm := func(approve bool, status int) {
		adminRequest(t, h, "POST", "backups/confirm", fmt.Sprintf(`{"ticket":%q,"approve":%t}`, p.Ticket, approve), status, nil)
	}
	for _, bad := range []string{`{"operation":"delete"}`, `{"operation":"create","target":"/tmp/foo"}`, `{"operation":"restore"}`} {
		adminRequest(t, h, "POST", "backups/preview", bad, 400, nil)
	}
	adminRequest(t, h, "POST", "backups/preview", `{"operation":"restore","archive":"../../etc/passwd"}`, 422, nil)
	preview()
	confirm(false, 204)
	confirm(true, 410)
	preview()
	expired := p
	expired.Expires = time.Now().Add(-time.Second)
	s.backups.pending[p.Ticket] = expired
	confirm(true, 410)
	preview()
	adminRequest(t, h, "GET", "backups", "", 200, &items)
	if len(items) != 0 {
		t.Fatal("created archive before confirmation")
	}
	confirm(true, 201)
	confirm(true, 410)
	adminRequest(t, h, "GET", "backups", "", 200, &items)
	if len(items) != 1 || items[0].Name != p.Target || items[0].Bytes == 0 {
		t.Fatalf("unexpected list %+v", items)
	}
	name := items[0].Name
	adminRequest(t, h, "POST", "backups/"+name+"/verify", "", 200, &result)
	if result.Attachments != 1 || result.Name != name || result.Bytes <= 0 {
		t.Fatalf("verify result %+v", result)
	}
	adminRequest(t, h, "POST", "backups/preview", fmt.Sprintf(`{"operation":"restore","archive":%q}`, name), 200, &p)
	if len(p.Checksum) != 64 || !strings.HasPrefix(p.Target, "recovery-") {
		t.Fatal("unbound preview")
	}
	adminRequest(t, h, "POST", "backups/confirm", fmt.Sprintf(`{"ticket":%q,"approve":true}`, p.Ticket), 201, &result)
	if result.Name != p.Target || result.Attachments != 1 {
		t.Fatalf("restore result %+v", result)
	}
	_, count, err := db.SearchAuditEntries(ctx, storage.AuditFilter{Action: "export", Decision: "allow"})
	if err != nil || count != 2 {
		t.Fatalf("unexpected export audit count %d, %v", count, err)
	}
	preview()
	if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "deny-backup", Principal: "admin", ResourceType: "backup", Action: "export", Effect: "deny"}); err != nil {
		t.Fatal(err)
	}
	confirm(true, 403)
	adminRequest(t, h, "GET", "backups", "", 200, &items)
	if len(items) != 1 {
		t.Fatal("denied backup created")
	}
}
