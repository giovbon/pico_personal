package notetools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/config"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func setupWrite(t *testing.T, allow bool) (*storage.DB, config.Config, *security.Keyring) {
	t.Helper()
	db := fixture(t)
	cfg := config.Config{MasterKeyPath: filepath.Join(t.TempDir(), "keys", "master.key"), MasterKeyID: "test", ApprovalWait: 2 * time.Second, AttachmentDir: t.TempDir()}
	ring, err := security.LoadOrCreate(cfg.MasterKeyPath, cfg.MasterKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if allow {
		for _, action := range []string{"tool_write", "destructive_action"} {
			if err := db.SaveAccessPolicy(t.Context(), storage.AccessPolicyRecord{ID: "permit-" + action, Principal: "agent", ResourceType: "tool", Action: action, Effect: "allow"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return db, cfg, ring
}

func TestNoteWorkflow(t *testing.T) {
	db, cfg, _ := setupWrite(t, true)
	ctx := t.Context()
	run := func(tool string, a args) string {
		t.Helper()
		got, err := Write(ctx, db, tool, a.env, cfg)
		if err != nil {
			t.Fatal(tool, a, err)
		}
		return got
	}
	p := run("save_note", args{"TITLE": "Rascunho", "CONTENT": "---\ntitle: Oi\ntags: [go]\n---\nCorpo\n"})
	if p != "Inbox/Rascunho.md" {
		t.Fatal(p)
	}
	run("add_tags", args{"PATH": p, "TAGS": "Go, aula, aula"})
	run("append_note", args{"MODE": "file", "PATH": p, "CONTENT": "Fim"})
	got, err := Run(ctx, db, "read_note", args{"PATH": p}.env)
	if err != nil || !strings.HasSuffix(got, "---\nCorpo\nFim") || strings.Count(got, "aula") != 1 || !strings.Contains(got, "title: Oi") {
		t.Fatal(got, err)
	}
	for _, tc := range []struct{ action, dest, want string }{{"copy", "Planos", "Planos/Rascunho.md"}, {"rename", "Teste", "Planos/Teste.md"}, {"move", "Curso/Novo.md", "Curso/Novo.md"}} {
		p = run("manage_file", args{"SOURCE": p, "ACTION": tc.action, "DEST": tc.dest})
		if p != tc.want {
			t.Fatal(p)
		}
	}
	before, err := db.ResolveAgentNote(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	run("manage_file", args{"SOURCE": p, "ACTION": "delete"})
	if _, err := db.GetDocument(ctx, before.ID, nil); !errors.Is(err, storage.ErrDocumentNotFound) {
		t.Fatal(err)
	}
	if _, err := Run(ctx, db, "read_note", args{"PATH": "Inbox/Rascunho.md"}.env); err != nil {
		t.Fatal(err)
	}
	run("append_note", args{"CONTENT": "Diário", "DATE": "2027-01-02", "TIMESTAMP": "12:31"})
	d, err := db.GetDailyLog(ctx, "2027-01-02", nil)
	if err != nil || !strings.Contains(d.Content, "12:31") {
		t.Fatal(err, d)
	}
	run("append_note", args{"MODE": "task", "CONTENT": "Ler"})
	tasks, err := db.ListTasks(ctx, storage.TaskFilter{}, nil)
	if err != nil || len(tasks) != 1 || tasks[0].Title != "Ler" {
		t.Fatal(err, tasks)
	}
	for _, a := range []args{{"SOURCE": "oculto.md", "ACTION": "delete"}, {"SOURCE": "Inbox/Rascunho.md", "ACTION": "move", "DEST": "../fora"}, {"SOURCE": "Inbox/Rascunho.md", "ACTION": "copy", "DEST": "Inbox/Go/Aula.md"}} {
		if _, err := Write(ctx, db, "manage_file", a.env, cfg); err == nil {
			t.Fatal(a)
		}
	}
}

func TestImports(t *testing.T) {
	db, cfg, ring := setupWrite(t, true)
	dir := t.TempDir()
	for _, name := range []string{"a.pdf", "b.png"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a := args{"FILES": "a.pdf\nb.png", "ORIGINAL_NAMES": "Aula.pdf\nFoto.png"}
	env := func(k string) string {
		if k == "PICO_PERSONAL_IMPORT_DIR" {
			return dir
		}
		return a.env(k)
	}
	for i := 0; i < 2; i++ {
		if _, err := Write(t.Context(), db, "save_files", env, cfg); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := db.AttachmentRefs(t.Context(), "", 10, 0)
	if err != nil || len(refs) != 2 {
		t.Fatal(refs, err)
	}
	store, _ := storage.NewAttachmentStore(db, cfg.AttachmentDir)
	for _, ref := range refs {
		r, err := store.Get(t.Context(), ref.ID, ring)
		if err != nil || r.Classification != "sensitive" || r.Folder != route(r.FileName) {
			t.Fatal(r, err)
		}
	}
	if err := os.Symlink(cfg.MasterKeyPath, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"link", "../key", cfg.MasterKeyPath} {
		a = args{"FILES": p}
		if _, err := Write(t.Context(), db, "save_files", env, cfg); err == nil {
			t.Fatal(p)
		}
	}
}

func TestWriteDecisions(t *testing.T) {
	for _, decision := range []string{"approved", "rejected", "expired", "changed"} {
		t.Run(decision, func(t *testing.T) {
			db, cfg, ring := setupWrite(t, false)
			ctx := context.Background()
			if decision == "expired" {
				cfg.ApprovalWait = 75 * time.Millisecond
			}
			done := make(chan error, 1)
			go func() {
				_, err := Write(ctx, db, "append_note", args{"MODE": "file", "PATH": "Inbox/Go/Aula.md", "CONTENT": "Autorizado"}.env, cfg)
				done <- err
			}()
			if decision != "expired" {
				deadline := time.Now().Add(time.Second)
				for {
					reqs, err := db.ListApprovalRequestsForNotification(ctx, time.Now().UTC(), 0, 10)
					if err != nil {
						t.Fatal(err)
					}
					if len(reqs) > 0 {
						r := reqs[0]
						status := decision
						if status == "changed" {
							status = "approved"
							if _, err := db.UpdateDocument(ctx, storage.DocumentInput{ID: "a", Folder: "Inbox/Go", Title: "Aula", Content: "Edição concorrente"}, nil); err != nil {
								t.Fatal(err)
							}
						}
						at := time.Now().UTC()
						proof, err := ring.Token("approval-decision:"+r.ID, status+"|telegram_owner|"+r.OperationDigest+"|"+at.Format("2006-01-02T15:04:05.000000000Z07:00"))
						if err != nil {
							t.Fatal(err)
						}
						if ok, err := db.DecideApprovalRequest(ctx, r.ID, status, "telegram_owner", "test-proof", proof, r.OperationDigest, at); err != nil || !ok {
							t.Fatal(ok, err)
						}
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("missing approval")
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			err := <-done
			if (err == nil) != (decision == "approved") {
				t.Fatal(decision, err)
			}
			d, err := db.GetDocument(ctx, "a", nil)
			if err != nil || strings.Contains(d.Content, "Autorizado") != (decision == "approved") || decision == "changed" && d.Content != "Edição concorrente" {
				t.Fatal(d, err)
			}
		})
	}
}

func TestWriteResourceDeny(t *testing.T) {
	db, cfg, _ := setupWrite(t, true)
	for _, action := range []string{"local_write", "tool_write"} {
		if err := db.SaveAccessPolicy(t.Context(), storage.AccessPolicyRecord{ID: "deny-change", Principal: "agent", ResourceType: "document", Action: action, Effect: "deny"}); err != nil {
			t.Fatal(err)
		}
		if _, err := Write(t.Context(), db, "append_note", args{"MODE": "file", "PATH": "Inbox/Go/Aula.md", "CONTENT": "Não gravar"}.env, cfg); err == nil {
			t.Fatal(action)
		}
	}
}

func TestTagFrontmatter(t *testing.T) {
	for _, body := range []string{"---\nother: true\ntags: [go]\n---\n# Início\n---\nFim", "---\r\ntags: go\r\n---\r\nCorpo\r\n", "Texto sem cabeçalho"} {
		got, err := addTags(body, "go, yaml")
		if err != nil {
			t.Fatal(err)
		}
		again, err := addTags(got, "GO, yaml")
		if err != nil || got != again || !strings.HasSuffix(got, body[strings.LastIndex(body, "---")+3:]) {
			t.Fatal(got, err)
		}
	}
	for _, bad := range []string{"---\ntags: [a\n---\nCorpo", "---\ntags: [go]\nCorpo", "---\ntags: {}\n---\nCorpo"} {
		if _, err := addTags(bad, "new"); err == nil {
			t.Fatal(bad)
		}
	}
}
