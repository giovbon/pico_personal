package notetools

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func fixture(t *testing.T) *storage.DB {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ring, err := security.NewKeyring("test", bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []storage.DocumentInput{
		{ID: "a", Title: "Aula", Folder: "Inbox/Go", Content: "início\nAPIs [1]\nfinal"},
		{ID: "b", Title: "oculto", Content: "APIs", AgentAccess: "deny"},
		{ID: "c", Title: "pessoal", Content: "APIs", Classification: "sensitive"},
		{ID: "d", Title: "segredo", Content: "APIs", Classification: "secret"},
		{ID: "e", Title: "revisar", Content: "APIs", AgentAccess: "approval"},
		{ID: "f", Title: "apagado", Content: "APIs"},
		{ID: "g", Title: "negado", Content: "APIs"},
		{ID: "h", Title: "restrito", Content: "APIs"},
	} {
		if _, err := db.CreateDocument(ctx, d, ring); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DeleteDocument(ctx, "f"); err != nil {
		t.Fatal(err)
	}
	for id, action := range map[string]string{"g": "local_read", "h": "external_model_disclosure"} {
		if err := db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "deny-" + id, Principal: "agent", Action: action, ResourceType: "document", ResourceID: policy.ResourceRef(id), Classification: "normal", Effect: "deny"}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

type args map[string]string

func (a args) env(k string) string { return a[strings.TrimPrefix(k, "ARG_")] }
func TestSQLiteTools(t *testing.T) {
	db := fixture(t)
	for _, tc := range []struct {
		tool string
		in   args
		want string
	}{
		{"find_file", args{"TYPE": "file"}, "Inbox/Go/Aula.md"},
		{"find_file", args{"TYPE": "dir", "BASE_DIR": "Inbox"}, "Inbox/Go/"},
		{"find_file", args{"TYPE": "file", "QUERY": "AUL", "BASE_DIR": "In"}, "Nenhum resultado."},
		{"read_note", args{"PATH": "Inbox/Go/Aula.md", "MAX_LINES": "1"}, "início\n[leitura truncada]"},
		{"search_content", args{"TEXT": "apis [1]"}, "Inbox/Go/Aula.md:2: APIs [1]"},
		{"search_content", args{"TEXT": "^api", "REGEX": "true", "CONTEXT": "1"}, "Inbox/Go/Aula.md:1: início\nInbox/Go/Aula.md:2: APIs [1]\nInbox/Go/Aula.md:3: final"},
		{"search_content", args{"TEXT": "apis", "FILES_ONLY": "true"}, "Inbox/Go/Aula.md"},
	} {
		got, err := Run(t.Context(), db, tc.tool, tc.in.env)
		if err != nil || got != tc.want {
			t.Errorf("%s got %q %v", tc.tool, got, err)
		}
	}
	got, err := Run(t.Context(), db, "current_datetime", args{}.env)
	if err != nil || !regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d \([A-Za-z]+\)$`).MatchString(got) {
		t.Fatal(got, err)
	}
}

func TestFailClosed(t *testing.T) {
	db := fixture(t)
	for _, d := range []storage.DocumentInput{
		{ID: "i", Title: "Aula.md", Folder: "Inbox/Go", Content: "outra"},
		{ID: "j", Title: "chave", Content: "password=redacted-test"},
		{ID: "k", Title: "email", Content: "abc@example.org"},
	} {
		if _, err := db.CreateDocument(t.Context(), d, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"Inbox/Go/Aula.md", "../etc/passwd", "oculto.md", "pessoal.md", "negado.md", "restrito.md", "segredo.md", "chave.md", "email.md", "apagado.md", "revisar.md"} {
		if got, err := Run(t.Context(), db, "read_note", args{"PATH": p}.env); err == nil || got != "" {
			t.Fatal(p, got, err)
		}
	}
	for _, a := range []args{{"TEXT": "[", "REGEX": "true"}, {"TEXT": "x", "CONTEXT": "4"}, {"TEXT": "x", "BASE_DIR": "../home"}, {"TEXT": ""}} {
		if _, err := Run(t.Context(), db, "search_content", a.env); err == nil {
			t.Fatal(a)
		}
	}
	if _, err := Run(t.Context(), db, "manage_file", args{}.env); err == nil {
		t.Fatal("unexpected tool")
	}
}

func TestPagingAndBounds(t *testing.T) {
	db := fixture(t)
	for i := 0; i < 140; i++ {
		id := fmt.Sprintf("z%03d", i)
		if _, err := db.CreateDocument(t.Context(), storage.DocumentInput{ID: id, Title: id, Content: id}, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Run(t.Context(), db, "search_content", args{"TEXT": "z139", "FILES_ONLY": "true"}.env)
	if err != nil || got != "z139.md" {
		t.Fatal(got, err)
	}
	got, err = Run(t.Context(), db, "find_file", args{"QUERY": "z"}.env)
	if err != nil || strings.Count(got, ".md") != 25 || !strings.HasSuffix(got, "[resultado truncado]") {
		t.Fatal(got, err)
	}
	if !utf8.ValidString(bounded("ação", 3)) {
		t.Fatal("invalid UTF-8")
	}
}
