package notetools

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/config"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func IsWrite(tool string) bool {
	switch tool {
	case "save_note", "append_note", "add_tags", "save_files", "manage_file":
		return true
	}
	return false
}

type writer struct {
	db      *storage.DB
	engine  *policy.Engine
	manager *approval.Manager
	ring    *security.Keyring
	tool    string
	args    map[string]string
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return fmt.Sprintf("tool_%x", b)
}

func Write(ctx context.Context, db *storage.DB, tool string, env func(string) string, cfg config.Config) (string, error) {
	if !IsWrite(tool) {
		return "", invalid
	}
	if _, err := os.Stat(cfg.MasterKeyPath); err != nil {
		return "", unavailable
	}
	ring, err := security.LoadOrCreate(cfg.MasterKeyPath, cfg.MasterKeyID)
	if err != nil {
		return "", err
	}
	engine, err := policy.NewEngine(db)
	if err != nil {
		return "", err
	}
	manager, err := approval.NewManager(db, ring, engine, cfg.ApprovalWait)
	if err != nil {
		return "", err
	}
	w := writer{db, engine, manager, ring, tool, map[string]string{}}
	keys := map[string]string{"save_note": "folder title content", "append_note": "mode path date timestamp content", "add_tags": "path tags", "manage_file": "source dest action", "save_files": "files folder original_names"}
	for _, k := range strings.Fields(keys[tool]) {
		v := env("ARG_" + strings.ToUpper(k))
		if v != "" {
			w.args[k] = v
		}
	}
	if tool == "save_files" {
		return w.files(ctx, env("PICO_PERSONAL_IMPORT_DIR"), cfg.AttachmentDir)
	}
	return w.note(ctx)
}

func (w *writer) authorize(ctx context.Context, kind, id string, action policy.Action, class string) error {
	raw, err := json.Marshal(map[string]any{"tool": w.tool, "action": action, "arguments": w.args})
	if err != nil {
		return err
	}
	if _, bad := security.RedactSecrets(string(raw)); bad || class == "normal" && security.ContainsSensitiveIdentifier(string(raw)) {
		return unavailable
	}
	conv, err := w.db.EnsureConversation(ctx, storage.ConversationInput{ID: "local-note-tools", Channel: "local", ExternalChatRef: "note-tools"})
	if err != nil {
		return err
	}
	req := policy.Request{Principal: policy.PrincipalAgent, Tool: w.tool, Action: action, ResourceType: "tool", ResourceID: w.tool, Classification: class, Destination: "tool_runtime", Purpose: "tool_execution", OperationDigest: policy.ComputeOperationDigest(raw), ConversationID: conv, TurnID: newID()}
	// Explicit resource denials must still win over a tool-wide permission.
	var requireGrant bool
	original := req
	check := func() error {
		resource := original
		resource.ResourceType = kind
		resource.ResourceID = policy.ResourceRef(id)
		resource.OperationDigest = ""
		d, err := w.engine.Evaluate(ctx, resource)
		if d.PolicyID != "" && d.RequiresApproval {
			requireGrant = true
		}
		if err != nil || d.Effect == policy.EffectDeny {
			return unavailable
		}
		// Respect owner-defined restrictions on local writes too. The agent
		// is authorized by tool_write, never by the admin default.
		resource.Action = policy.ActionLocalWrite
		local, err := w.engine.Evaluate(ctx, resource)
		if err != nil || (local.PolicyID != "" && !local.Allowed) {
			return unavailable
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if requireGrant {
		// A permissive tool rule must not override an explicit approval rule on the record.
		d, err := w.engine.Evaluate(ctx, req)
		if err != nil || d.Effect == policy.EffectDeny {
			return unavailable
		}
		req.ResourceType = kind
		req.ResourceID = policy.ResourceRef(id)
	}
	ok, _, err := w.manager.Authorize(ctx, req, raw)
	if err != nil || !ok {
		return unavailable
	}
	if err := check(); err != nil {
		return err
	}
	if requireGrant {
		if req.ResourceType != kind {
			return unavailable
		}
		original.OperationDigest = ""
		d, err := w.engine.Evaluate(ctx, original)
		if err != nil || d.Effect == policy.EffectDeny {
			return unavailable
		}
	}
	return nil
}

func noteName(s string) string {
	s = strings.TrimPrefix(strings.TrimSpace(s), "/")
	if !valid(s) {
		return ""
	}
	if !strings.HasSuffix(strings.ToLower(s), ".md") {
		s += ".md"
	}
	if len(path.Base(s)) <= 3 {
		return ""
	}
	return s
}

func (w *writer) note(ctx context.Context) (string, error) {
	a := w.args
	content := a["content"]
	if (w.tool == "save_note" || w.tool == "append_note") && strings.TrimSpace(content) == "" {
		return "", invalid
	}
	if w.tool == "append_note" && a["mode"] != "file" {
		return w.appendEntry(ctx)
	}
	var old storage.AgentNote
	var input storage.DocumentInput
	var dest string
	action := policy.ActionToolWrite
	if w.tool == "save_note" {
		folder := strings.Trim(a["folder"], "/")
		if folder == "" {
			folder = "Inbox"
		}
		title := strings.TrimSpace(a["title"])
		if !valid(folder) || !valid(title) || strings.Contains(title, "/") {
			return "", invalid
		}
		dest = noteName(folder + "/" + title)
		input.ID = newID()
		input.Content = content
	} else {
		source := a["path"]
		if w.tool == "manage_file" {
			source = a["source"]
		}
		name := noteName(source)
		if name == "" {
			return "", invalid
		}
		var err error
		old, err = w.db.ResolveAgentNote(ctx, name)
		if err != nil || old.ID == "" {
			return "", unavailable
		}
		if ok, err := allowed(ctx, w.engine, w.tool, old.ID); err != nil || !ok {
			return "", unavailable
		}
		d, err := w.db.GetDocument(ctx, old.ID, nil)
		if err != nil || d.AgentAccess != "allow" || d.Classification != "normal" || !safe(d.Content) {
			return "", unavailable
		}
		a["revision"] = old.Revision
		a["record"] = policy.ResourceRef(old.ID)
		input.ID = old.ID
		input.Content = d.Content
		input.Title = d.Title
		input.Folder = d.Folder
		dest = name
		switch w.tool {
		case "add_tags":
			input.Content, err = addTags(d.Content, a["tags"])
			if err != nil {
				return "", invalid
			}
		case "append_note":
			if a["timestamp"] == "true" {
				content = localTime().Format("15:04") + " " + content
				a["content"] = content
			}
			input.Content = strings.TrimSuffix(d.Content, "\n") + "\n" + content
		case "manage_file":
			target := strings.TrimSpace(a["dest"])
			if a["action"] != "delete" && target == "" {
				return "", invalid
			}
			if strings.HasPrefix(old.ID, "daily-") && a["action"] != "copy" {
				return "", invalid
			}
			switch a["action"] {
			case "rename":
				if !valid(target) || strings.Contains(target, "/") {
					return "", invalid
				}
				dest = noteName(path.Join(path.Dir(name), target))
			case "move", "copy":
				if !strings.HasSuffix(strings.ToLower(target), ".md") {
					target = strings.TrimSuffix(target, "/") + "/" + path.Base(name)
				}
				dest = noteName(target)
				if a["action"] == "copy" {
					input.ID = newID()
				}
			case "delete":
				action = policy.ActionDestructiveAction
			default:
				return "", invalid
			}
			if dest == name && a["action"] != "delete" {
				return "", invalid
			}
		}
	}
	if dest == "" || !safe(input.Content) || !safe(dest) {
		return "", invalid
	}
	if dest != old.Path {
		other, err := w.db.ResolveAgentNote(ctx, dest)
		if err != nil || other.ID != "" {
			return "", unavailable
		}
	}
	a["target"] = dest
	if dest != old.Path {
		input.Folder, input.Title = path.Split(dest)
		input.Folder = strings.TrimSuffix(input.Folder, "/")
		if strings.HasSuffix(input.Title, ".md") {
			input.Title = strings.TrimSuffix(input.Title, ".md")
		}
		if input.Title != strings.TrimSpace(input.Title) || !valid(input.Title) || virtualPath(storage.DocumentRecord{Title: input.Title, Folder: input.Folder}) != dest {
			return "", invalid
		}
	}
	id := input.ID
	if old.ID != "" {
		id = old.ID
	}
	if err := w.authorize(ctx, "document", id, action, "normal"); err != nil {
		return "", err
	}
	if err := w.db.ChangeAgentNote(ctx, old, dest, input, action == policy.ActionDestructiveAction); err != nil {
		return "", err
	}
	if action == policy.ActionDestructiveAction {
		return "Nota excluída logicamente.", nil
	}
	return dest, nil
}

func localTime() time.Time {
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	return time.Now().In(loc)
}
func (w *writer) appendEntry(ctx context.Context) (string, error) {
	a := w.args
	now := localTime()
	date := a["date"]
	explicitDate := date != ""
	if date == "" {
		date = now.Format("2006-01-02")
	}
	day, err := time.ParseInLocation("2006-01-02", date, now.Location())
	if err != nil {
		return "", invalid
	}
	a["date"] = date
	switch a["mode"] {
	case "task":
		if !explicitDate {
			day = time.Time{}
			delete(a, "date")
		}
		id := newID()
		if err := w.authorize(ctx, "task", id, policy.ActionToolWrite, "normal"); err != nil {
			return "", err
		}
		_, err = w.db.CreateTask(ctx, storage.TaskInput{ID: id, Title: a["content"], DueAt: day}, nil)
		return "Tarefa criada.", err
	case "", "daily":
		id := "daily-" + date
		if ts := a["timestamp"]; ts != "" && ts != "true" && ts != "false" {
			now, err = time.ParseInLocation("15:04", ts, now.Location())
			if err != nil {
				return "", invalid
			}
		}
		a["timestamp"] = now.Format("15:04")
		if ok, err := allowed(ctx, w.engine, w.tool, id); err != nil || !ok {
			return "", unavailable
		}
		if err := w.authorize(ctx, "daily_log", id, policy.ActionToolWrite, "normal"); err != nil {
			return "", err
		}
		_, _, err = w.db.AppendAgentDailyLog(ctx, storage.DailyLogEntryInput{ID: newID(), Date: date, Content: a["content"], CreatedAt: now})
		return "Registro adicionado ao diário.", err
	}
	return "", invalid
}
