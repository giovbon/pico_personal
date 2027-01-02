package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/capture"
	"github.com/giovbon/pico_personal/internal/config"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestManagedMCPApproval(t *testing.T) {
	ctx := t.Context()
	cfg := config.Config{DatabasePath: filepath.Join(t.TempDir(), "test.db"), MasterKeyPath: filepath.Join(t.TempDir(), "keys", "master.key"), MasterKeyID: "test", ApprovalWait: 3 * time.Second}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := storage.Open(ctx, cfg.DatabasePath)
	check(err)
	defer db.Close()
	check(db.Migrate(ctx))
	ring, err := security.LoadOrCreate(cfg.MasterKeyPath, cfg.MasterKeyID)
	check(err)
	rec, err := capture.NewRecorder(db, ring)
	check(err)
	check(rec.ConfigureManagedTools("mcp", "42"))
	engine, err := policy.NewEngine(db)
	check(err)
	mgr, err := approval.NewManager(db, ring, engine, cfg.ApprovalWait)
	check(err)
	hook := func(sender string, want bool) {
		var out bytes.Buffer
		req := `{"jsonrpc":"2.0","id":1,"method":"hook.approve_tool","params":{"meta":{"turn_id":"turn","session_key":"session"},"context":{"inbound":{"channel":"telegram","chat_id":"42","sender_id":"` + sender + `","chat_type":"direct"}},"name":"mcp_pico_save_note","args":{"title":"Teste","content":"Corpo"}}}`
		check(capture.ServeProcessHookWithApproval(ctx, rec, engine, mgr, strings.NewReader(req), &out, io.Discard))
		if !strings.Contains(out.String(), `"approved":`+map[bool]string{true: "true", false: "false"}[want]) {
			t.Fatal(out.String())
		}
	}
	hook("43", false)
	hook("42", true)
	pending, err := db.ListApprovalRequestsForNotification(ctx, time.Now().UTC(), 0, 10)
	check(err)
	if len(pending) != 0 {
		t.Fatal("duplicate hook approval")
	}
	in, send := io.Pipe()
	recv, out := io.Pipe()
	defer recv.Close()
	defer send.Close()
	done := make(chan error, 1)
	go func() { err := runMCP(ctx, cfg, in, out); out.CloseWithError(err); in.Close(); done <- err }()
	dec := json.NewDecoder(recv)
	request := func(msg string) { t.Helper(); _, err := io.WriteString(send, msg+"\n"); check(err) }
	response := func() string { t.Helper(); var msg json.RawMessage; check(dec.Decode(&msg)); return string(msg) }
	request(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r := response(); !strings.Contains(r, "2025-06-18") {
		t.Fatal(r)
	}
	request(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if r := response(); strings.Count(r, "inputSchema") != 9 {
		t.Fatal(r)
	}
	request(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"save_note","arguments":{"title":"Teste","content":"Corpo"}}}`)
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
		pending, err = db.ListApprovalRequestsForNotification(ctx, time.Now().UTC(), 0, 10)
		check(err)
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatal("expected exactly one request", len(pending))
	}
	r := pending[0]
	at := time.Now().UTC()
	proof, err := ring.Token("approval-decision:"+r.ID, "approved|telegram_owner|"+r.OperationDigest+"|"+at.Format("2006-01-02T15:04:05.000000000Z07:00"))
	check(err)
	ok, err := db.DecideApprovalRequest(ctx, r.ID, "approved", "telegram_owner", "test-proof", proof, r.OperationDigest, at)
	check(err)
	if !ok {
		t.Fatal("decision rejected")
	}
	if r := response(); !strings.Contains(r, "Inbox/Teste.md") {
		t.Fatal(r)
	}
	request(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"Inbox/Teste.md"}}}`)
	if r := response(); !strings.Contains(r, "Corpo") {
		t.Fatal(r)
	}
	request(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"Inbox/Teste.md","PICO_PERSONAL_DB":"other"}}}`)
	if r := response(); !strings.Contains(r, `"isError":true`) {
		t.Fatal(r)
	}
	send.Close()
	check(<-done)
	check(db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{ID: "blocked", Principal: "agent", ResourceType: "tool", Action: "tool_write", Effect: "deny"}))
	hook("42", false)
}
