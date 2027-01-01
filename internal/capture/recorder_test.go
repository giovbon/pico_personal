package capture

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func newTestRecorder(t *testing.T) (*Recorder, *storage.DB, *security.Keyring, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.db")
	db, err := storage.Open(context.Background(), path)
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatalf("db.Migrate() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	keyring, err := security.NewKeyring("test-v1", bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("security.NewKeyring() error = %v", err)
	}
	recorder, err := NewRecorder(db, keyring)
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	return recorder, db, keyring, path
}

func openReadDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func testScope() EventScope {
	return EventScope{
		SessionKey: "telegram:bot:direct:987654",
		Channel:    "telegram",
		Account:    "bot",
		ChatID:     "987654",
		AgentID:    "main",
		TurnID:     "turn-test-1",
	}
}

func TestRecordRuntimeEventCapturesTurnBoundariesOnly(t *testing.T) {
	recorder, _, _, path := newTestRecorder(t)
	db := openReadDB(t, path)
	ctx := context.Background()
	scope := testScope()
	now := time.Now().UTC()

	events := []RuntimeEvent{
		{
			ID: "start-1", Kind: "agent.turn.start", Time: now, Scope: scope,
			Payload: json.RawMessage("{\"UserMessage\":\"The server runs Debian ARM64\",\"MediaCount\":0}"),
		},
		{
			ID: "llm-request-1", Kind: "agent.llm.request", Time: now.Add(time.Millisecond), Scope: scope,
			Payload: json.RawMessage("{\"Model\":\"test-model\",\"MessagesCount\":7}"),
		},
		{
			ID: "llm-response-1", Kind: "agent.llm.response", Time: now.Add(2 * time.Millisecond), Scope: scope,
			Payload: json.RawMessage("{\"ContentLen\":30,\"ToolCalls\":0}"),
		},
		{
			ID: "end-1", Kind: "agent.turn.end", Time: now.Add(time.Second), Scope: scope,
			Payload: json.RawMessage("{\"Status\":\"completed\",\"Iterations\":3,\"Duration\":1000000000,\"FinalContent\":\"Confirmed: Debian ARM64.\"}"),
		},
	}
	for _, event := range events {
		if err := recorder.RecordRuntimeEvent(ctx, event); err != nil {
			t.Fatalf("RecordRuntimeEvent(%s) error = %v", event.Kind, err)
		}
	}

	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM interaction_events").Scan(&count); err != nil {
		t.Fatalf("count interaction events: %v", err)
	}
	if count != 2 {
		t.Fatalf("interaction event count = %d, want 2 (turn start/end only)", count)
	}

	var userMessage, assistantMessage string
	if err := db.QueryRowContext(ctx, "SELECT content FROM interaction_events WHERE event_type = 'user_message'").Scan(&userMessage); err != nil {
		t.Fatalf("read user message: %v", err)
	}
	if !strings.Contains(userMessage, "Debian ARM64") {
		t.Fatalf("user message = %q", userMessage)
	}
	if err := db.QueryRowContext(ctx, "SELECT content FROM interaction_events WHERE event_type = 'assistant_message'").Scan(&assistantMessage); err != nil {
		t.Fatalf("read assistant message: %v", err)
	}
	if assistantMessage != "Confirmed: Debian ARM64." {
		t.Fatalf("assistant message = %q", assistantMessage)
	}
}

func TestRecordRuntimeEventEncryptsSensitiveTurnContent(t *testing.T) {
	recorder, _, _, path := newTestRecorder(t)
	db := openReadDB(t, path)
	event := RuntimeEvent{
		ID: "sensitive-start", Kind: "agent.turn.start", Time: time.Now().UTC(), Scope: testScope(),
		Payload: json.RawMessage("{\"UserMessage\":\"Contact pessoa@example.com about the report\",\"MediaCount\":0}"),
	}
	if err := recorder.RecordRuntimeEvent(context.Background(), event); err != nil {
		t.Fatalf("RecordRuntimeEvent() error = %v", err)
	}

	var content sql.NullString
	var sealed []byte
	var keyID string
	if err := db.QueryRowContext(context.Background(),
		"SELECT content, sealed_payload, encryption_key_id FROM interaction_events WHERE id = 'evt_sensitive-start'",
	).Scan(&content, &sealed, &keyID); err != nil {
		t.Fatalf("read sensitive event: %v", err)
	}
	if content.Valid || len(sealed) == 0 || keyID != "test-v1" {
		t.Fatalf("sensitive event plaintext_valid=%v sealed=%d key=%q", content.Valid, len(sealed), keyID)
	}
}

func TestRecordAfterToolEncryptsSensitiveArgumentsAndResultIdempotently(t *testing.T) {
	recorder, _, keyring, path := newTestRecorder(t)
	db := openReadDB(t, path)
	ctx := context.Background()
	payload := afterToolPayload{
		Meta: hookMeta{
			AgentID: "main", TurnID: "turn-tool-1",
			SessionKey: "telegram:bot:direct:987654", Iteration: 2,
			TracePath: "main/turn-1/tool-call-1",
		},
		Context: &hookContext{Inbound: &hookInbound{
			Channel: "telegram", Account: "bot", ChatID: "987654",
		}},
		Tool: "gmail_send",
		Arguments: map[string]any{
			"to": "pessoa@example.com",
			"api_key": "private-token-123456789",
		},
		Result: &hookToolResult{
			ForLLM: "Message sent to pessoa@example.com",
			ForUser: "Message sent",
		},
		Duration: 250 * time.Millisecond,
	}

	if err := recorder.RecordAfterTool(ctx, payload); err != nil {
		t.Fatalf("RecordAfterTool() first call error = %v", err)
	}
	if err := recorder.RecordAfterTool(ctx, payload); err != nil {
		t.Fatalf("RecordAfterTool() duplicate call error = %v", err)
	}

	var count int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM tool_runs WHERE tool_name = 'gmail_send'",
	).Scan(&count); err != nil {
		t.Fatalf("count tool runs: %v", err)
	}
	if count != 1 {
		t.Fatalf("tool run count = %d, want 1", count)
	}

	var runID string
	var arguments, result sql.NullString
	var sealed []byte
	var keyID string
	if err := db.QueryRowContext(ctx,
		"SELECT id, arguments_json, result_text, sealed_payload, encryption_key_id FROM tool_runs WHERE tool_name = 'gmail_send'",
	).Scan(&runID, &arguments, &result, &sealed, &keyID); err != nil {
		t.Fatalf("read sensitive tool run: %v", err)
	}
	if arguments.Valid || result.Valid || len(sealed) == 0 || keyID != "test-v1" {
		t.Fatalf("sensitive tool plaintext args=%v result=%v sealed=%d key=%q", arguments.Valid, result.Valid, len(sealed), keyID)
	}
	aad, err := security.AssociatedData("tool_runs", runID)
	if err != nil {
		t.Fatalf("AssociatedData() error = %v", err)
	}
	plaintext, err := keyring.Decrypt(keyID, sealed, aad)
	if err != nil {
		t.Fatalf("Decrypt() sensitive tool run error = %v", err)
	}
	if !strings.Contains(string(plaintext), "pessoa@example.com") {
		t.Fatal("decrypted tool run does not contain the original e-mail")
	}
	if strings.Contains(string(plaintext), "private-token-123456789") {
		t.Fatal("decrypted tool run unexpectedly contains the redacted API key")
	}

	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM tool_runs_fts WHERE tool_runs_fts MATCH 'pessoa'",
	).Scan(&count); err != nil {
		t.Fatalf("query sensitive tool FTS: %v", err)
	}
	if count != 0 {
		t.Fatalf("sensitive tool FTS matches = %d, want 0", count)
	}
}

func TestRecordAfterToolKeepsAsyncRunOpen(t *testing.T) {
	recorder, _, _, path := newTestRecorder(t)
	db := openReadDB(t, path)
	payload := afterToolPayload{
		Meta: hookMeta{TurnID: "turn-async", SessionKey: "session-async", Iteration: 1},
		Context: &hookContext{Inbound: &hookInbound{
			Channel: "telegram", Account: "bot", ChatID: "123",
		}},
		Tool: "background_job",
		Arguments: map[string]any{"job": "index"},
		Result: &hookToolResult{ForLLM: "Job queued", Async: true},
		Duration: 15 * time.Millisecond,
	}
	if err := recorder.RecordAfterTool(context.Background(), payload); err != nil {
		t.Fatalf("RecordAfterTool() error = %v", err)
	}

	var status string
	var finishedAt sql.NullString
	if err := db.QueryRowContext(context.Background(),
		"SELECT status, finished_at FROM tool_runs WHERE tool_name = 'background_job'",
	).Scan(&status, &finishedAt); err != nil {
		t.Fatalf("read asynchronous tool run: %v", err)
	}
	if status != "running" || finishedAt.Valid {
		t.Fatalf("async run status=%q finished_at=%v, want running and NULL", status, finishedAt.Valid)
	}
}

func TestServeProcessHookRespondsToPicoClawCalls(t *testing.T) {
	recorder, _, _, path := newTestRecorder(t)
	db := openReadDB(t, path)
	input := strings.Join([]string{
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"hook.hello\",\"params\":{\"name\":\"pico-personal\",\"version\":1,\"modes\":[\"observe\",\"tool\"]}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"hook.runtime_event\",\"params\":{\"id\":\"hook-start\",\"kind\":\"agent.turn.start\",\"time\":\"2027-01-01T10:00:00Z\",\"scope\":{\"session_key\":\"session-hook\",\"channel\":\"telegram\",\"chat_id\":\"345\",\"turn_id\":\"turn-hook\"},\"payload\":{\"UserMessage\":\"hello\",\"MediaCount\":0}}}",
		"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"hook.before_tool\",\"params\":{\"tool\":\"gcal\",\"arguments\":{}}}",
		"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"hook.after_tool\",\"params\":{\"Meta\":{\"SessionKey\":\"session-hook\",\"TurnID\":\"turn-hook\",\"Iteration\":1},\"Context\":{\"Inbound\":{\"Channel\":\"telegram\",\"ChatID\":\"345\"}},\"Tool\":\"gcal\",\"Arguments\":{\"query\":\"tomorrow\"},\"Result\":{\"for_llm\":\"No events found\",\"for_user\":\"No events found\",\"is_error\":false,\"async\":false},\"Duration\":1000000}}",
	}, "\n") + "\n"

	var output bytes.Buffer
	var diagnostics bytes.Buffer
	if err := ServeProcessHook(context.Background(), recorder, strings.NewReader(input), &output, &diagnostics); err != nil {
		t.Fatalf("ServeProcessHook() error = %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSON-RPC response count = %d, want 3; output=%q", len(lines), output.String())
	}
	for i, line := range lines {
		var response struct {
			ID     uint64
			Result struct {
				Action string
			}
		}
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("decode response %d: %v", i, err)
		}
		if response.ID != uint64(i+1) {
			t.Fatalf("response %d ID = %d, want %d", i, response.ID, i+1)
		}
		if i > 0 && response.Result.Action != "continue" {
			t.Fatalf("response %d action = %q, want continue", i, response.Result.Action)
		}
	}
	var events int
	if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM interaction_events").Scan(&events); err != nil {
		t.Fatalf("count captured events: %v", err)
	}
	if events != 2 {
		t.Fatalf("captured interaction events = %d, want turn-start and tool-result", events)
	}
}

func TestRecordRuntimeEventRejectsAccountOnlyIdentity(t *testing.T) {
	recorder, _, _, _ := newTestRecorder(t)
	event := RuntimeEvent{
		ID: "account-only", Kind: "agent.turn.start", Time: time.Now().UTC(),
		Scope: EventScope{Channel: "telegram", Account: "bot"},
		Payload: json.RawMessage("{\"UserMessage\":\"hello\",\"MediaCount\":0}"),
	}
	if err := recorder.RecordRuntimeEvent(context.Background(), event); err == nil {
		t.Fatal("capture accepted an account-only identity without a session key or chat ID")
	}
}

func policyTestPayload(tool string, args map[string]any) beforeToolPayload {
	return beforeToolPayload{
		Meta: hookMeta{
			AgentID: "main", TurnID: "turn-policy-test",
			SessionKey: "telegram:bot:direct:policy-chat", Iteration: 1,
		},
		Context: &hookContext{Inbound: &hookInbound{
			Channel: "telegram", Account: "bot", ChatID: "987654",
		}},
		Tool: tool, Arguments: args,
	}
}

func TestEvaluateBeforeToolUsesConservativeActionAndClassification(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	tests := []struct {
		name       string
		payload    beforeToolPayload
		wantAction string
	}{
		{
			name: "known read tool",
			payload: policyTestPayload("read_note", map[string]any{"note_id": "note-1"}),
			wantAction: "continue",
		},
		{
			name: "known search tool",
			payload: policyTestPayload("search_content", map[string]any{"query": "project notes"}),
			wantAction: "continue",
		},
		{
			name: "mixed calendar read verb",
			payload: policyTestPayload("gcal", map[string]any{"action": "search_events", "query": "tomorrow"}),
			wantAction: "continue",
		},
		{
			name: "mixed calendar write verb",
			payload: policyTestPayload("gcal", map[string]any{"action": "delete_event", "event_id": "evt-1"}),
			wantAction: "deny_tool",
		},
		{
			name: "unknown tool defaults to write",
			payload: policyTestPayload("new_unreviewed_tool", map[string]any{"query": "normal"}),
			wantAction: "deny_tool",
		},
		{
			name: "write tool requires approval",
			payload: policyTestPayload("save_note", map[string]any{"content": "ordinary note"}),
			wantAction: "deny_tool",
		},
		{
			name: "sensitive personal identifier requires approval",
			payload: policyTestPayload("read_note", map[string]any{"query": "pessoa@example.com"}),
			wantAction: "deny_tool",
		},
		{
			name: "credential material is denied",
			payload: policyTestPayload("read_note", map[string]any{"api_key": "sk-abcdefghijklmnopqrstuvwxyz123456"}),
			wantAction: "deny_tool",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := recorder.EvaluateBeforeTool(context.Background(), engine, test.payload)
			if err != nil {
				t.Fatalf("EvaluateBeforeTool() error = %v", err)
			}
			if result.Action != test.wantAction {
				t.Fatalf("action = %q, want %q (reason: %s)", result.Action, test.wantAction, result.Reason)
			}
		})
	}

	audit, err := db.ListAuditEntries(context.Background(), 100)
	if err != nil {
		t.Fatalf("ListAuditEntries() error = %v", err)
	}
	if len(audit) != len(tests) {
		t.Fatalf("audit entries = %d, want %d", len(audit), len(tests))
	}
	for _, entry := range audit {
		if strings.Contains(entry.DetailsJSON, "pessoa@example.com") ||
			strings.Contains(entry.DetailsJSON, "sk-abcdefghijklmnopqrstuvwxyz123456") {
			t.Fatalf("audit metadata leaked tool input: %+v", entry)
		}
	}
}

func TestServeProcessHookEnforcesPolicyBeforeToolExecution(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"hook.hello","params":{"name":"pico-personal","version":1,"modes":["observe","tool"]}}`,
		`{"jsonrpc":"2.0","id":2,"method":"hook.before_tool","params":{"Meta":{"AgentID":"main","TurnID":"turn-policy","SessionKey":"session-policy"},"Context":{"Inbound":{"Channel":"telegram","Account":"bot","ChatID":"456"}},"Tool":"read_note","Arguments":{"note_id":"note-1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"hook.before_tool","params":{"Meta":{"AgentID":"main","TurnID":"turn-policy","SessionKey":"session-policy"},"Context":{"Inbound":{"Channel":"telegram","Account":"bot","ChatID":"456"}},"Tool":"save_note","Arguments":{"content":"new note"}}}`,
	}, "\n") + "\n"

	var output bytes.Buffer
	var diagnostics bytes.Buffer
	if err := ServeProcessHookWithPolicy(
		context.Background(), recorder, engine,
		strings.NewReader(input), &output, &diagnostics,
	); err != nil {
		t.Fatalf("ServeProcessHookWithPolicy() error = %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSON-RPC response count = %d, want 3; output=%q", len(lines), output.String())
	}
	want := []string{"", "continue", "deny_tool"}
	for i, line := range lines {
		var response struct {
			ID uint64 `json:"id"`
			Result struct {
				Action string `json:"action"`
				Reason string `json:"reason"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("decode response %d: %v", i, err)
		}
		if response.ID != uint64(i+1) {
			t.Fatalf("response %d ID = %d, want %d", i, response.ID, i+1)
		}
		if response.Result.Action != want[i] {
			t.Fatalf("response %d action = %q, want %q", i, response.Result.Action, want[i])
		}
		if i == 2 && !strings.Contains(response.Result.Reason, "owner approval") {
			t.Fatalf("blocked write reason = %q, want owner approval requirement", response.Result.Reason)
		}
	}
}

func TestEvaluateBeforeToolFailsClosedWithoutConversationIdentity(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	payload := beforeToolPayload{
		Meta: hookMeta{TurnID: "turn-no-chat"},
		Tool: "read_note",
		Arguments: map[string]any{"note_id": "note-1"},
	}
	result, err := recorder.EvaluateBeforeTool(context.Background(), engine, payload)
	if err == nil {
		t.Fatal("EvaluateBeforeTool() accepted a request with no session or chat identity")
	}
	if result.Action != "" {
		t.Fatalf("result = %+v, want no allow decision on identity error", result)
	}
}

func TestServeProcessHookWithPolicyBlocksWriteAndAllowsRead(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"hook.hello","params":{"name":"pico-personal","version":1,"modes":["observe","tool"]}}`,
		`{"jsonrpc":"2.0","id":2,"method":"hook.before_tool","params":{"Meta":{"AgentID":"main","TurnID":"turn-policy","SessionKey":"session-policy"},"Context":{"Inbound":{"Channel":"telegram","Account":"bot","ChatID":"456"}},"Tool":"read_note","Arguments":{"note_id":"note-1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"hook.before_tool","params":{"Meta":{"AgentID":"main","TurnID":"turn-policy","SessionKey":"session-policy"},"Context":{"Inbound":{"Channel":"telegram","Account":"bot","ChatID":"456"}},"Tool":"save_note","Arguments":{"content":"new note"}}}`,
	}, "\n") + "\n"

	var output bytes.Buffer
	var diagnostics bytes.Buffer
	if err := ServeProcessHookWithPolicy(
		context.Background(), recorder, engine,
		strings.NewReader(input), &output, &diagnostics,
	); err != nil {
		t.Fatalf("ServeProcessHookWithPolicy() error = %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSON-RPC response count = %d, want 3; output=%q", len(lines), output.String())
	}
	expected := []string{"", "continue", "deny_tool"}
	for i, line := range lines {
		var response struct {
			ID uint64 `json:"id"`
			Result struct {
				Action string `json:"action"`
				Reason string `json:"reason"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("decode response %d: %v", i, err)
		}
		if response.ID != uint64(i+1) {
			t.Fatalf("response %d ID = %d, want %d", i, response.ID, i+1)
		}
		if response.Result.Action != expected[i] {
			t.Fatalf("response %d action = %q, want %q", i, response.Result.Action, expected[i])
		}
		if i == 2 && !strings.Contains(response.Result.Reason, "owner approval") {
			t.Fatalf("blocked write reason = %q, want owner approval explanation", response.Result.Reason)
		}
	}

	audit, err := db.ListAuditEntries(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListAuditEntries() error = %v", err)
	}
	if len(audit) != 2 {
		t.Fatalf("audit entries = %d, want 2 tool decisions", len(audit))
	}
}

func TestEvaluateAfterToolControlsSensitiveModelDisclosure(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	base := afterToolPayload{
		Meta: hookMeta{TurnID: "turn-disclosure", SessionKey: "session-disclosure"},
		Context: &hookContext{Inbound: &hookInbound{
			Channel: "telegram", Account: "bot", ChatID: "456",
		}},
		Tool: "read_note",
		Arguments: map[string]any{"note_id": "note-1"},
	}

	tests := []struct {
		name       string
		tool       string
		arguments  map[string]any
		result     *hookToolResult
		wantAction string
	}{
		{
			name: "normal result may reach model",
			result: &hookToolResult{ForLLM: "The note title is Project Plan"},
			wantAction: "continue",
		},
		{
			name: "email result requires approval",
			result: &hookToolResult{ForLLM: "Contact pessoa@example.com about the invoice"},
			wantAction: "modify",
		},
		{
			name: "credential result is withheld",
			result: &hookToolResult{ForLLM: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"},
			wantAction: "modify",
		},
		{
			name: "media result requires approval",
			result: &hookToolResult{ForLLM: "Image generated", Media: []string{"media://private-image"}},
			wantAction: "modify",
		},
		{
			name: "calendar output requires approval by tool category",
			tool: "gcal",
			arguments: map[string]any{"action": "search_events"},
			result: &hookToolResult{ForLLM: "Found two upcoming events"},
			wantAction: "modify",
		},
		{
			name: "newsletter output requires approval by tool category",
			tool: "read_newsletters",
			arguments: map[string]any{"query": "unread"},
			result: &hookToolResult{ForLLM: "Found three newsletters"},
			wantAction: "modify",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := base
			if test.tool != "" {
				payload.Tool = test.tool
			}
			if test.arguments != nil {
				payload.Arguments = test.arguments
			}
			payload.Result = test.result
			decision, err := recorder.EvaluateAfterTool(context.Background(), engine, payload)
			if err != nil {
				t.Fatalf("EvaluateAfterTool() error = %v", err)
			}
			if decision.Action != test.wantAction {
				t.Fatalf("action = %q, want %q (reason: %s)", decision.Action, test.wantAction, decision.Reason)
			}
		})
	}
}

func TestServeProcessHookWithPolicyWithholdsSensitiveToolOutput(t *testing.T) {
	recorder, db, _, path := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"hook.hello","params":{"name":"pico-personal","version":1,"modes":["observe","tool"]}}`,
		`{"jsonrpc":"2.0","id":2,"method":"hook.after_tool","params":{"Meta":{"AgentID":"main","TurnID":"turn-private-result","SessionKey":"session-private-result"},"Context":{"Inbound":{"Channel":"telegram","Account":"bot","ChatID":"789"}},"Tool":"read_note","Arguments":{"note_id":"note-2"},"Result":{"for_llm":"Contact pessoa@example.com about this note","for_user":"Contact pessoa@example.com","is_error":false,"async":false},"Duration":1000000}}`,
	}, "\n") + "\n"

	var output bytes.Buffer
	var diagnostics bytes.Buffer
	if err := ServeProcessHookWithPolicy(
		context.Background(), recorder, engine,
		strings.NewReader(input), &output, &diagnostics,
	); err != nil {
		t.Fatalf("ServeProcessHookWithPolicy() error = %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSON-RPC response count = %d, want 2; output=%q", len(lines), output.String())
	}
	var response struct {
		ID uint64 `json:"id"`
		Result struct {
			Action string `json:"action"`
			Reason string `json:"reason"`
			Result struct {
				Result struct {
					ForLLM string   `json:"for_llm"`
					ForUser string  `json:"for_user"`
					Silent bool     `json:"silent"`
					Media []string  `json:"media"`
				} `json:"result"`
			} `json:"result"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &response); err != nil {
		t.Fatalf("decode after_tool response: %v", err)
	}
	if response.ID != 2 || response.Result.Action != "modify" {
		t.Fatalf("after_tool response = %+v, want ID 2 and modify action", response)
	}
	if strings.Contains(response.Result.Result.Result.ForLLM, "pessoa@example.com") {
		t.Fatal("sensitive result was returned to the model")
	}
	if !strings.Contains(response.Result.Result.Result.ForLLM, "withheld") {
		t.Fatalf("model placeholder = %q, want withheld message", response.Result.Result.Result.ForLLM)
	}
	if response.Result.Result.Result.ForUser != "" || !response.Result.Result.Result.Silent ||
		len(response.Result.Result.Result.Media) != 0 {
		t.Fatalf("sensitive output was not fully withheld: %+v", response.Result.Result.Result)
	}

	localDB := openReadDB(t, path)
	var classification string
	var resultText sql.NullString
	var sealed []byte
	if err := localDB.QueryRowContext(context.Background(),
		"SELECT classification, result_text, sealed_payload FROM tool_runs WHERE tool_name = 'read_note'",
	).Scan(&classification, &resultText, &sealed); err != nil {
		t.Fatalf("read stored tool result: %v", err)
	}
	if classification != "sensitive" || resultText.Valid || len(sealed) == 0 {
		t.Fatalf("stored result classification=%q result_text_valid=%v ciphertext=%d",
			classification, resultText.Valid, len(sealed))
	}
	var matches int
	if err := localDB.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM tool_runs_fts WHERE tool_runs_fts MATCH 'pessoa'",
	).Scan(&matches); err != nil {
		t.Fatalf("query tool result FTS: %v", err)
	}
	if matches != 0 {
		t.Fatalf("sensitive tool result FTS matches = %d, want 0", matches)
	}
}
