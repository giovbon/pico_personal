package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

const ownerCall = `{"meta":{"AgentID":"main","SessionKey":"private-session","TurnID":"turn-one","Source":"runTurn","Iteration":1},"context":{"inbound":{"channel":"telegram","sender_id":"123456","chat_id":"123456","chat_type":"direct"}},"model":"test-model","tools":[{"name":"sample"}],"options":{"seed":9007199254740993},"messages":[{"role":"system","content":"keep me"},{"role":"user","content":"Qual é meu servidor?","media":["file1"]}]}`

func contextFixture(t testing.TB, budget int) (*Recorder, *policy.Engine) {
	t.Helper()
	r, db, _, _ := newTestRecorder(t)
	e, err := policy.NewEngine(db)
	if err != nil {
		t.Fatal(err)
	}
	if budget != 0 {
		if err := r.EnableMemoryContext("123456", budget, nil); err != nil {
			t.Fatal(err)
		}
	}
	return r, e
}

func addFact(t testing.TB, r *Recorder, id, text string) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.db.CreatePendingMemory(ctx, storage.MemoryInput{ID: id, Content: text, Type: "fact", ValidFrom: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}, r.keyring); err != nil {
		t.Fatal(err)
	}
	if err := r.db.ConfirmMemory(ctx, id); err != nil {
		t.Fatal(err)
	}
}

func enrich(t *testing.T, r *Recorder, e *policy.Engine, payload string) string {
	t.Helper()
	raw, err := r.beforeLLM(context.Background(), e, json.RawMessage(payload))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestContextRequiresExplicitOwnerAndActiveTurn(t *testing.T) {
	r, e := contextFixture(t, 0)
	addFact(t, r, "mem-1", "Servidor Debian")
	if got := enrich(t, r, e, ownerCall); got != "" {
		t.Fatal("enriched by default")
	}
	if r.EnableMemoryContext("", 1024, nil) == nil || r.EnableMemoryContext("123456", 8193, nil) == nil {
		t.Fatal("invalid context settings accepted")
	}
	if err := r.EnableMemoryContext("123456", 1024, nil); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"direct", "group"}, {"telegram", "other"}, {"123456", "333333"}, {`"chat_id":"123456"`, `"chat_id":"333333"`},
		{"private-session", ""}, {"turn-one", ""}, {"runTurn", "askSideQuestion"}, {"test-model", ""},
		{`"Iteration":1`, `"ParentTurnID":"other"`}, {"user", "assistant"}, {"servidor", "servidor password=bad"},
		{"servidor", "servidor me@example.org"}, {"Qual", "[em 2999-01-01] Qual"}, {"Qual", "[em invalid] Qual"},
	} {
		if got := enrich(t, r, e, strings.Replace(ownerCall, change[0], change[1], 1)); got != "" {
			t.Errorf("unexpected disclosure for %v", change)
		}
	}
	if got := enrich(t, r, nil, ownerCall); got != "" {
		t.Error("missing policy engine allowed memory")
	}
	if len(r.memory.turns) != 0 {
		t.Error("ineligible request populated cache")
	}
}

func TestContextCacheRechecksPolicyAndTurn(t *testing.T) {
	r, e := contextFixture(t, 1024)
	addFact(t, r, "raw-id", "Servidor Debian")
	got := enrich(t, r, e, ownerCall)
	if !strings.Contains(got, "Servidor Debian") || strings.Contains(got, "raw-id") {
		t.Fatal(got)
	}
	if enrich(t, r, e, got) != "" {
		t.Fatal("appended context twice")
	}
	addFact(t, r, "new", "Servidor Ubuntu")
	// PicoClaw rebuilds the request from the unmodified user message after tools.
	retry := strings.Replace(ownerCall, `"Iteration":1`, `"Iteration":2`, 1)
	retry = strings.TrimSuffix(retry, "]}") + `,{"role":"assistant","tool_calls":[{"id":"1"}]},{"role":"tool","content":"result","tool_call_id":"1"}]}`
	got = enrich(t, r, e, retry)
	if strings.Count(got, "Servidor Debian") != 1 || strings.Contains(got, "Ubuntu") || !strings.Contains(got, `"tool_call_id":"1"`) {
		t.Fatalf("cache miss or mutated tool: %s", got)
	}
	ctx := context.Background()
	if err := r.db.SaveAccessPolicy(ctx, storage.AccessPolicyRecord{
		ID: "deny-disclosure", Principal: "agent", ResourceType: "memory", ResourceID: policy.ResourceRef("raw-id"),
		Action: "external_model_disclosure", Effect: "deny", ConditionsJSON: `{"destination":"external_model"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if got := enrich(t, r, e, retry); got != "" {
		t.Fatalf("revoked result disclosed: %s", got)
	}
	for _, key := range []string{"turn-one", "private-session", "test-model", "main", "Qual"} {
		changed := strings.Replace(ownerCall, key, key+"2", 1)
		got := enrich(t, r, e, changed)
		if !strings.Contains(got, "Ubuntu") || strings.Contains(got, "Debian") {
			t.Errorf("cache scope %s: %s", key, got)
		}
	}
	audit, n, err := r.db.SearchAuditEntries(ctx, storage.AuditFilter{ResourceType: "memory"})
	if err != nil || n < 6 {
		t.Fatalf("audit entries %d: %v", n, err)
	}
	data, _ := json.Marshal(audit)
	for _, raw := range []string{"private-session", "turn-one", `"123456"`, "Servidor", "Debian", "Ubuntu", "raw-id", "Qual"} {
		if strings.Contains(string(data), raw) {
			t.Errorf("audit includes %q", raw)
		}
	}
}

func TestContextPrivacyAndBudget(t *testing.T) {
	r, e := contextFixture(t, 512)
	for id, text := range map[string]string{
		"a": "Servidor único", "b": "SERVIDOR   ÚNICO", "c": "Servidor " + strings.Repeat("xyz", 200),
		"d": "Servidor password=bad", "e": "Servidor alex@example.org", "f": "Servidor negado", "g": "Servidor restrito",
	} {
		addFact(t, r, id, text)
	}
	for id, action := range map[string]string{"f": "memory_context", "g": "external_model_disclosure"} {
		if err := r.db.SaveAccessPolicy(context.Background(), storage.AccessPolicyRecord{
			ID: id, Principal: "agent", ResourceType: "memory", ResourceID: policy.ResourceRef(id), Action: action, Effect: "approval",
		}); err != nil {
			t.Fatal(err)
		}
	}
	var call llmCall
	if err := json.Unmarshal([]byte(enrich(t, r, e, ownerCall)), &call); err != nil {
		t.Fatal(err)
	}
	_, text := call.latestUser()
	block := strings.TrimPrefix(text, "Qual é meu servidor?")
	if len(block) > 180 || !strings.Contains(strings.ToLower(block), "único") || strings.Count(block, `"fato"`) != 1 {
		t.Fatalf("bad block %q", block)
	}
	r.memory.budget = len(memoryHeader+`{"fato":"Servidor único"}`) - 1
	if got := enrich(t, r, e, ownerCall); got != "" {
		t.Fatalf("exceeded byte budget %s", got)
	}
}

func TestContextHistoricalSelectionAndCorrection(t *testing.T) {
	r, e := contextFixture(t, 1024)
	addFact(t, r, "old", "Servidor Debian")
	if got := enrich(t, r, e, ownerCall); !strings.Contains(got, "Debian") {
		t.Fatal(got)
	}
	_, err := r.db.SupersedeMemory(context.Background(), "old", storage.MemoryInput{ID: "new", Type: "fact", Content: "Servidor Ubuntu", ValidFrom: time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := enrich(t, r, e, ownerCall); got != "" {
		t.Fatal("cached obsolete fact", got)
	}
	for _, tc := range []struct{ prefix, want, exclude string }{
		{"[em 2021-01-01] ", "Debian", "Ubuntu"}, {"[em 2022-01-01T00:00:00Z] ", "Ubuntu", "Debian"}, {"Hoje, ", "Ubuntu", "Debian"},
	} {
		got := enrich(t, r, e, strings.Replace(ownerCall, "Qual", tc.prefix+"Qual", 1))
		if !strings.Contains(got, tc.want) || strings.Contains(got, tc.exclude) {
			t.Fatal(got)
		}
	}
}

func TestContextRPCPreservesFieldsAndFailsClosed(t *testing.T) {
	r, e := contextFixture(t, 1024)
	addFact(t, r, "mem", "Servidor Debian")
	send := func(payload string) string {
		t.Helper()
		var out, logs bytes.Buffer
		stream := fmt.Sprintf("{\"id\":1,\"method\":\"hook.before_llm\",\"params\":%s}\n", payload) +
			"{\"id\":2,\"method\":\"hook.after_llm\",\"params\":{}}\n"
		if err := ServeProcessHookWithPolicy(context.Background(), r, e, strings.NewReader(stream), &out, &logs); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs.String(), "Debian") || strings.Contains(logs.String(), "servidor") {
			t.Fatal("logged private text")
		}
		if !strings.Contains(out.String(), `"id":2,"result":{"action":"continue"}`) {
			t.Fatal("lost after_llm")
		}
		return out.String()
	}
	got := send(ownerCall)
	for _, fragment := range []string{`"action":"modify"`, `"seed":9007199254740993`, `"tools":[{"name":"sample"}]`, `"media":["file1"]`, `"content":"keep me"`, "Servidor Debian"} {
		if !strings.Contains(got, fragment) {
			t.Errorf("lost %s: %s", fragment, got)
		}
	}
	if got := send(strings.Replace(ownerCall, "keep me", strings.Repeat("x", 1<<20), 1)); strings.Contains(got, "modify") {
		t.Fatal("oversized reply")
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if got := send(ownerCall); strings.Contains(got, "modify") || strings.Contains(got, "Debian") {
		t.Fatal("disclosed on storage error", got)
	}
}

func TestContextCacheBound(t *testing.T) {
	m := memoryContext{turns: make(map[[32]byte]turnRanking)}
	now := time.Now()
	for i := 0; i <= maxTurns; i++ {
		m.remember([32]byte{byte(i)}, now.Add(time.Duration(i)*time.Second), nil)
	}
	if _, exists := m.turns[[32]byte{}]; exists || len(m.turns) != maxTurns {
		t.Fatal("oldest turn not evicted")
	}
	m.remember([32]byte{}, now.Add(time.Hour), nil)
	if len(m.turns) != 1 {
		t.Fatal("expired turns kept")
	}
}

func BenchmarkMemoryContext(b *testing.B) {
	for _, reuse := range []bool{false, true} {
		b.Run(fmt.Sprintf("reuse=%v", reuse), func(b *testing.B) {
			r, e := contextFixture(b, 1024)
			for i := 0; i < 100; i++ {
				text := fmt.Sprintf("Livro %d", i)
				if i < 3 {
					text = fmt.Sprintf("Servidor Debian %d", i)
				}
				addFact(b, r, fmt.Sprint(i), text)
			}
			raw := json.RawMessage(ownerCall)
			for b.Loop() {
				if !reuse {
					clear(r.memory.turns)
				}
				got, err := r.beforeLLM(b.Context(), e, raw)
				if err != nil || len(got) == 0 {
					b.Fatalf("missing memory context: %v", err)
				}
			}
		})
	}
}
