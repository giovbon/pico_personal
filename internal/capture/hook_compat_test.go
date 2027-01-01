package capture

import (
	"encoding/json"
	"testing"
)

func TestHookMetaAcceptsLegacyAndSnakeCaseFields(t *testing.T) {
	tests := []struct {
		name string
		input string
	}{
		{
			name: "legacy exported field names",
			input: `{"AgentID":"main","TurnID":"turn-legacy","SessionKey":"session-legacy","Iteration":2,"TracePath":"legacy/path"}`,
		},
		{
			name: "current snake case field names",
			input: `{"agent_id":"main","turn_id":"turn-current","session_key":"session-current","iteration":3,"trace_path":"current/path"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got hookMeta
			if err := json.Unmarshal([]byte(test.input), &got); err != nil {
				t.Fatalf("json.Unmarshal() error = %v", err)
			}
			if got.AgentID != "main" || got.SessionKey == "" ||
				got.TurnID == "" || got.Iteration == 0 || got.TracePath == "" {
				t.Fatalf("decoded metadata = %+v", got)
			}
		})
	}
}

func TestAfterToolPayloadAcceptsCurrentAliases(t *testing.T) {
	var got afterToolPayload
	input := `{
		"meta":{"turn_id":"turn-current","session_key":"session-current"},
		"context":{"inbound":{"channel":"telegram","chat_id":"123","chat_type":"private"}},
		"name":"save_note",
		"args":{"title":"test"},
		"result":{"for_llm":"ok","for_user":"done","is_error":false,"async":false}
	}`
	if err := json.Unmarshal([]byte(input), &got); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	normalizeAfterToolPayload(&got)
	if got.Tool != "save_note" || got.Arguments["title"] != "test" ||
		got.Meta.SessionKey != "session-current" || got.Context.Inbound.ChatID != "123" {
		t.Fatalf("normalized after_tool payload = %+v", got)
	}
}

func TestBeforeToolPayloadAcceptsCurrentAliases(t *testing.T) {
	var got beforeToolPayload
	input := `{
		"meta":{"turn_id":"turn-current","session_key":"session-current"},
		"context":{"inbound":{"channel":"telegram","chat_id":"123","chat_type":"private"}},
		"name":"save_note",
		"args":{"title":"test"}
	}`
	if err := json.Unmarshal([]byte(input), &got); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	normalizeToolPayload(&got)
	if got.Tool != "save_note" || got.Arguments["title"] != "test" ||
		got.Meta.SessionKey != "session-current" || got.Context.Inbound.ChatID != "123" {
		t.Fatalf("normalized before_tool payload = %+v", got)
	}
}
