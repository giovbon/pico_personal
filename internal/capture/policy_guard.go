package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
)

type beforeToolPayload struct {
	Meta      hookMeta        `json:"meta"`
	Context   *hookContext    `json:"context"`
	Tool      string          `json:"tool"`
	Arguments map[string]any  `json:"arguments"`
	Channel   string          `json:"channel"`
	ChatID    string          `json:"chat_id"`
}

type canonicalToolOperation struct {
	Tool      string          `json:"tool"`
	Action    policy.Action   `json:"action"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolPolicyResult struct {
	Action string
	Reason string
}

// EvaluateBeforeTool applies backend policy before PicoClaw can execute a tool.
// It never modifies the requested tool or its arguments. Unknown tools and
// operations default to tool_write, which needs a one-time owner grant.
func (r *Recorder) EvaluateBeforeTool(
	ctx context.Context,
	engine *policy.Engine,
	payload beforeToolPayload,
) (toolPolicyResult, error) {
	if r == nil || r.db == nil || r.keyring == nil || engine == nil {
		return toolPolicyResult{}, errors.New("tool policy guard is not initialized")
	}

	toolName := strings.TrimSpace(payload.Tool)
	if toolName == "" {
		return toolPolicyResult{}, errors.New("before_tool payload has no tool name")
	}
	channel, account, chatID, topicID := "", "", "", ""
	if payload.Context != nil && payload.Context.Inbound != nil {
		channel = payload.Context.Inbound.Channel
		account = payload.Context.Inbound.Account
		chatID = payload.Context.Inbound.ChatID
		topicID = payload.Context.Inbound.TopicID
	}
	if channel == "" {
		channel = payload.Channel
	}
	if chatID == "" {
		chatID = payload.ChatID
	}

	conversationID, err := r.ensureConversation(
		ctx, channel, account, payload.Meta.SessionKey, chatID, topicID,
	)
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("resolve tool conversation: %w", err)
	}

	argumentsJSON, err := json.Marshal(payload.Arguments)
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("encode tool arguments for policy: %w", err)
	}
	operationAction := classifyToolAction(toolName, payload.Arguments)
	canonical, err := json.Marshal(canonicalToolOperation{
		Tool: toolName, Action: operationAction, Arguments: argumentsJSON,
	})
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("encode canonical tool operation: %w", err)
	}
	digest := policy.ComputeOperationDigest(canonical)

	classification := "normal"
	_, secretFound := security.RedactSecrets(string(argumentsJSON))
	switch {
	case secretFound:
		classification = "secret"
	case security.ContainsSensitiveIdentifier(string(argumentsJSON)):
		classification = "sensitive"
	}

	turnRef := ""
	if payload.Meta.TurnID != "" {
		turnRef, err = r.keyring.Token("turn:"+channel, payload.Meta.TurnID)
		if err != nil {
			return toolPolicyResult{}, fmt.Errorf("pseudonymize turn reference: %w", err)
		}
	}

	decision, err := engine.Evaluate(ctx, policy.Request{
		Principal:       policy.PrincipalAgent,
		Action:          operationAction,
		ResourceType:    "tool",
		ResourceID:      toolName,
		Classification:  classification,
		Destination:     "tool_runtime",
		Purpose:         "tool_execution",
		Tool:            toolName,
		OperationDigest: digest,
		ConversationID:  conversationID,
		TurnID:          turnRef,
	})
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("evaluate tool policy: %w", err)
	}
	if decision.Allowed {
		return toolPolicyResult{Action: "continue", Reason: decision.Reason}, nil
	}
	if decision.Effect == policy.EffectApproval || decision.RequiresApproval {
		return toolPolicyResult{
			Action: "deny_tool",
			Reason: "This operation requires owner approval. No matching one-time approval grant is available.",
		}, nil
	}
	return toolPolicyResult{
		Action: "deny_tool",
		Reason: "This operation was blocked by PicoPersonal policy.",
	}, nil
}

// classifyToolAction is deliberately conservative. The small allowlist contains
// read-oriented tools; mixed and unknown tools default to writes. A mixed tool
// such as gcal is treated as read-only only for an explicitly recognized verb.
func classifyToolAction(tool string, arguments map[string]any) policy.Action {
	name := strings.ToLower(strings.TrimSpace(tool))
	switch name {
	case "read_note", "find_file", "search_content", "read_newsletters",
		"read_webpage", "weather", "youtube", "current_datetime",
		"read_file", "get_file", "list_files", "search_files", "find_file":
		return policy.ActionToolExecute
	case "gcal":
		verb := readOnlyVerb(arguments)
		switch verb {
		case "list", "get", "search", "read", "query", "find",
			"list_events", "get_event", "search_events", "list_calendars",
			"get_calendar", "find_events":
			return policy.ActionToolExecute
		default:
			return policy.ActionToolWrite
		}
	default:
		return policy.ActionToolWrite
	}
}

func readOnlyVerb(arguments map[string]any) string {
	if len(arguments) == 0 {
		return ""
	}
	for _, key := range []string{"action", "operation", "method", "command"} {
		value, ok := arguments[key]
		if !ok {
			continue
		}
		verb, ok := value.(string)
		if ok {
			return strings.ToLower(strings.TrimSpace(verb))
		}
	}
	return ""
}
