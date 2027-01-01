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
	Name      string          `json:"name"`
	Arguments map[string]any  `json:"arguments"`
	Args      map[string]any  `json:"args"`
	Channel   string          `json:"channel"`
	ChatID    string          `json:"chat_id"`
}

type canonicalToolOperation struct {
	Tool      string          `json:"tool"`
	Action    policy.Action   `json:"action"`
	Arguments json.RawMessage `json:"arguments"`
}

type canonicalToolDisclosure struct {
	Tool            string          `json:"tool"`
	Arguments       json.RawMessage `json:"arguments"`
	ForLLM          string          `json:"for_llm"`
	ForUser         string          `json:"for_user"`
	Media           []string        `json:"media,omitempty"`
	ArtifactTags    []string        `json:"artifact_tags,omitempty"`
	ResponseHandled bool            `json:"response_handled"`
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
		"read_file", "get_file", "list_files", "search_files":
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

func isSensitiveOutputTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "gcal", "read_newsletters", "gmail_read", "gmail_search",
		"read_email", "read_mail", "list_emails", "get_email",
		"calendar_read", "calendar_search":
		return true
	default:
		return false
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


// EvaluateAfterTool checks whether the tool result may be returned to the
// model. The caller must capture the original result first, then replace it
// with a withheld placeholder when this function returns modify.
func (r *Recorder) EvaluateAfterTool(
	ctx context.Context,
	engine *policy.Engine,
	payload afterToolPayload,
) (toolPolicyResult, error) {
	if r == nil || r.db == nil || r.keyring == nil || engine == nil {
		return toolPolicyResult{}, errors.New("tool disclosure guard is not initialized")
	}
	toolName := strings.TrimSpace(payload.Tool)
	if toolName == "" {
		return toolPolicyResult{}, errors.New("after_tool payload has no tool name")
	}

	channel, account, chatID, topicID := "", "", "", ""
	if payload.Context != nil && payload.Context.Inbound != nil {
		channel = payload.Context.Inbound.Channel
		account = payload.Context.Inbound.Account
		chatID = payload.Context.Inbound.ChatID
		topicID = payload.Context.Inbound.TopicID
	}
	conversationID, err := r.ensureConversation(
		ctx, channel, account, payload.Meta.SessionKey, chatID, topicID,
	)
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("resolve tool-result conversation: %w", err)
	}

	argumentsJSON, err := json.Marshal(payload.Arguments)
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("encode tool-result arguments: %w", err)
	}
	disclosure := canonicalToolDisclosure{Tool: toolName, Arguments: argumentsJSON}
	classification := "normal"
	if payload.Result != nil {
		disclosure.ForLLM = payload.Result.ForLLM
		disclosure.ForUser = payload.Result.ForUser
		disclosure.Media = append([]string(nil), payload.Result.Media...)
		disclosure.ArtifactTags = append([]string(nil), payload.Result.ArtifactTags...)
		disclosure.ResponseHandled = payload.Result.ResponseHandled
	}

	argsRedactedText, argsHaveSecret := security.RedactSecrets(string(argumentsJSON))
	resultText := disclosure.ForLLM + "\n" + disclosure.ForUser
	_, resultHasSecret := security.RedactSecrets(resultText)
	switch {
	case argsHaveSecret || resultHasSecret:
		classification = "secret"
	case isSensitiveOutputTool(toolName) ||
		security.ContainsSensitiveIdentifier(argsRedactedText) ||
		security.ContainsSensitiveIdentifier(resultText) ||
		len(disclosure.Media) > 0 || len(disclosure.ArtifactTags) > 0:
		classification = "sensitive"
	}

	canonical, err := json.Marshal(disclosure)
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("encode tool-result disclosure digest: %w", err)
	}
	digest := policy.ComputeOperationDigest(canonical)
	turnRef := ""
	if payload.Meta.TurnID != "" {
		turnRef, err = r.keyring.Token("turn:"+channel, payload.Meta.TurnID)
		if err != nil {
			return toolPolicyResult{}, fmt.Errorf("pseudonymize tool-result turn: %w", err)
		}
	}

	decision, err := engine.Evaluate(ctx, policy.Request{
		Principal:       policy.PrincipalAgent,
		Action:          policy.ActionExternalModelDisclosure,
		ResourceType:    "tool_result",
		ResourceID:      toolName,
		Classification:  classification,
		Destination:     "external_model",
		Purpose:         "tool_result_context",
		Tool:            toolName,
		OperationDigest: digest,
		ConversationID:  conversationID,
		TurnID:          turnRef,
	})
	if err != nil {
		return toolPolicyResult{}, fmt.Errorf("evaluate tool-result disclosure: %w", err)
	}
	if decision.Allowed {
		return toolPolicyResult{Action: "continue", Reason: decision.Reason}, nil
	}
	if decision.Effect == policy.EffectApproval || decision.RequiresApproval {
		return toolPolicyResult{
			Action: "modify",
			Reason: "Sensitive tool output was withheld because owner approval is required.",
		}, nil
	}
	return toolPolicyResult{
		Action: "modify",
		Reason: "Tool output was withheld by PicoPersonal policy.",
	}, nil
}
