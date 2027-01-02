package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/notetools"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
)

// AuthorizeTool runs during PicoClaw's approve_tool stage. Unlike before_tool,
// this is the point where a human decision can safely pause the original call.
func (r *Recorder) AuthorizeTool(
	ctx context.Context,
	engine *policy.Engine,
	manager *approval.Manager,
	payload beforeToolPayload,
) (bool, string, error) {
	if r == nil || r.db == nil || r.keyring == nil || engine == nil {
		return false, "tool approval policy is not initialized", errors.New("tool approval policy is not initialized")
	}
	normalizeToolPayload(&payload)
	request, operation, err := r.buildToolPolicyRequest(ctx, payload)
	if err != nil {
		return false, "tool request could not be verified", err
	}
	if name, managed := r.managedTool(payload.Tool); managed {
		// The trusted adapter performs the final decision on the resolved
		// note revision or file manifest. Never skip a hook-specific denial.
		if payload.Context == nil || payload.Context.Inbound == nil {
			return false, "private owner session required", nil
		}
		in := payload.Context.Inbound
		if in.Channel != "telegram" || in.ChatType != "direct" || in.SenderID != r.managedOwner || in.ChatID != r.managedOwner || payload.Meta.ParentTurnID != "" || payload.Meta.TurnID == "" {
			return false, "private owner session required", nil
		}
		if !notetools.IsWrite(name) {
			request.Action = policy.ActionToolExecute
		}
		request.OperationDigest = ""
		d, err := engine.Evaluate(ctx, request)
		if err != nil || d.Effect == policy.EffectDeny || (d.RequiresApproval && (d.PolicyID != "" || !notetools.IsWrite(name))) {
			return false, "managed operation blocked by hook policy", err
		}
		return true, "trusted adapter enforces operation approval", nil
	}
	if manager != nil {
		return manager.Authorize(ctx, request, operation)
	}
	decision, err := engine.Evaluate(ctx, request)
	if err != nil {
		return false, "policy evaluation failed", err
	}
	return decision.Allowed, decision.Reason, nil
}

func (r *Recorder) buildToolPolicyRequest(
	ctx context.Context,
	payload beforeToolPayload,
) (policy.Request, []byte, error) {
	toolName := strings.TrimSpace(payload.Tool)
	if toolName == "" {
		return policy.Request{}, nil, errors.New("tool approval payload has no tool name")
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
	conversationID, err := r.ensureConversation(ctx, channel, account, payload.Meta.SessionKey, chatID, topicID)
	if err != nil {
		return policy.Request{}, nil, fmt.Errorf("resolve tool approval conversation: %w", err)
	}

	argumentsJSON, err := json.Marshal(payload.Arguments)
	if err != nil {
		return policy.Request{}, nil, fmt.Errorf("encode tool approval arguments: %w", err)
	}
	operationAction := classifyToolAction(toolName, payload.Arguments)
	canonical, err := json.Marshal(canonicalToolOperation{
		Tool: toolName, Action: operationAction, Arguments: argumentsJSON,
	})
	if err != nil {
		return policy.Request{}, nil, fmt.Errorf("encode canonical tool operation: %w", err)
	}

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
		if channel == "" {
			channel = "unknown"
		}
		turnRef, err = r.keyring.Token("turn:"+channel, payload.Meta.TurnID)
		if err != nil {
			return policy.Request{}, nil, fmt.Errorf("pseudonymize tool approval turn: %w", err)
		}
	}
	return policy.Request{
		Principal: policy.PrincipalAgent, Action: operationAction,
		ResourceType: "tool", ResourceID: toolName, Classification: classification,
		Destination: "tool_runtime", Purpose: "tool_execution", Tool: toolName,
		OperationDigest: policy.ComputeOperationDigest(canonical),
		ConversationID:  conversationID, TurnID: turnRef,
	}, canonical, nil
}

// normalizeToolPayload accepts both legacy process-hook fields (tool/arguments)
// and the current PicoClaw documentation fields (name/args).
func normalizeToolPayload(payload *beforeToolPayload) {
	if payload == nil {
		return
	}
	if strings.TrimSpace(payload.Tool) == "" {
		payload.Tool = payload.Name
	}
	if payload.Arguments == nil {
		payload.Arguments = payload.Args
	}
}

func normalizeAfterToolPayload(payload *afterToolPayload) {
	if payload == nil {
		return
	}
	if strings.TrimSpace(payload.Tool) == "" {
		payload.Tool = payload.Name
	}
	if payload.Arguments == nil {
		payload.Arguments = payload.Args
	}
}

// ConfigureManagedTools is explicit because only the trusted local binary
// can be delegated approval. Never enable this for arbitrary shell tools.
func (r *Recorder) ConfigureManagedTools(mode, owner string) error {
	if mode != "" && mode != "mcp" && mode != "yaml" {
		return errors.New("unknown managed tool mode")
	}
	if mode != "" && strings.TrimSpace(owner) == "" {
		return errors.New("managed tools require a Telegram owner ID")
	}
	r.managedMode, r.managedOwner = mode, owner
	return nil
}

func (r *Recorder) managedTool(name string) (string, bool) {
	switch r.managedMode {
	case "mcp":
		var ok bool
		name, ok = strings.CutPrefix(name, "mcp_pico_")
		if !ok {
			return "", false
		}
	case "yaml":
	default:
		return "", false
	}
	switch name {
	case "find_file", "search_content", "read_note", "current_datetime":
		return name, true
	}
	return name, notetools.IsWrite(name)
}
