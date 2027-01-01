package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
)

// AuthorizeAfterTool controls disclosure of a completed tool result to the
// model. Sensitive text can be approved through Telegram; secrets and media
// without a verifiable preview remain withheld.
func (r *Recorder) AuthorizeAfterTool(
	ctx context.Context,
	engine *policy.Engine,
	manager *approval.Manager,
	payload afterToolPayload,
) (bool, string, error) {
	if manager == nil {
		decision, err := r.EvaluateAfterTool(ctx, engine, payload)
		if err != nil {
			return false, "tool-result disclosure policy failed", err
		}
		return decision.Action == "continue", decision.Reason, nil
	}
	if r == nil || r.db == nil || r.keyring == nil || engine == nil {
		return false, "tool disclosure approval is not initialized", errors.New("tool disclosure approval is not initialized")
	}
	normalizeAfterToolPayload(&payload)
	toolName := strings.TrimSpace(payload.Tool)
	if toolName == "" || payload.Result == nil {
		return false, "tool output could not be verified; disclosure blocked", errors.New("after_tool payload is incomplete")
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
		return false, "tool-result conversation could not be verified", fmt.Errorf("resolve tool-result conversation: %w", err)
	}

	argumentsJSON, err := json.Marshal(payload.Arguments)
	if err != nil {
		return false, "tool-result arguments could not be verified", fmt.Errorf("encode tool-result arguments: %w", err)
	}
	classification := "normal"
	argsRedactedText, argsHaveSecret := security.RedactSecrets(string(argumentsJSON))
	resultText := payload.Result.ForLLM + "\n" + payload.Result.ForUser
	_, resultHasSecret := security.RedactSecrets(resultText)
	switch {
	case argsHaveSecret || resultHasSecret:
		classification = "secret"
	case isSensitiveOutputTool(toolName) ||
		security.ContainsSensitiveIdentifier(argsRedactedText) ||
		security.ContainsSensitiveIdentifier(resultText) ||
		len(payload.Result.Media) > 0 || len(payload.Result.ArtifactTags) > 0:
		classification = "sensitive"
	}

	// A text-only Telegram prompt cannot let the owner inspect the actual
	// binary media. Do not offer an approval button for unseen media/artifacts.
	if len(payload.Result.Media) > 0 || len(payload.Result.ArtifactTags) > 0 {
		return false, "media or artifact output remains withheld because Telegram cannot show its complete content", nil
	}
	if classification == "secret" {
		return false, "secret-bearing tool output is never eligible for disclosure approval", nil
	}

	disclosurePreview := struct {
		ToolArguments  json.RawMessage `json:"tool_arguments"`
		ForLLM         string          `json:"for_llm"`
		ForUser        string          `json:"for_user"`
		ResponseHandled bool           `json:"response_handled"`
	}{
		ToolArguments: argumentsJSON,
		ForLLM: payload.Result.ForLLM,
		ForUser: payload.Result.ForUser,
		ResponseHandled: payload.Result.ResponseHandled,
	}
	previewArguments, err := json.Marshal(disclosurePreview)
	if err != nil {
		return false, "tool-result disclosure could not be serialized", fmt.Errorf("encode disclosure preview: %w", err)
	}
	canonical, err := json.Marshal(canonicalToolOperation{
		Tool: toolName, Action: policy.ActionExternalModelDisclosure,
		Arguments: previewArguments,
	})
	if err != nil {
		return false, "tool-result disclosure could not be serialized", fmt.Errorf("encode canonical disclosure: %w", err)
	}

	turnRef := ""
	if payload.Meta.TurnID != "" {
		domain := "turn:" + channel
		if channel == "" {
			domain = "turn:unknown"
		}
		turnRef, err = r.keyring.Token(domain, payload.Meta.TurnID)
		if err != nil {
			return false, "tool-result turn could not be verified", fmt.Errorf("pseudonymize tool-result turn: %w", err)
		}
	}
	request := policy.Request{
		Principal: policy.PrincipalAgent,
		Action: policy.ActionExternalModelDisclosure,
		ResourceType: "tool_result",
		ResourceID: toolName,
		Classification: classification,
		Destination: "external_model",
		Purpose: "tool_result_context",
		Tool: toolName,
		OperationDigest: policy.ComputeOperationDigest(canonical),
		ConversationID: conversationID,
		TurnID: turnRef,
	}
	return manager.Authorize(ctx, request, canonical)
}
