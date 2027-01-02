package capture

import (
	"context"
	"strconv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

// Recorder persists a normalized subset of PicoClaw events. Raw platform IDs
// are used only in memory and are converted to keyed pseudonyms before storage.
type Recorder struct {
	managedMode, managedOwner string
	memory  *memoryContext
	db      *storage.DB
	keyring *security.Keyring
}

func NewRecorder(db *storage.DB, keyring *security.Keyring) (*Recorder, error) {
	if db == nil || keyring == nil {
		return nil, errors.New("capture requires an open database and encryption keyring")
	}
	return &Recorder{db: db, keyring: keyring}, nil
}

type RuntimeEvent struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Time    time.Time       `json:"time"`
	Scope   EventScope      `json:"scope"`
	Payload json.RawMessage `json:"payload"`
}

type EventScope struct {
	SessionKey string `json:"session_key"`
	Channel    string `json:"channel"`
	Account    string `json:"account"`
	ChatID     string `json:"chat_id"`
	TopicID    string `json:"topic_id"`
	AgentID    string `json:"agent_id"`
	TurnID     string `json:"turn_id"`
}

type turnStartPayload struct {
	UserMessage string
	MediaCount  int
}

type turnEndPayload struct {
	Status          string
	Iterations      int
	Duration        time.Duration
	FinalContent    string
	FinalContentLen int
	UserMessage     string
}

type toolStartPayload struct {
	Tool      string
	Arguments map[string]any
}

type toolSkippedPayload struct {
	Tool   string
	Reason string
}

type hookMeta struct {
	AgentID      string
	TurnID       string
	ParentTurnID string
	SessionKey   string
	Iteration    int
	TracePath    string
	Source       string
}

type hookInbound struct {
	SenderID string `json:"sender_id"`
	Channel  string `json:"channel"`
	Account  string `json:"account"`
	ChatID   string `json:"chat_id"`
	TopicID  string `json:"topic_id"`
	ChatType string `json:"chat_type"`
}

type hookContext struct {
	Inbound *hookInbound `json:"inbound"`
}

type hookToolResult struct {
	ForLLM  string `json:"for_llm"`
	ForUser string `json:"for_user"`
	IsError bool   `json:"is_error"`
	Async   bool   `json:"async"`
	Silent          bool     `json:"silent"`
	Media           []string `json:"media,omitempty"`
	ArtifactTags    []string `json:"artifact_tags,omitempty"`
	ResponseHandled bool     `json:"response_handled,omitempty"`
}

type afterToolPayload struct {
	Meta      hookMeta         `json:"meta"`
	Context   *hookContext     `json:"context"`
	Tool      string           `json:"tool"`
	Name      string           `json:"name"`
	Arguments map[string]any   `json:"arguments"`
	Args      map[string]any   `json:"args"`
	Result    *hookToolResult  `json:"result"`
	Duration  time.Duration    `json:"duration"`
}

// RecordRuntimeEvent handles lifecycle events. It deliberately ignores LLM
// iteration events so the history contains one user message and one final
// assistant response per turn, rather than duplicated prompt snapshots.
func (r *Recorder) RecordRuntimeEvent(ctx context.Context, event RuntimeEvent) error {
	switch event.Kind {
	case "agent.turn.start":
		var payload turnStartPayload
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return fmt.Errorf("decode turn-start payload: %w", err)
		}
		content := payload.UserMessage
		if strings.TrimSpace(content) == "" && payload.MediaCount > 0 {
			content = fmt.Sprintf("[Message with %d attachment(s)]", payload.MediaCount)
		}
		return r.recordInteraction(ctx, event, "user_message", "user", content, map[string]any{
			"media_count": payload.MediaCount,
		}, 0)
	case "agent.turn.end":
		var payload turnEndPayload
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return fmt.Errorf("decode turn-end payload: %w", err)
		}
		content := payload.FinalContent
		if strings.TrimSpace(content) == "" && payload.Status != "" && payload.Status != "completed" {
			content = "[Turn ended: " + payload.Status + "]"
		}
		return r.recordInteraction(ctx, event, "assistant_message", "assistant", content, map[string]any{
			"status": payload.Status, "iterations": payload.Iterations,
			"duration_ms": payload.Duration.Milliseconds(),
		}, 1)
	case "agent.tool.exec_start":
		var payload toolStartPayload
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return fmt.Errorf("decode tool-start payload: %w", err)
		}
		if payload.Tool == "" {
			return nil
		}
		return r.recordInteraction(ctx, event, "tool_call", "tool", "Executing tool: "+payload.Tool, map[string]any{
			"tool": payload.Tool, "argument_count": len(payload.Arguments),
		}, 0)
	case "agent.tool.exec_skipped":
		var payload toolSkippedPayload
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			return fmt.Errorf("decode skipped-tool payload: %w", err)
		}
		return r.recordInteraction(ctx, event, "tool_call", "tool", "Skipped tool: "+payload.Tool, map[string]any{
			"tool": payload.Tool, "reason": payload.Reason,
		}, 0)
	default:
		return nil
	}
}

// RecordAfterTool stores the sanitized arguments and result for one completed
// tool execution. It does not alter the tool result returned to PicoClaw.
func (r *Recorder) RecordAfterTool(ctx context.Context, payload afterToolPayload) error {
	if r == nil || r.db == nil || r.keyring == nil {
		return errors.New("capture recorder is not initialized")
	}
	toolName := strings.TrimSpace(payload.Tool)
	if toolName == "" {
		return errors.New("after_tool payload has no tool name")
	}

	channel, account, chatID, topicID := "", "", "", ""
	if payload.Context != nil && payload.Context.Inbound != nil {
		channel = payload.Context.Inbound.Channel
		account = payload.Context.Inbound.Account
		chatID = payload.Context.Inbound.ChatID
		topicID = payload.Context.Inbound.TopicID
	}
	conversationID, err := r.ensureConversation(ctx, channel, account, payload.Meta.SessionKey, chatID, topicID)
	if err != nil {
		return err
	}

	argsBytes, err := json.Marshal(payload.Arguments)
	if err != nil {
		return fmt.Errorf("encode tool arguments: %w", err)
	}
	safeArgs, argsRedacted := security.RedactSecrets(string(argsBytes))
	resultText := ""
	status := "succeeded"
	if payload.Result != nil {
		resultText = payload.Result.ForLLM
		if payload.Result.ForUser != "" && payload.Result.ForUser != payload.Result.ForLLM {
			if resultText != "" {
				resultText += "\n\n"
			}
			resultText += "[User-facing result]\n" + payload.Result.ForUser
		}
		if len(payload.Result.Media) > 0 {
			resultText += fmt.Sprintf("\n[Tool returned %d media attachment(s)]", len(payload.Result.Media))
		}
		if len(payload.Result.ArtifactTags) > 0 {
			resultText += fmt.Sprintf("\n[Tool returned %d local artifact reference(s)]", len(payload.Result.ArtifactTags))
		}
		if payload.Result.IsError {
			status = "failed"
		} else if payload.Result.Async {
			status = "running"
		}
	}
	sanitizedResult := security.SanitizeText(resultText)
	safeArgsText := safeArgs
	argsSensitive := security.ContainsSensitiveIdentifier(safeArgsText)
	containsMedia := payload.Result != nil &&
		(len(payload.Result.Media) > 0 || len(payload.Result.ArtifactTags) > 0)
	classification := "normal"
	switch {
	case argsRedacted || sanitizedResult.SecretRedacted:
		classification = "secret"
	case sanitizedResult.Sensitive || argsSensitive || containsMedia:
		classification = "sensitive"
	}

	finishedAt := time.Now().UTC()
	startedAt := finishedAt.Add(-payload.Duration)
	if payload.Duration < 0 {
		startedAt = finishedAt
	}
	if payload.Result != nil && payload.Result.Async {
		// An async result is only the acknowledgement that work was queued.
		// Keep the tool run open; completion-update correlation is a later step.
		finishedAt = time.Time{}
	}
	identity := strings.Join([]string{
		conversationID, payload.Meta.SessionKey, payload.Meta.TurnID,
		strconv.Itoa(payload.Meta.Iteration), payload.Meta.TracePath,
		payload.Meta.Source, toolName, string(argsBytes),
	}, "\x00")
	runToken, err := r.keyring.Token("tool-run", identity)
	if err != nil {
		return err
	}
	runID := "run_" + runToken
	eventID := "evt_" + runToken
	eventMetadata := map[string]any{
		"tool": toolName, "status": status, "tool_run_id": runID,
		"duration_ms": payload.Duration.Milliseconds(),
	}
	if _, err := r.db.InsertInteractionEvent(ctx, storage.InteractionInput{
		ID: eventID, ConversationID: conversationID, TurnID: payload.Meta.TurnID,
		IdempotencyKey: "tool-result:" + runToken,
		EventType: "tool_result", Actor: "tool",
		Content: "Tool " + toolName + " " + status,
		Metadata: eventMetadata, CreatedAt: time.Now().UTC(),
	}, r.keyring); err != nil {
		return fmt.Errorf("record tool result event: %w", err)
	}

	var sourceEventID = eventID
	if err := r.db.InsertToolRun(ctx, storage.ToolRunInput{
		ID: runID, ConversationID: conversationID, TurnID: payload.Meta.TurnID,
		SourceEventID: sourceEventID, ToolName: toolName, Status: status,
		ArgumentsJSON: safeArgsText, ResultText: sanitizedResult.Text,
		Classification: classification,
		StartedAt: startedAt, FinishedAt: finishedAt,
	}, r.keyring); err != nil {
		return fmt.Errorf("record tool execution: %w", err)
	}
	return nil
}

func (r *Recorder) recordInteraction(
	ctx context.Context,
	event RuntimeEvent,
	eventType, actor, content string,
	metadata map[string]any,
	sequence int,
) error {
	if r == nil || r.db == nil || r.keyring == nil {
		return errors.New("capture recorder is not initialized")
	}
	conversationID, err := r.ensureConversation(
		ctx, event.Scope.Channel, event.Scope.Account,
		event.Scope.SessionKey, event.Scope.ChatID, event.Scope.TopicID,
	)
	if err != nil {
		return err
	}

	sanitized := security.SanitizeText(content)
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode interaction metadata: %w", err)
	}
	sanitizedMetadata, metadataRedacted := security.RedactSecrets(string(metadataBytes))
	var safeMetadata map[string]any
	if err := json.Unmarshal([]byte(sanitizedMetadata), &safeMetadata); err != nil {
		safeMetadata = map[string]any{"metadata_redacted": true}
	}
	classification := "normal"
	access := "allow"
	if sanitized.Sensitive || security.ContainsSensitiveIdentifier(sanitizedMetadata) {
		classification = "sensitive"
		access = "approval"
	}
	_ = metadataRedacted
	eventID := event.ID
	if eventID == "" {
		eventID, err = r.keyring.Token("runtime-event", event.Kind+"\x00"+event.Scope.TurnID+"\x00"+event.Time.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
	}
	if !strings.HasPrefix(eventID, "evt_") {
		eventID = "evt_" + eventID
	}
	eventTime := event.Time
	if eventTime.IsZero() {
		eventTime = time.Now().UTC()
	}
	_, err = r.db.InsertInteractionEvent(ctx, storage.InteractionInput{
		ID: eventID, ConversationID: conversationID, TurnID: event.Scope.TurnID,
		Sequence: sequence, IdempotencyKey: event.ID,
		EventType: eventType, Actor: actor, Content: sanitized.Text,
		Metadata: safeMetadata, Classification: classification, AgentAccess: access,
		CreatedAt: eventTime,
	}, r.keyring)
	if err != nil {
		return fmt.Errorf("persist %s event: %w", event.Kind, err)
	}
	return nil
}

func (r *Recorder) ensureConversation(
	ctx context.Context,
	channel, account, sessionKey, chatID, topicID string,
) (string, error) {
	channel = strings.TrimSpace(channel)
	if channel == "" {
		channel = "unknown"
	}
	identity := strings.TrimSpace(sessionKey)
	if identity == "" {
		chatID = strings.TrimSpace(chatID)
		if chatID == "" {
			return "", errors.New("cannot associate event with a conversation: no session key or chat ID")
		}
		identity = strings.TrimSpace(account) + "\x00" + chatID
	}

	chatRef, err := r.keyring.Token("chat:"+channel, identity)
	if err != nil {
		return "", err
	}
	threadRef := ""
	if topicID != "" {
		threadRef, err = r.keyring.Token("thread:"+channel, topicID)
		if err != nil {
			return "", err
		}
	}
	conversationToken, err := r.keyring.Token("conversation:"+channel, identity+"\x00"+topicID)
	if err != nil {
		return "", err
	}
	conversationID := "conv_" + conversationToken
	return r.db.EnsureConversation(ctx, storage.ConversationInput{
		ID: conversationID, Channel: channel,
		ExternalChatRef: chatRef, ExternalThreadRef: threadRef,
	})
}

// CaptureRetryResult summarizes retry work without exposing event payloads or raw errors.
type CaptureRetryResult struct {
	Claimed int
	Succeeded int
	Rescheduled int
	Failed int
}

// RecordRuntimeEventTracked persists a failed runtime event in the encrypted retry
// queue. A queued event is not considered captured until a retry actually succeeds.
func (r *Recorder) RecordRuntimeEventTracked(ctx context.Context, event RuntimeEvent) (bool, error) {
	if r == nil || r.db == nil || r.keyring == nil {
		return false, errors.New("capture recorder is not initialized")
	}
	failureID, err := r.captureFailureID("runtime_event", event.ID, event)
	if err != nil {
		return false, err
	}
	if err := r.RecordRuntimeEvent(ctx, event); err == nil {
		if err := r.db.ResolveCaptureFailure(ctx, failureID); err != nil {
			return false, err
		}
		return false, nil
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return false, fmt.Errorf("encode failed runtime event for retry: %w", err)
	}
	if err := r.db.SaveCaptureFailure(ctx, storage.CaptureFailureInput{
		ID: failureID, EventKind: "runtime_event", Payload: payload,
		LastErrorCode: "runtime_event_persist_failed",
		NextAttemptAt: time.Now().UTC().Add(10 * time.Second),
	}, r.keyring); err != nil {
		return false, fmt.Errorf("runtime event failed and retry could not be queued: %w", err)
	}
	return true, nil
}

// RecordAfterToolTracked persists a failed after_tool event encrypted. The
// caller must continue withholding the result while it is queued for capture.
func (r *Recorder) RecordAfterToolTracked(ctx context.Context, payload afterToolPayload) (bool, error) {
	if r == nil || r.db == nil || r.keyring == nil {
		return false, errors.New("capture recorder is not initialized")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("encode failed after_tool payload: %w", err)
	}
	failureID, err := r.captureFailureID("after_tool", string(encoded), payload)
	if err != nil {
		return false, err
	}
	if err := r.RecordAfterTool(ctx, payload); err == nil {
		if err := r.db.ResolveCaptureFailure(ctx, failureID); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := r.db.SaveCaptureFailure(ctx, storage.CaptureFailureInput{
		ID: failureID, EventKind: "after_tool", Payload: encoded,
		LastErrorCode: "after_tool_persist_failed",
		NextAttemptAt: time.Now().UTC().Add(10 * time.Second),
	}, r.keyring); err != nil {
		return false, fmt.Errorf("after_tool capture failed and retry could not be queued: %w", err)
	}
	return true, nil
}

func (r *Recorder) captureFailureID(kind, preferredID string, payload any) (string, error) {
	identity := strings.TrimSpace(preferredID)
	if identity == "" {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return "", fmt.Errorf("encode capture failure identity: %w", err)
		}
		identity = string(encoded)
	}
	token, err := r.keyring.Token("capture-failure:"+kind, identity)
	if err != nil {
		return "", err
	}
	return "cap_" + token, nil
}

// RetryPendingCaptureFailures replays due runtime_event and after_tool writes.
// The original payload remains encrypted at rest and is removed once persisted.
func (r *Recorder) RetryPendingCaptureFailures(ctx context.Context, limit, maxAttempts int) (CaptureRetryResult, error) {
	if r == nil || r.db == nil || r.keyring == nil {
		return CaptureRetryResult{}, errors.New("capture recorder is not initialized")
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	claimed, err := r.db.ClaimDueCaptureFailures(ctx, time.Now().UTC(), 2*time.Minute, limit, r.keyring)
	if err != nil {
		return CaptureRetryResult{}, err
	}
	result := CaptureRetryResult{Claimed: len(claimed)}
	for _, failure := range claimed {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		var replayErr error
		switch failure.EventKind {
		case "runtime_event":
			var event RuntimeEvent
			if err := json.Unmarshal(failure.Payload, &event); err != nil {
				replayErr = errors.New("invalid_runtime_event_payload")
			} else {
				replayErr = r.RecordRuntimeEvent(ctx, event)
			}
		case "after_tool":
			var payload afterToolPayload
			if err := json.Unmarshal(failure.Payload, &payload); err != nil {
				replayErr = errors.New("invalid_after_tool_payload")
			} else {
				replayErr = r.RecordAfterTool(ctx, payload)
			}
		default:
			replayErr = errors.New("unsupported_capture_event_kind")
		}

		if replayErr == nil {
			if err := r.db.FinishCaptureFailure(ctx, failure.ID, true, "", time.Time{}, maxAttempts); err != nil {
				return result, fmt.Errorf("complete capture retry: %w", err)
			}
			result.Succeeded++
			continue
		}

		next := time.Now().UTC().Add(captureRetryBackoff(failure.Attempts))
		errorCode := "capture_retry_failed"
		switch replayErr.Error() {
		case "invalid_runtime_event_payload":
			errorCode = "invalid_runtime_event_payload"
		case "invalid_after_tool_payload":
			errorCode = "invalid_after_tool_payload"
		case "unsupported_capture_event_kind":
			errorCode = "unsupported_capture_event_kind"
		}
		attemptLimit := maxAttempts
		terminalPayloadError := errorCode == "invalid_runtime_event_payload" ||
			errorCode == "invalid_after_tool_payload" || errorCode == "unsupported_capture_event_kind"
		if terminalPayloadError {
			attemptLimit = 1
		}
		if err := r.db.FinishCaptureFailure(ctx, failure.ID, false, errorCode, next, attemptLimit); err != nil {
			return result, fmt.Errorf("reschedule capture retry: %w", err)
		}
		if failure.Attempts >= attemptLimit {
			result.Failed++
		} else {
			result.Rescheduled++
		}
	}
	return result, nil
}

func captureRetryBackoff(attempt int) time.Duration {
	delay := 5 * time.Second
	for i := 1; i < attempt && delay < 15*time.Minute; i++ {
		delay *= 2
	}
	if delay > 15*time.Minute {
		return 15 * time.Minute
	}
	return delay
}
