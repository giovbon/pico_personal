package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/policy"
)

const jsonRPCVersion = "2.0"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string     `json:"jsonrpc"`
	ID      uint64     `json:"id"`
	Result  any        `json:"result,omitempty"`
	Error   *rpcError  `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeProcessHook implements the PicoClaw JSON-RPC-over-stdio process-hook
// protocol. Protocol output is written only to stdout; diagnostics go to stderr.
func ServeProcessHook(ctx context.Context, recorder *Recorder, input io.Reader, output io.Writer, diagnostics io.Writer) error {
	return ServeProcessHookWithPolicy(ctx, recorder, nil, input, output, diagnostics)
}

// ServeProcessHookWithPolicy runs the stdio process hook and optionally enforces
// tool policy before PicoClaw starts a tool. A nil engine preserves observer-only
// behavior for tests and explicitly non-enforcing deployments.
func ServeProcessHookWithPolicy(
	ctx context.Context,
	recorder *Recorder,
	engine *policy.Engine,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
) error {
	return ServeProcessHookWithApproval(ctx, recorder, engine, nil, input, output, diagnostics)
}

// ServeProcessHookWithApproval adds the Telegram-backed human approval stage.
// A nil manager still permits policy-allowed operations but denies approval-required ones.
func ServeProcessHookWithApproval(
	ctx context.Context,
	recorder *Recorder,
	engine *policy.Engine,
	approvalManager *approval.Manager,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
) error {
	if recorder == nil {
		return errors.New("capture recorder is required")
	}
	if input == nil || output == nil {
		return errors.New("hook stdin and stdout are required")
	}
	if diagnostics == nil {
		diagnostics = io.Discard
	}

	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), 8<<20)
	writer := bufio.NewWriter(output)
	logWriter := log.New(diagnostics, "pico-personal hook: ", log.LstdFlags|log.LUTC)

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var request rpcRequest
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			logWriter.Printf("invalid JSON-RPC request: %v", err)
			continue
		}

		switch request.Method {
		case "hook.hello":
			if err := writeRPCResult(writer, request.ID, map[string]any{
				"name": "pico-personal", "protocol_version": 1,
			}); err != nil {
				return err
			}
		case "hook.event":
			// Current PicoClaw process hooks use hook.event for observer updates.
			// Acknowledge events even when the current payload is not one of the
			// legacy turn-boundary records persisted by this capture adapter.
			if request.ID != 0 {
				if err := writeRPCResult(writer, request.ID, map[string]any{}); err != nil {
					return err
				}
			}
		case "hook.runtime_event":
			var event RuntimeEvent
			if err := json.Unmarshal(request.Params, &event); err != nil {
				logWriter.Printf("decode runtime event: %v", err)
				continue
			}
			queued, err := recorder.RecordRuntimeEventTracked(ctx, event)
			if err != nil {
				logWriter.Printf("runtime event capture failed and retry could not be queued")
			} else if queued {
				logWriter.Printf("runtime event capture deferred to encrypted retry queue")
			}
		case "hook.before_llm", "hook.after_llm":
			// PicoClaw enables both stages together. Leave the response intact.
			if request.ID == 0 {
				continue
			}
			result := map[string]any{"action": "continue"}
			if request.Method == "hook.before_llm" {
				modified, err := recorder.beforeLLM(ctx, engine, request.Params)
				if err != nil {
					logWriter.Print("memory context unavailable, continuing without enrichment")
				} else if len(modified) > 0 && len(modified) < (1<<20)-256 {
					// Leave room for the RPC envelope in PicoClaw's 1 MiB reader.
					result = map[string]any{"action": "modify", "request": modified}
				}
			}
			if err := writeRPCResult(writer, request.ID, result); err != nil {
				return err
			}
		case "hook.before_tool":
			// before_tool is not an authorization boundary: PicoClaw invokes the
			// dedicated approve_tool stage immediately before execution. Keep this
			// stage side-effect-free so a one-use grant is not consumed twice.
			var payload beforeToolPayload
			result := toolPolicyResult{Action: "continue"}
			decodeErr := json.Unmarshal(request.Params, &payload)
			if decodeErr == nil {
				normalizeToolPayload(&payload)
			}
			if decodeErr != nil || strings.TrimSpace(payload.Tool) == "" {
				result = toolPolicyResult{Action: "deny_tool", Reason: "Invalid tool request; operation blocked."}
			}
			if request.ID != 0 {
				if err := writeRPCResult(writer, request.ID, map[string]any{
					"action": result.Action, "reason": result.Reason, "args": payload.Arguments,
				}); err != nil {
					return err
				}
			}
		case "hook.approve_tool":
			var payload beforeToolPayload
			approved := false
			reason := "Tool approval policy is unavailable; operation blocked."
			decodeErr := json.Unmarshal(request.Params, &payload)
			if decodeErr == nil {
				normalizeToolPayload(&payload)
			}
			if decodeErr != nil || strings.TrimSpace(payload.Tool) == "" {
				reason = "Invalid approval request; operation blocked."
				logWriter.Printf("decode approve_tool request: blocked")
			} else if engine == nil {
				reason = "Policy engine is unavailable; operation blocked."
			} else {
				allowed, decisionReason, err := recorder.AuthorizeTool(ctx, engine, approvalManager, payload)
				if err != nil {
					logWriter.Printf("tool approval failed for %q: blocked", payload.Tool)
					reason = "Approval could not be verified; operation blocked."
				} else {
					approved = allowed
					reason = decisionReason
				}
			}
			if request.ID != 0 {
				if err := writeRPCResult(writer, request.ID, map[string]any{
					"approved": approved, "allow": approved, "reason": reason,
				}); err != nil {
					return err
				}
			}
		case "hook.after_tool":
			var payload afterToolPayload
			if err := json.Unmarshal(request.Params, &payload); err != nil {
				if err := writeRPCResult(writer, request.ID, withheldToolResult(
					"Invalid tool output was withheld because its disclosure could not be verified.", false,
				)); err != nil {
					return err
				}
				continue
			}
			normalizeAfterToolPayload(&payload)
			queued, captureErr := recorder.RecordAfterToolTracked(ctx, payload)
			if captureErr != nil || queued {
				logWriter.Printf("after_tool result was withheld because capture is pending")
				if err := writeRPCResult(writer, request.ID, withheldToolResult("Tool output could not be safely recorded and was withheld.", payload.Result != nil && payload.Result.Async)); err != nil {
					return err
				}
				continue
			}

			result := map[string]any{"action": "continue"}
			if engine != nil {
				allowed, reason, err := recorder.AuthorizeAfterTool(ctx, engine, approvalManager, payload)
				if err != nil {
					logWriter.Printf("tool-result disclosure policy failed for %q: withheld", payload.Tool)
					result = withheldToolResult("Tool output was withheld because its disclosure could not be verified.", payload.Result != nil && payload.Result.Async)
				} else if !allowed {
					result = withheldToolResult(reason, payload.Result != nil && payload.Result.Async)
				}
			}
			if err := writeRPCResult(writer, request.ID, result); err != nil {
				return err
			}
		default:
			if request.ID != 0 {
				if err := writeRPCError(writer, request.ID, -32601, "method not found"); err != nil {
					return err
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read PicoClaw hook stream: %w", err)
	}
	return nil
}

func writeRPCResult(writer *bufio.Writer, id uint64, result any) error {
	return writeRPCMessage(writer, rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(writer *bufio.Writer, id uint64, code int, message string) error {
	return writeRPCMessage(writer, rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error:   &rpcError{Code: code, Message: message},
	})
}

func writeRPCMessage(writer *bufio.Writer, response rpcResponse) error {
	body, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC response: %w", err)
	}
	if _, err := writer.Write(body); err != nil {
		return fmt.Errorf("write JSON-RPC response: %w", err)
	}
	if err := writer.WriteByte('\n'); err != nil {
		return fmt.Errorf("write JSON-RPC newline: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("flush JSON-RPC response: %w", err)
	}
	return nil
}


func withheldToolResult(reason string, async bool) map[string]any {
	const placeholder = "Tool output was withheld by PicoPersonal policy. Owner approval is required before this data can be disclosed to the model."
	return map[string]any{
		"action": "modify",
		"reason": reason,
		"result": map[string]any{
			"result": map[string]any{
				"for_llm":           placeholder,
				"for_user":          "",
				"silent":            true,
				"is_error":          false,
				"async":             async,
				"media":             []string{},
				"artifact_tags":     []string{},
				"response_handled":  false,
			},
		},
	}
}
