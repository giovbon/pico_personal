package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"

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
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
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
				"ok": true, "name": "pico-personal", "version": 1,
			}); err != nil {
				return err
			}
		case "hook.runtime_event":
			var event RuntimeEvent
			if err := json.Unmarshal(request.Params, &event); err != nil {
				logWriter.Printf("decode runtime event: %v", err)
				continue
			}
			if err := recorder.RecordRuntimeEvent(ctx, event); err != nil {
				logWriter.Printf("persist runtime event %q: %v", event.Kind, err)
			}
		case "hook.before_tool":
			// PicoClaw's InterceptTool option enables both before and after callbacks.
			// Evaluate policy here, before any tool arguments are executed.
			result := toolPolicyResult{Action: "continue"}
			if engine != nil {
				var payload beforeToolPayload
				if err := json.Unmarshal(request.Params, &payload); err != nil {
					result = toolPolicyResult{
						Action: "deny_tool",
						Reason: "Invalid tool request; operation blocked by policy.",
					}
					logWriter.Printf("decode before_tool request: blocked")
				} else {
					evaluated, err := recorder.EvaluateBeforeTool(ctx, engine, payload)
					if err != nil {
						result = toolPolicyResult{
							Action: "deny_tool",
							Reason: "Policy evaluation failed; operation blocked.",
						}
						logWriter.Printf("policy evaluation failed for tool %q: blocked", payload.Tool)
					} else {
						result = evaluated
					}
				}
			}
			if request.ID != 0 {
				if err := writeRPCResult(writer, request.ID, map[string]any{
					"action": result.Action,
					"reason": result.Reason,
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
			if err := recorder.RecordAfterTool(ctx, payload); err != nil {
				logWriter.Printf("persist after_tool result: blocked")
				if err := writeRPCResult(writer, request.ID, withheldToolResult("Tool output could not be safely recorded and was withheld.", payload.Result != nil && payload.Result.Async)); err != nil {
					return err
				}
				continue
			}

			result := map[string]any{"action": "continue"}
			if engine != nil {
				disclosure, err := recorder.EvaluateAfterTool(ctx, engine, payload)
				if err != nil {
					logWriter.Printf("tool-result disclosure policy failed for %q: withheld", payload.Tool)
					result = withheldToolResult("Tool output was withheld because its disclosure policy could not be verified.", payload.Result != nil && payload.Result.Async)
				} else if disclosure.Action == "modify" {
					result = withheldToolResult(disclosure.Reason, payload.Result != nil && payload.Result.Async)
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
