# PicoClaw and tool integration

## PicoClaw

PicoClaw remains the runtime for Telegram, model calls and tool execution. The integration should first use the currently implemented process-hook protocol and MCP support.

The adapter must validate the actual hook payloads against the PicoClaw version being deployed. Relevant hook stages include before_llm, after_llm, before_tool, after_tool, approve_tool and read-only runtime events.

Important implementation constraints:
- hook calls have runtime timeouts; synchronous work must remain short;
- capture and policy decisions needed before a tool call may be synchronous;
- extraction, embedding and summarization must be queued asynchronously;
- hook metadata exposes correlation information such as agent ID, turn ID, session key and iteration;
- repeated LLM iterations within a turn must not be mistaken for independent user messages;
- tool arguments/results must be classified and redacted before persistence;
- failures in optional memory capture should not silently corrupt the agent turn, but must surface in health status and logs.

The optional [memory context hook](memory-context.md) was tested against PicoClaw v0.3.1. It appends reference data only to the user message in the model request copy. The default configuration below leaves this feature disabled.

## Existing user tools

The [SQLite note adapter](note-tools.md) implements find_file, read_note, search_content and current_datetime. The example configuration can replace these four commands independently.

The supplied tools.yaml contains these existing tools:

### Document and filesystem workflows
- add_tags
- append_note
- save_note
- read_note
- save_files
- find_file
- search_content
- manage_file

These are candidates for the Documents module. Preserve familiar operation semantics through compatibility wrappers where useful. Replace hard-coded SilverBullet paths with the configured PicoPersonal document store. Do not carry forward unsafe filesystem deletion behavior.

### External services
- gcal
- youtube
- weather
- gmail_send
- read_newsletters
- read_webpage

Keep these as external integrations initially. Record relevant operations, outcomes and external identifiers, but do not duplicate their service databases.

### Utility
- current_datetime

Provide this through the runtime or a small built-in utility rather than a shell subprocess.

## Tool governance

Descriptions are not enforcement. High-impact actions must pass through a backend execution policy:
- Gmail send requires owner confirmation by default.
- Calendar create/update/delete follows configurable confirmation rules.
- Filesystem deletion is restricted to managed paths and should use reversible trash before permanent deletion.
- Secrets are injected into tools without entering LLM-visible arguments or general logs. For stdio MCP servers, use the encrypted `pico-personal credentials exec-mcp` wrapper described in [MCP credential references](credentials.md); do not inject secrets in `before_tool` because that stage runs before owner approval.
- Tool execution records include approval state and an external reference when available.

### MCP credential references

Do not put credential values in tool arguments, prompt context or approval previews. Register each secret under the MCP server alias and the exact environment variable expected by that server, then start the server through pico-personal credentials exec-mcp. The wrapper decrypts only that provider's values and passes them to the child process environment. See the MCP credential references guide for setup, rotation, removal and environment isolation rules.

## Compatibility strategy

Do not rewrite every tool as a native Go module. Initially support existing MCP servers and external tool commands through adapters. Gradually replace only those workflows whose current storage or security behavior conflicts with the new application.


## Enabling the PicoClaw process hook

PicoPersonal's `hook` command implements the PicoClaw JSON-RPC-over-stdio process-hook protocol. Add a process entry to the existing PicoClaw configuration; preserve other hook registrations already present.

Enable all three stages: `before_tool`, `approve_tool` and `after_tool`. The approval stage is the authorization boundary: it pauses the original tool call and returns allow/deny before the tool runs. The hook accepts both the current `name`/`args` payload shape and the older `tool`/`arguments` form, and returns both `allow` and `approved` for protocol compatibility.

Example configuration fragment:

```json
{
  "hooks": {
    "enabled": true,
    "defaults": {
      "approval_timeout_ms": 100000,
      "interceptor_timeout_ms": 100000
    },
    "processes": {
      "pico-personal": {
        "enabled": true,
        "transport": "stdio",
        "command": ["/absolute/path/to/pico-personal", "hook"],
        "observe": [
          "agent.tool.exec_start",
          "agent.tool.exec_end",
          "agent.tool.exec_skipped"
        ],
        "intercept": ["before_tool", "approve_tool", "after_tool"]
      }
    }
  }
}
```

The hook inherits the parent process environment. Set `PICO_PERSONAL_DB` and `PICO_PERSONAL_KEY_FILE` in the PicoClaw service environment, or pass `--db` and `--key-file` in the command array. Initialize and back up the master key before enabling capture:

```sh
pico-personal security init-key
pico-personal db migrate
```

### Telegram owner approval service

The approval service is a separate process. It polls Telegram using a **dedicated approval bot token**, not the token used by PicoClaw. This prevents the two processes from competing for the same bot's update stream. The dedicated bot must use long polling (no configured webhook), and the owner must open it and send `/start) once before the first request.

Configure the following values in the environment of the approval service:

- `PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN`: token for the dedicated approval bot.
- `PICO_PERSONAL_TELEGRAM_OWNER_ID`: the owner's numeric Telegram user ID.
- `PICO_PERSONAL_DB`: the same SQLite database used by the PicoClaw hook.
- `PICO_PERSONAL_KEY_FILE`: the same master-key file used by the hook.

Start the service alongside PicoClaw:

```sh
pico-personal approvals serve
```

The hook waits up to 90 seconds by default. Set `PICO_PERSONAL_APPROVAL_WAIT` to a Go duration such as `60s` or `90s` to change it. Keep both PicoClaw `approval_timeout_ms` and `interceptor_timeout_ms` larger than this wait (the example uses 100 seconds): pre-execution approvals run in the approver stage, while post-execution disclosure approvals wait inside the `after_tool` interceptor.

When a policy decision requires approval, PicoPersonal stores the exact operation payload encrypted with AES-256-GCM, sends a private Telegram message with the tool, action and arguments, and adds one-use Approve/Reject buttons. The callback contains only an opaque request ID. The bot validates both the numeric sender ID and the private chat ID against the configured owner. Approval is accepted only while the request is pending and before expiry.

The owner decision is authenticated with a keyed HMAC. The hook verifies that proof, creates a grant bound to the same principal, operation digest, action, tool, conversation and turn, then immediately consumes that grant atomically. A changed payload, replayed callback, expired request, invalid proof, unavailable bot or failed policy check does not authorize the tool. Approval grants are one-use and are not reusable by another tool call.

The approval message may contain sensitive personal data present in the tool arguments. Telegram is an external cloud service; enable this channel only if sending the approval preview to Telegram is acceptable. Credential-like values are classified as secrets and denied rather than sent for approval. Avoid putting credentials in model-generated tool arguments.

### Enforcement behavior and limitations

The `before_tool` stage validates the request shape and passes it to PicoClaw; the dedicated `approve_tool` stage performs the actual policy evaluation and owner wait. Known read-oriented tools may pass under the default policy. Unknown tools and writes require a matching grant or Telegram approval. The principal is derived as `agent` inside the hook and is never accepted from model arguments.

The `after_tool` stage captures the result and controls disclosure to the model. Sensitive text results create a second, separate Telegram approval before the data is delivered to the model. The Telegram preview contains the exact tool arguments and the exact text result that would be disclosed. Secrets are never eligible for approval. Media and artifact results remain withheld because the current Telegram message cannot display their complete binary content. The original sanitized sensitive output is encrypted before any disclosure decision. Policy and owner decisions are audited with metadata and the operation digest, not raw arguments.

Capture limitations remain:
- Chat/session identifiers are stored as keyed pseudonyms, not raw platform IDs.
- E-mail addresses and valid Brazilian CPF values are heuristically classified as sensitive. This is not complete DLP and must not be treated as a universal detector.
- Attachments are currently represented by the media count in the turn-start event. Their bytes and full attachment metadata are not imported by this hook.
- Asynchronous tool acknowledgements remain `running`; correlation with later completion is not implemented.
- Capture writes are best-effort. Policy evaluation and approval errors fail closed.
