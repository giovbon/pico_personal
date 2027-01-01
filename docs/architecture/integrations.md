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

Before enabling prompt enrichment, prove the safe insertion point against the selected PicoClaw version. The current hook implementation protects existing system messages from mutation; do not assume a hook can rewrite the system prompt. Prototype a deterministic, deduplicated context insertion or use an explicit memory MCP tool until that behavior is verified.

## Existing user tools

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
- Secrets are injected into tools without entering LLM-visible arguments or general logs.
- Tool execution records include approval state and an external reference when available.

## Compatibility strategy

Do not rewrite every tool as a native Go module. Initially support existing MCP servers and external tool commands through adapters. Gradually replace only those workflows whose current storage or security behavior conflicts with the new application.


## Enabling the PicoClaw process hook

PicoPersonal's `hook` command implements PicoClaw's JSON-RPC-over-stdio process-hook protocol. Add a process entry to the existing PicoClaw configuration; preserve any other hook registrations already present.

Example configuration fragment:

```json
{
  "hooks": {
    "enabled": true,
    "processes": {
      "pico-personal": {
        "enabled": true,
        "transport": "stdio",
        "command": ["/absolute/path/to/pico-personal", "hook"],
        "observe": [
          "turn_start",
          "turn_end",
          "tool_exec_start",
          "tool_exec_skipped"
        ],
        "intercept": ["after_tool"]
      }
    }
  }
}
```

The hook inherits the parent process environment. Set `PICO_PERSONAL_DB` and `PICO_PERSONAL_KEY_FILE` in the PicoClaw service environment, or pass `--db` and `--key-file` in the command array. The command now initializes both the capture recorder and the backend Policy Engine. Initialize and back up the master key before enabling capture:

```sh
pico-personal security init-key
pico-personal db migrate
```

The recorder captures turn start/end and tool lifecycle events. LLM request/response iterations are intentionally ignored so they do not create duplicate conversation messages. Tool arguments and results are captured through `after_tool`.

The same process enforces the Policy Engine at `before_tool`, before PicoClaw executes the requested operation, and at `after_tool`, before a result is returned to the model. It does not modify tool names or arguments. A small allowlist of known read-oriented tools may execute for normal data. Mixed tools such as `gcal` are considered read-only only for explicitly recognized read verbs. Unknown tools and other operations are classified as writes and require an explicit one-time owner grant. E-mail/CPF content in arguments or results is classified as sensitive and requires approval; calendar and newsletter/e-mail reader results are also treated as sensitive by tool category even when no identifier is detected. Credential-like material is classified as secret and is never passed to the model. Media and artifact results are treated as sensitive by default.

When the `before_tool` decision is deny or approval-required without a matching grant, the process hook returns PicoClaw's `deny_tool` action. The agent receives a denial result and the tool is not executed. When the `after_tool` decision is deny or approval-required, the hook returns PicoClaw's `modify` action and replaces the tool output with a generic withheld message, clearing user-facing text and media before they can be sent to the model or chat. The original sanitized output is stored encrypted when classified sensitive/secret. Policy decisions are audited with metadata only; raw arguments and content are not written to the audit log.

PicoClaw uses one tool-interception switch for both before/after callbacks. Therefore enabling `after_tool` also invokes `before_tool`; PicoPersonal uses both callbacks for policy enforcement and encrypted capture. The hook is not an approval UI: it enforces existing rules and consumes valid grants, but it does not ask the owner for approval itself.

### Capture scope and limitations

- Chat/session identifiers are stored as keyed pseudonyms, not raw platform IDs.
- Obvious credential patterns are redacted locally. E-mail addresses and valid Brazilian CPF values are classified as sensitive and encrypted. This is a conservative heuristic, not a complete personal-data detector; it must not be treated as a replacement for explicit classification or review.
- Attachments are currently represented by the media count in the turn-start event. Their bytes and full attachment metadata are not imported by this hook.
- Asynchronous tool acknowledgements are stored with status `running` and no finish timestamp. Correlating a later completion callback is not implemented yet.
- As the owner approval UI/Telegram flow is not implemented yet, write operations and sensitive disclosure operations that require approval are denied unless a matching grant has already been created through a trusted administrative integration. This currently includes note writes such as `save_note` and `append_note`; they are not silently allowed.
- Credential-like values in model-generated tool arguments are denied. Tools should obtain credentials from their own trusted environment/secret injection and must not ask the model to include API keys in arguments.
- Runtime capture writes are best-effort and errors are sent to the hook's stderr. Policy evaluation errors fail closed by returning `deny_tool`. Durable capture retry queues and an administration health view remain future work.
