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

The hook inherits the parent process environment. Set `PICO_PERSONAL_DB` and `PICO_PERSONAL_KEY_FILE` in the PicoClaw service environment, or pass `--db` and `--key-file` in the command array. Initialize and back up the master key before enabling capture:

```sh
pico-personal security init-key
pico-personal db migrate
```

The observer records turn start/end and tool lifecycle events. LLM request/response iterations are intentionally ignored so they do not create duplicate conversation messages. Tool arguments and results are captured through `after_tool`; the hook returns `continue` from `before_tool` and does not modify arguments, results, or approval decisions.

PicoClaw uses one tool-interception switch for both before/after callbacks. Therefore enabling `after_tool` also invokes `before_tool`; PicoPersonal explicitly returns `continue` there. The hook is a recorder, not a tool approver.

### Capture scope and limitations

- Chat/session identifiers are stored as keyed pseudonyms, not raw platform IDs.
- Obvious credential patterns are redacted locally. E-mail addresses and valid Brazilian CPF values are classified as sensitive and encrypted. This is a conservative heuristic, not a complete personal-data detector; it must not be treated as a replacement for explicit classification or review.
- Attachments are currently represented by the media count in the turn-start event. Their bytes and full attachment metadata are not imported by this hook.
- Asynchronous tool acknowledgements are stored with status `running` and no finish timestamp. Correlating a later completion callback is not implemented yet.
- Runtime observer writes are best-effort and errors are sent to the hook's stderr. Durable retry queues and an administration health view remain future work.
