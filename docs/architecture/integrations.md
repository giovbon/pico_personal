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
