# ADR 0001: Use PicoClaw as the agent runtime

- Status: accepted
- Date: 2027-01-01

## Context

The user already operates PicoClaw through Telegram and has working tools and MCP servers. Rebuilding channel handling, provider integrations, the agent loop and tool execution would duplicate existing functionality.

## Decision

PicoPersonal will initially remain a separate Go service and use PicoClaw as its runtime. Integration will prefer process hooks and MCP. A fork or in-process hook will be considered only when a verified limitation requires it.

## Consequences

- Existing Telegram workflows and tools can be preserved.
- PicoPersonal owns persistence, memory, search, documents and policy.
- Hook payloads and behavior must be validated against the deployed PicoClaw version.
- If reliable event capture or safe prompt enrichment cannot be achieved through the process interface, revisit the integration boundary with evidence.
