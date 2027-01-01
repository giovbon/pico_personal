# Architecture overview

## Runtime boundary

PicoClaw remains responsible for the agent loop, Telegram transport, provider communication and tool execution. PicoPersonal is a separate Go application/service responsible for personal data and memory.

The initial integration should prefer PicoClaw's process-hook interface and MCP tools. Do not fork PicoClaw merely to add storage. A fork or in-process integration is justified only if a verified runtime limitation prevents reliable capture or context enrichment.

The integration is an adapter, not the source of truth. Events must be correlated using stable runtime identifiers such as session key, turn ID, iteration and event kind. Repeated LLM iterations must not create duplicate user messages or duplicate tool records.

## Main components

### Agent adapter

- Receives runtime lifecycle, LLM and tool events from PicoClaw hooks.
- Converts runtime-specific payloads into versioned internal events.
- Uses deterministic idempotency keys.
- Must not block the agent loop on semantic extraction or embedding generation.
- Reports health and adapter version to the Core.

### Persistence

- SQLite is the source of truth.
- Writes are transactional.
- Interaction events are append-oriented; corrections and redactions are explicit operations.
- Documents are stored as Markdown in SQLite. Binary attachments are stored in a managed local directory and referenced from SQLite.
- Migrations are versioned and applied before the service starts.

### Memory manager

- Separates captured information from confirmed memories.
- Supports pending, confirmed, superseded and discarded states.
- Stores provenance, confidence and valid-time metadata.
- Does not infer that every message should become a durable memory.
- Supports correction without destroying the original history.

### Search and context assembly

- FTS5 handles exact terms, names, identifiers and dates.
- Local embeddings handle semantic similarity.
- Reciprocal Rank Fusion combines rankings.
- Temporal and privacy filters are applied before results are passed to the LLM.
- Context is bounded by a configurable token budget.
- The same memory package is reused across iterations of a single turn where possible.

The retrieval pipeline must be benchmarked on representative personal queries. The design must not assume that vector similarity alone is sufficient or that a fixed number of results always fits the token budget.

### Policy engine

- Evaluates principal, action, resource, classification, destination and purpose.
- Runs in the backend, never in the model.
- Supports allow, deny and approval decisions.
- Supports narrow, expiring grants for a single task or session.
- Treats external disclosure differently from local retrieval.
- Applies secret redaction before data reaches logs, tools or an LLM.

### Web application

- Go HTTP API and authentication.
- Preact + TypeScript frontend, built with Vite.
- Reuse PicoClaw launcher backend facilities where appropriate, but avoid coupling the data model to launcher internals.
- Provides configuration, memory review, history search, document editing, tool/audit inspection and database health.
- Administrative views can access all user records after authentication. Secret values remain masked by default and require an explicit reveal action.

## Deployment shape

The first target is a single-user self-hosted Linux deployment, including ARM64. Prefer a small number of processes and no external database service.

Expected processes:
- PicoClaw Gateway.
- PicoPersonal Core (HTTP API, SQLite, background worker).
- Existing MCP servers/tools when required.

PicoPersonal must remain useful when the configured LLM provider is unavailable: history, documents, local search, memory administration and backup remain accessible.

## Reliability requirements

- A failed capture must be observable and retryable.
- Event ingestion must be idempotent.
- Tool execution history must distinguish requested, approved, started, succeeded, failed and cancelled states where the runtime exposes them.
- The agent loop must not wait for LLM-based memory consolidation.
- Database backup must include a consistent SQLite snapshot and all referenced attachments.
- Restore must verify schema version, integrity and attachment hashes.
