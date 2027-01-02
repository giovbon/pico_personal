# Implementation roadmap

## Milestone 0 — Foundation

- [x] Define product scope and core architecture.
- [x] Define initial SQLite entities and privacy classifications.
- [x] Create Go module and migration runner.
- [x] Verify migrations and FTS5 behavior in CI.
- [x] Centralize runtime configuration and add configurable structured text/JSON logging.

## Milestone 1 — Reliable capture

- [x] Implement PicoClaw process-hook adapter.
- [x] Correlate events using session key, turn ID and iteration.
- [x] Capture messages, runtime turn boundaries, tool calls and results.
- [x] Add idempotency and replay tests.
- [x] Add redaction and classification before persistence.
- [x] Add encrypted durable capture failure queue, bounded retries, leases, terminal failure visibility and operator requeue commands.

## Milestone 2 — Documents and tasks

- [x] Implement Markdown document CRUD in SQLite, including soft deletion.
- [x] Implement attachment storage with random storage keys and SHA-256 verification.
- [x] Implement task CRUD, status transitions and archival.
- [x] Add privacy-aware FTS5 search for documents, tasks and normal attachment metadata.
- [x] Implement date-based Markdown daily logs with idempotent entry IDs.
- [x] Add compatibility mappings for the supplied tools.yaml.
  - [x] Implement SQLite-backed read_note, find_file, search_content and local current_datetime in the [tool adapter](architecture/note-tools.md).
  - [x] Implement save_note, append_note, add_tags, save_files and managed file operations with scoped write authorization.
- [x] Add validated ZIP import/export for Markdown and attachments, with hashes, secret exclusion and explicit sensitive-data opt-in.
- [x] Make SilverBullet optional for the nine local tool adapters.

## Milestone 3 — Memory and search

- [x] Implement pending/confirmed/discarded/superseded memory lifecycle with provenance and validity periods.
- [x] Implement FTS5 search for current and as-of normal memories.
- [x] Integrate [local Pititinga-1 embeddings](architecture/memory-search.md) for eligible memories with verified weights, tokenizer checks and automatic reindexing.
- [x] Benchmark FP16 versus FP32 on a synthetic Portuguese fixture and compare retrieval quality.
- [ ] Validate precision and retrieval on a larger held-out corpus and target ARM64 hardware.
- [x] Combine lexical and semantic memory rankings with temporal filters and expose results in authenticated search.
- [x] Combine Pititinga-1 with FTS5 and bound vector scan time for console and hook queries.
- [x] Extend temporal retrieval to [policy-scoped agent context assembly](architecture/memory-context.md).
- [x] Implement bounded context assembly and per-turn reuse.
- [ ] Verify the opt-in hook with the deployed PicoClaw version and a live owner Telegram conversation.
- [x] Allow authenticated owners to submit normal or sensitive facts for review.
- [x] Add pending-memory review API and owner-facing review UI with policy enforcement.

## Milestone 4 — Privacy and tools

- [x] Implement the local AES-256-GCM keyring and master-key initialization.
- [x] Encrypt sensitive/secret document and task payloads at rest.
- [x] Encrypt sensitive/secret attachment content and metadata at rest.
- [x] Implement Policy Engine and one-operation expiring approval grants.
- [x] Enforce policy before PicoClaw tool execution and filter sensitive tool outputs before model disclosure.
- [x] Add Telegram approval flow with encrypted operation preview, owner authentication, decision proof, operation digest, expiry and one-use grant consumption.
- [x] Add encrypted credential references and process-scoped MCP environment injection without LLM-visible credential arguments.
- [x] Add a filtered owner-authenticated audit API with allowlisted metadata, sensitive-field redaction and tests.

## Milestone 5 — Web application

- [x] Add a loopback-first authenticated Go HTTP API for documents, tasks, search, daily logs and attachments; enforce owner policy and audit decisions.
- [ ] Reuse appropriate PicoClaw launcher/backend capabilities.
- [x] Build an initial Preact + TypeScript console with Vite (overview, documents, tasks, search and audit).
- [x] Add [configuration and database administration views](architecture/web-console.md) for search preferences, SQLite size, migrations and integrity checks.
- [x] Add a basic chronological interaction history view with policy-filtered messages and event summaries.
- [x] Add basic existing-document editing in the owner console (title, folder and Markdown body, explicit save).
- [x] List, upload and download standalone and document-linked attachments in the owner console, enforcing document and attachment policies.
- [x] Add owner-facing pending-memory review queue with policy-protected confirm/discard actions.
- [x] Add initial lexical search view to the owner console.
- [x] Add search across permitted data and admin-only encrypted search.
- [x] Create, edit, activate and deactivate workspace skills.
- [x] Serve the nine tools over stdio MCP and delegate managed write approval to the adapter.
- [x] Provide a [Compose deployment](architecture/deployment.md) with optional Telegram approvals.
- [ ] Validate Compose on the target ARM64 host with the real Telegram bots and PicoClaw.
- [x] Add authenticated system-health status for SQLite migrations and capture retry queue, surfaced in the owner dashboard.
- [x] Add [backup and restore controls](architecture/backup-restore.md#owner-console), including integrity and recovery validation.
  - [x] Require a single-use owner confirmation for managed backup creation and recovery to a new directory.
  - [x] Create a private system-backup ZIP with a consistent SQLite snapshot and every referenced attachment blob.
  - [x] Add offline backup inspection, checksums, SQLite integrity and attachment-inventory verification.
  - [x] Restore the verified SQLite snapshot and all blobs to one new, empty application data directory after full pre-validation.
- [x] Embed the compiled frontend assets in the Go binary.

## Release gates

A milestone is not complete merely because code compiles. It must have automated tests for:
- data correctness and migration safety;
- event idempotency;
- temporal memory behavior;
- policy enforcement and secret non-disclosure;
- FTS5 and vector retrieval;
- backup/restore integrity;
- ARM64 build compatibility;
- interaction latency and token-context size.
