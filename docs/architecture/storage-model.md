# Storage model

SQLite is the source of truth. The first migration defines the foundational entities; implementation details may evolve through additional migrations rather than editing an already released migration.

## Information classes

### Interaction history

Records what happened:
- user and assistant messages;
- tool calls and results;
- runtime lifecycle events needed to reconstruct an operation;
- references to external objects such as calendar event IDs.

History is not the same as memory. It is not automatically injected into every prompt and it is not automatically promoted to durable knowledge.

Interaction records should be append-oriented. Redaction, correction and retention operations must be explicit and auditable.

### Consolidated memories

Records what is useful to know across conversations:
- facts;
- preferences;
- decisions and their rationale;
- projects and their state;
- recurring instructions.

Each memory has a type, topic, content, source event, confidence, classification, agent-access policy and validity period.

Memory states:
- pending: extracted but not yet trusted/confirmed;
- confirmed: accepted as usable knowledge;
- superseded: replaced by a newer memory, retained for historical questions;
- discarded: rejected or known to be incorrect; excluded from ordinary retrieval.

A change of opinion creates a new memory and links the previous one through superseded_by. valid_from and valid_until describe when the fact applied; created_at describes when the system recorded it.

The storage API creates new candidates in pending state. Only an explicit owner confirmation promotes a candidate to confirmed; discarded candidates remain available for provenance and review. Superseding a current memory is one transaction: it creates the accepted replacement, closes the previous validity interval at the replacement's valid_from, and retains the previous row. Future-effective replacements do not create a gap: ordinary search keeps returning the previous version until the replacement becomes valid. SearchMemoriesAt supports retrieval as of a supplied timestamp for historical questions.

Sensitive and secret memory topic/content are encrypted before insertion. They are not present in plaintext columns or the FTS index. The owner review API decrypts them only when a local keyring is supplied; the agent search API returns only normal, confirmed, currently valid memories with agent_access=allow.

### Documents

Markdown documents are first-class application data, not the memory database itself. The application can create, edit, search, organize and export them without requiring SilverBullet.

Document content is stored in SQLite. Binary attachments are stored outside the database in an application-managed directory, using generated storage keys, checksums and metadata in SQLite.

The same document may be exported as a normal .md file. SilverBullet is an optional consumer of exported/synchronized files, not a required source of truth.

### Tasks and external operations

Tasks are structured records with status and optional due date. Calendar and email operations remain owned by their external services; PicoPersonal records the operation, result and external reference as an audit/history entry.

## Search

- FTS5 indexes normal, searchable plaintext only.
- Encrypted sensitive records are not added to plaintext FTS indexes.
- Administrative search over encrypted records may decrypt and scan locally after authorization; it must not send the content to an LLM.
- Embeddings are generated locally and linked to a memory and model version.
- FP16 halves vector payload size compared with FP32, but retrieval-quality benchmarks determine whether it becomes the default.
- Do not embed every event, log, attachment or document indiscriminately in the initial release.
- Version the embedding model, dimensions, normalization and vector format.

## Token budget

Search and filtering happen locally. Context assembly selects the smallest useful set of memories and source references under a configurable token budget.

The context package must:
- exclude records the agent cannot access;
- avoid duplicate memories;
- prefer current facts for present-tense questions;
- include superseded facts only for historical questions;
- include provenance when useful;
- avoid re-injecting the same memory on every internal LLM iteration;
- record retrieval metrics without logging sensitive content.

## Backup and export

A backup contains:
- a consistent SQLite snapshot;
- all managed binary attachments;
- schema and application version metadata;
- checksums and a manifest.

Markdown export produces ordinary files. Restore must not require the original LLM provider or SilverBullet.
