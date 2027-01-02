# PicoPersonal

PicoPersonal is a self-hosted personal agent built around persistent, temporal and searchable memory. It uses PicoClaw as its agent runtime, Telegram as the primary interaction channel, and a local Go service as the owner of personal data, memory retrieval and privacy policies.

The web application is intended to become both the administration console and the user's knowledge workspace. SilverBullet is optional, not a required dependency.

[Deploy on Linux with Docker Compose](docs/architecture/deployment.md) and connect PicoClaw over stdio MCP, or run PicoClaw, PicoPersonal and the approval service together with the optional `picoclaw` Compose profile. The console includes private search and a workspace skill editor. Telegram approvals are optional at deployment time. Writes requiring approval stay blocked without a decision.

## Product principles

- **Local ownership:** conversation history, memories, documents, indexes and policy data remain in a local SQLite database and local attachment storage.
- **Useful memory:** record interactions separately from consolidated knowledge. A conversation is not automatically a permanent fact.
- **Temporal correctness:** changing a fact supersedes the previous version instead of silently erasing history.
- **Privacy without friction:** ordinary information can be retrieved automatically. Sensitive disclosure to external models and high-impact operations are controlled by policy and scoped approvals.
- **Least privilege:** the LLM never receives direct SQL access, credential values or unrestricted filesystem access.
- **Low operating cost:** full-text search, vector ranking, filtering and policy evaluation happen locally. Only a compact, relevant context is sent to the configured model.
- **Portable content:** Markdown documents can be edited in the application and exported as ordinary files. SilverBullet can optionally consume the same files.

## Current implementation status

The repository has a working Go/SQLite foundation, versioned migrations, FTS5 indexes, PicoClaw process-hook capture with encrypted retries, memory lifecycle services, a local AES-256-GCM keyring, policy enforcement, a Telegram approval service and encrypted MCP credential references. The Telegram approval flow has automated tests, but still requires a real bot configuration and end-to-end owner test.

The storage layer now also provides:
- Markdown document create/read/update/list and soft-delete operations;
- task create/read/update/list and archival operations;
- date-based Markdown daily logs with idempotent entry recording;
- attachment storage outside SQLite using generated opaque storage keys;
- SHA-256 and size verification when attachment content is read;
- encryption of sensitive/secret document and task payloads, attachment binaries and attachment metadata;
- privacy-aware FTS5 search across normal documents, tasks and attachment names/media types;
- omission of encrypted personal content from plaintext FTS indexes;
- versioned ZIP import/export for Markdown documents and attachments, with checksum validation and explicit sensitive-data opt-in (sensitive content is plaintext inside that ZIP and must be stored securely; secret records are always excluded).

The embedded Preact console includes system health, interaction history, memory submission and review, Markdown editing, tasks, audit and search. The [local memory search](docs/architecture/memory-search.md) combines SQLite FTS5 with Pititinga-1 for all queries. Run `./scripts/install-embeddings.sh` once on Linux and restart the API to enable semantic search. FTS5 remains available without model files. The [optional context hook](docs/architecture/memory-context.md) retrieves permitted memories for the Telegram owner before a PicoClaw model call.

The **Sistema** page lets owners save search preferences, inspect SQLite size and migrations, run integrity checks and [create, verify or restore local backups](docs/architecture/backup-restore.md#owner-console). Restores produce an isolated copy on the server. Keep the master key separately. The CLI also supports custom backup paths. The **Anexos** page handles standalone uploads and downloads. Open a saved document to attach files directly. The editor preserves unsaved Markdown during uploads.

## Architecture at a glance

- **PicoClaw:** agent runtime, Telegram channel, model providers and tool execution.
- **PicoPersonal Core:** persistence, memory lifecycle, search, document management, policy evaluation and audit.
- **SQLite:** conversations, interaction events, tool runs, memories, documents, tasks, access policies and audit records.
- **Attachments:** binary files stored in an application-managed directory; SQLite holds opaque storage keys and integrity metadata.
- **Local search:** SQLite FTS5 plus locally generated embeddings. FP16 is a candidate storage format and must be validated against FP32 retrieval quality before becoming the default.
- **Web application:** Go HTTP API with a Preact + TypeScript frontend, reusing appropriate PicoClaw WebUI backend/runtime capabilities while avoiding a mandatory React frontend.
- **Integrations:** existing MCP servers and tools remain external services. PicoPersonal adds controlled access and event capture rather than reimplementing them.

## Data categories

1. **Interaction history:** append-oriented record of messages, tool calls, tool results and relevant runtime events.
2. **Consolidated memories:** facts, preferences, decisions, projects and instructions with provenance, confidence and validity periods.
3. **Documents:** Markdown content managed by PicoPersonal, plus metadata and references to binary attachments.
4. **Credentials:** secret material is not ordinary memory and must never be included in LLM context. MCP credentials are encrypted locally and injected only into the matching child process environment by `credentials exec-mcp`; they are not added to tool arguments or approval previews.

## Initial commands

The current CLI provides database migration/status, local master-key initialization, the PicoClaw process hook, the Telegram approval bot and an authenticated loopback HTTP API:

```sh
go run ./cmd/pico-personal db migrate
go run ./cmd/pico-personal db status
go run ./cmd/pico-personal security init-key
go run ./cmd/pico-personal hook
go run ./cmd/pico-personal approvals serve
go run ./cmd/pico-personal api serve
go run ./cmd/pico-personal capture status
go run ./cmd/pico-personal capture retry
go run ./cmd/pico-personal credentials list
go run ./cmd/pico-personal backup create --output ~/Backups/pico-personal-$(date +%F-%H%M%S).zip
go run ./cmd/pico-personal backup verify --input ~/Backups/pico-personal-YYYY-MM-DD-HHMMSS.zip
go run ./cmd/pico-personal backup restore --input ~/Backups/pico-personal-YYYY-MM-DD-HHMMSS.zip --directory ~/Restored/pico-personal
```

The default database location is under the user's local application data directory. Set `PICO_PERSONAL_DB` to override it. The master key is stored outside SQLite under the user's configuration directory; set `PICO_PERSONAL_KEY_FILE` to override that path. Back up the key securely: encrypted records cannot be recovered without it. The key file and its parent directory must not be readable by group/others on Unix-like systems. Runtime settings and structured logging are centralized; see the [configuration guide](docs/architecture/configuration.md).

The `hook` command runs the PicoClaw stdio process-hook adapter. It applies database migrations on startup and loads the local master key. Configure it in PicoClaw's existing hook settings as documented in [PicoClaw integration](docs/architecture/integrations.md).

Document/task/attachment services are exposed through an authenticated local HTTP API. It listens on 127.0.0.1:8787 by default and creates a separate 256-bit bearer token in an owner-only file. See the [HTTP API guide](docs/architecture/http-api.md). Build the [Preact console](docs/architecture/web-console.md) before starting the API.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Local memory search and Portuguese model setup](docs/architecture/memory-search.md)
- [Storage model](docs/architecture/storage-model.md)
- [Automatic memory context for PicoClaw](docs/architecture/memory-context.md)
- [Privacy and policy model](docs/architecture/privacy-and-policy.md)
- [PicoClaw and tool integration](docs/architecture/integrations.md)
- [SQLite note tools and tools.yaml setup](docs/architecture/note-tools.md)
- [Implementation roadmap](docs/roadmap.md)
- [Configuration and structured logging](docs/architecture/configuration.md)
- [Capture health and retries](docs/architecture/capture-operations.md)
- [MCP credential references and injection](docs/architecture/credentials.md)
- [Web console](docs/architecture/web-console.md)
- [System backup and recovery](docs/architecture/backup-restore.md)
- [Architecture decisions](docs/decisions/)
