# PicoPersonal

PicoPersonal is a self-hosted personal agent built around persistent, temporal and searchable memory. It uses PicoClaw as its agent runtime, Telegram as the primary interaction channel, and a local Go service as the owner of personal data, memory retrieval and privacy policies.

The web application is both the administration console and the user's knowledge workspace. SilverBullet is optional, not a required dependency.

## Product principles

- **Local ownership:** conversation history, memories, documents, indexes and policy data remain in a local SQLite database and local attachment storage.
- **Useful memory:** record interactions separately from consolidated knowledge. A conversation is not automatically a permanent fact.
- **Temporal correctness:** changing a fact supersedes the previous version instead of silently erasing history.
- **Privacy without friction:** ordinary information can be retrieved automatically. Sensitive disclosure to external models and high-impact operations are controlled by policy and scoped approvals.
- **Least privilege:** the LLM never receives direct SQL access, credential values or unrestricted filesystem access.
- **Low operating cost:** full-text search, vector ranking, filtering and policy evaluation happen locally. Only a compact, relevant context is sent to the configured model.
- **Portable content:** Markdown documents can be edited in the application and exported as ordinary files. SilverBullet can optionally consume the same files.

## Current implementation status

The repository is being bootstrapped. The first milestone establishes the Go module, SQLite schema and migration mechanism. PicoClaw integration, the Telegram workflow, memory extraction, the web interface and encryption services are subsequent implementation milestones.

## Architecture at a glance

- **PicoClaw:** agent runtime, Telegram channel, model providers and tool execution.
- **PicoPersonal Core:** persistence, memory lifecycle, search, document management, policy evaluation and audit.
- **SQLite:** conversations, interaction events, tool runs, memories, documents, tasks, access policies and audit records.
- **Local search:** SQLite FTS5 plus locally generated embeddings. FP16 is a candidate storage format and must be validated against FP32 retrieval quality before becoming the default.
- **Web application:** Go HTTP API with a Preact + TypeScript frontend, reusing appropriate PicoClaw WebUI backend/runtime capabilities while avoiding a mandatory React frontend.
- **Integrations:** existing MCP servers and tools remain external services. PicoPersonal adds controlled access and event capture rather than reimplementing them.

## Data categories

1. **Interaction history:** append-oriented record of messages, tool calls, tool results and relevant runtime events.
2. **Consolidated memories:** facts, preferences, decisions, projects and instructions with provenance, confidence and validity periods.
3. **Documents:** Markdown content managed by PicoPersonal, plus metadata and references to binary attachments.
4. **Credentials:** secret material is not ordinary memory and must never be included in LLM context. Existing MCP tools should retain their own secret injection where possible.

## Initial commands

The initial CLI provides database migration/status and local master-key initialization:

```sh
go run ./cmd/pico-personal db migrate
go run ./cmd/pico-personal db status
go run ./cmd/pico-personal security init-key
go run ./cmd/pico-personal hook
```

The default database location is under the user's local application data directory. Set `PICO_PERSONAL_DB` to override it. The master key is stored outside SQLite under the user's configuration directory; set `PICO_PERSONAL_KEY_FILE` to override that path. Back up the key securely: encrypted records cannot be recovered without it. The key file and its parent directory must not be readable by group/others on Unix-like systems.

The `hook` command runs the PicoClaw stdio process-hook adapter. It applies database migrations on startup and loads the local master key. Configure it in PicoClaw's existing hook settings as documented in [PicoClaw integration](docs/architecture/integrations.md).

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Storage model](docs/architecture/storage-model.md)
- [Privacy and policy model](docs/architecture/privacy-and-policy.md)
- [PicoClaw and tool integration](docs/architecture/integrations.md)
- [Implementation roadmap](docs/roadmap.md)
- [Architecture decisions](docs/decisions/)
