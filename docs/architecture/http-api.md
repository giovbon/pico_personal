# Authenticated local HTTP API

## Start

Run the API with the default loopback-only listener:

```sh
go run ./cmd/pico-personal api serve
```

The default address is `127.0.0.1:8787`. On first start, PicoPersonal creates an independent 256-bit bearer token at:

```
${XDG_CONFIG_HOME:-~/.config}/pico-personal/api.token
```

The token directory is restricted to mode `0700`; the token file is restricted to `0600`. The API token is not the database encryption key. Read the token locally and pass it in the Authorization header:

```sh
TOKEN="$(cat ~/.config/pico-personal/api.token)"
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/health
```

You may set `PICO_PERSONAL_API_TOKEN` to provide a pre-generated 256-bit base64url token, or set `PICO_PERSONAL_API_TOKEN_FILE` to change the token file. Set `PICO_PERSONAL_ATTACHMENTS` to change the attachment directory.

## Network boundary

The server rejects non-loopback bind addresses unless `--allow-remote` is supplied explicitly. For example:

```sh
go run ./cmd/pico-personal api serve --listen 0.0.0.0:8787 --allow-remote
```

Remote mode is not TLS. It must only be used behind a trusted TLS reverse proxy or private authenticated tunnel, with firewall restrictions. Do not publish the plain HTTP port directly to the internet. The API does not enable CORS and does not accept cookie-based authentication. Every route requires the bearer token, including health.

The bearer token authenticates the owner as the `admin` principal. Principal, issuer and policy identity are never accepted from query parameters or JSON. JSON request bodies reject unknown fields. Request sizes and server read/write timeouts are bounded. Responses set `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and a restrictive content security policy.

## Endpoints

The browser shell at `/` and its static assets are served without a token so the owner can reach the login screen. It contains no private data. All API endpoints under `/api/v1/` require `Authorization: Bearer <token>`; the web console keeps that bearer token in memory only and does not persist it in browser storage.

| Method | Path | Behavior |
|---|---|---|
| GET | `/api/v1/health` | Authenticated SQLite migration and capture-queue health status |
| GET | `/api/v1/system` | Search preferences, loaded `models` (ID, name, dimensions), legacy primary model fields, logical database size and migration status |
| PUT | `/api/v1/system/settings` | Replace both `search_limit` (1–100) and `hybrid_search` (boolean) |
| POST | `/api/v1/system/check` | Return `ok` after SQLite quick and foreign key checks |
| GET | `/api/v1/backups` | List permitted managed archives by name, size and modification time, newest first |
| POST | `/api/v1/backups/{id}/verify` | Verify a local ZIP by managed filename and return summary metadata |
| POST | `/api/v1/backups/preview` | Prepare a one-use confirmation with a generated destination |
| POST | `/api/v1/backups/confirm` | Cancel or approve one pending creation or isolated restore |
| GET | `/api/v1/documents` | Paginated documents; optional `folder`, `limit`, `offset` |
| POST | `/api/v1/documents` | Create a Markdown document |
| GET | `/api/v1/documents/{id}` | Read a document |
| PUT | `/api/v1/documents/{id}` | Update title, folder, content and optional classification |
| GET | `/api/v1/tasks` | Paginated tasks; optional `status`, `limit`, `offset` |
| POST | `/api/v1/tasks` | Create a task |
| GET | `/api/v1/tasks/{id}` | Read a task |
| PUT | `/api/v1/tasks/{id}` | Update a task |
| POST | `/api/v1/tasks/{id}/archive` | Archive a task |
| GET | `/api/v1/search?q=...` | Lexical search of normal documents, tasks and attachment metadata plus current eligible memories with optional vector ranking |
| GET | `/api/v1/history` | Paginated, policy-filtered interaction messages and event summaries; secret events and internal conversation references are excluded |
| POST | `/api/v1/memories/pending` | Create an owner-submitted fact for review after a local write policy check |
| GET | `/api/v1/memories/pending` | List policy-authorized normal and sensitive memory candidates for owner review; secret memories are excluded |
| POST | `/api/v1/memories/{id}/confirm` | Confirm a pending memory after policy evaluation |
| POST | `/api/v1/memories/{id}/discard` | Discard a pending memory after policy evaluation |
| GET | `/api/v1/audit` | Paginated, filtered security audit metadata; sensitive fields are redacted |
| GET | `/api/v1/daily-logs/{YYYY-MM-DD}` | Read a daily log |
| POST | `/api/v1/daily-logs/{YYYY-MM-DD}/entries` | Append an entry using a caller-supplied idempotency ID |
| GET | `/api/v1/attachments` | List attachment metadata with optional `document_id`, `limit` (1–200, default 50) and `offset` |
| POST | `/api/v1/attachments` | Upload multipart field `file`; optional `document_id` and `classification`; maximum 25 MiB |
| GET | `/api/v1/attachments/{id}` | Download an attachment |

Attachment pages return `items` and `has_more` in descending creation order. Pagination precedes per-record authorization, so a page may contain fewer visible items than requested. The server checks read access to both the attachment and its linked document before decrypting metadata. Listing never reads file contents. Deleted or secret parents and denied records are excluded from listing, search and download. Downloads require the bearer header and verify file size and SHA-256.

The health response checks the migration table and capture-failure queue. It reports the current schema version, applied migration count and aggregate pending/retrying/failed/resolved capture counts, plus the oldest pending and most recent failure timestamps when present. A non-empty terminal-failure queue changes the overall service status to `degraded`; it does not disable ordinary API access. The response never includes database or attachment paths, event IDs, raw error messages, encrypted payloads or captured content.

The interaction-history endpoint returns the captured message/event timeline in descending timestamp order. It first reads only event IDs and privacy classifications, evaluates `local_read` for each candidate, and loads/decrypts the content only after policy allows it. Secret events are excluded. The response deliberately omits stored event IDs (it returns a keyed opaque reference for UI reconciliation), conversation IDs, turn IDs, external chat/thread references, raw metadata, tool arguments and full tool results. Message text is sanitized and capped at 8,000 characters per event. Sensitive events remain encrypted at rest and are available only through the authenticated local owner policy. Pagination accepts `limit` (1–200) and `offset` (0–1,000,000), with a `has_more` flag rather than a total count that could reveal hidden rows.

To create a candidate, send JSON with nonempty `content` (up to 16,384 bytes), optional `topic` (up to 512 bytes), and explicit `classification` of `normal` or `sensitive`. A 201 response includes the generated `id`. Confirmation is a separate decision.

Search also returns `memories` (id, optional topic and content) and `semantic_enabled` (true when hybrid ranking is enabled and Pititinga-1 is loaded). The saved per-category limit defaults to 20 and can be overridden with `limit` (1–100). Each memory must pass the owner's local read policy. See [memory search](memory-search.md) for indexing and ranking details.

The pending-memory endpoints are owner-console review operations, not agent tools. The list first reads only each pending record's identifier and classification, checks `local_read` through the Policy Engine, and only then decrypts and returns an authorized `normal` or `sensitive` candidate. Secret memories are excluded from the list; confirm/discard re-read the classification from SQLite and evaluate `local_write` before changing state. Explicit deny policies still override the owner's default permission. A candidate that is no longer pending returns HTTP 409; successful decisions return 204 and retain the memory's provenance/state history.

Document JSON fields: `title`, `folder`, `content`, optional `classification` (`normal` or `sensitive`). Task fields: `title`, `details`, `status`, optional RFC 3339 `due_at` and optional `classification`. Daily log entry fields: `id` and `content`; the same ID/date pair is idempotent.

The audit endpoint accepts optional `principal`, `action`, `resource_type`, `decision` (`allow`, `deny`, `approval`, `success`, `failure`), RFC 3339 `since`/`until`, `limit` (1–100) and `offset`. The response contains only allowlisted detail fields. Raw `details_json`, conversation IDs and turn IDs are never returned; resource IDs and destinations are omitted unless the audit detail explicitly records a `normal` classification. Free-text reasons and destinations pass through secret/identifier redaction, oversized detail/text fields are omitted or replaced with a redaction marker, and only opaque identifier values are accepted in detail fields. Reading the audit endpoint is itself recorded as a policy decision, so administrative queries appear in the audit trail. Explicit policy denials on `audit_log`/`local_read` block the endpoint even for an authenticated owner.

## Managed backup confirmations

Send `{"operation":"create"}` or `{"operation":"restore","archive":"<listed filename>"}` to the preview endpoint. The response includes a ticket, operation, generated target and expiry. Restore also includes the source name and SHA-256 digest. A process holds up to 16 pending tickets for two minutes each. Restarting the API clears them.

Send `{"ticket":"<ticket>","approve":true}` to confirm, or use `false` to cancel (204). Either choice consumes the ticket, including on execution failure. Expired or reused tickets return 410. Successful operations return 201 with the generated name, schema version, attachment count and payload size. A changed archive or failed recovery returns 422. Concurrent backup operations can return 409. See [local recovery](backup-restore.md#owner-console) for storage requirements.

## Privacy and policy

Each read/write is evaluated by the Policy Engine and audited without copying record content into the audit row. The API derives `PrincipalAdmin` only after validating the bearer token. An explicit deny rule still overrides the default owner permission.

- Normal and sensitive documents/tasks can be created and managed by the authenticated local owner. Sensitive payloads are encrypted at rest and require the local keyring.
- Sensitive attachment classification is inherited from a linked sensitive document; callers cannot downgrade it to normal.
- Secret documents, tasks and attachments are excluded before collection reads and are not exposed by content routes. The API rejects creating secret-classified content.
- FTS search intentionally searches normal data only. Optional semantic scoring is restricted to eligible memories.
- Managed backups remain on the server. The API has no permanent-delete route, archive transfer or in-place restore.
- High-impact actions must not be added as ordinary CRUD routes. They need the policy/approval integration first.

The API is a local owner workspace boundary, not an agent tool gateway. PicoClaw must continue using the process-hook/policy boundary for tool execution and external-model disclosure.
