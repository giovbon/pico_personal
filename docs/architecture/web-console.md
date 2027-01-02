# Web console

## Production

The Go API serves the compiled Preact application from its embedded static assets at the root path:

~~~sh
go run ./cmd/pico-personal api serve
~~~

Open `http://127.0.0.1:8787/`. The static shell is public so the browser can display the token-entry page. It contains no private data. All data and mutation routes remain under `/api/v1/` and require the owner bearer token.

The browser keeps the bearer token in Preact component state only. It is not written to localStorage, sessionStorage, cookies, URLs or IndexedDB. Reloading the page or closing the tab discards the token; the owner enters it again from the local token file. The console uses same-origin API calls; CORS is not enabled.

The console provides the following features.
- **Sistema** with [search preferences](configuration.md#owner-search-preferences), logical SQLite size (excluding WAL and attachments), migration status, quick and foreign key checks, and [local backup and recovery](backup-restore.md#owner-console).
- overview counts and recent activity;
- system health, including SQLite schema version and aggregate capture retry state;
- owner submission and pending-memory review for normal and sensitive candidates, with policy-protected confirm/discard actions;
- chronological interaction history with paginated messages and event summaries, excluding secret events and internal platform/conversation identifiers;
- document listing, Markdown creation and explicit-save editing of existing documents (title, folder and full Markdown body);
- **Anexos** for paginated browsing, standalone upload and authenticated download. The editor links uploads to the open document independently of Markdown saves. Each file may be up to 25 MiB. Select **Sensível** before upload to encrypt the file and its name. Sensitive documents enforce this setting. Only normal files appear in search results, where **Baixar** downloads the file directly.
- task listing, creation and completion;
- lexical search across documents, tasks and attachment metadata, plus [optional hybrid memory search](memory-search.md);
- filtered audit history with the API's redacted response fields.

The owner must review and confirm each backup creation or restore. The UI displays metadata only. Credential values, permanent deletion and archive transfer remain outside the console.

## Development

Start the Go API in one terminal:

~~~sh
go run ./cmd/pico-personal api serve
~~~

Then start Vite in another terminal:

~~~sh
cd web
npm install
npm run dev
~~~

Vite binds to loopback and proxies `/api/*` to `http://127.0.0.1:8787`, so the browser still uses a same-origin development server. The API bearer token is entered in the UI and remains in memory.

Check types and build the static assets:

~~~sh
npm run typecheck
npm run build
~~~

The build output is written to `internal/api/web/dist`. The Go package embeds the placeholder HTML committed there for Go-only local test runs; production builds and CI run the Vite build first, replacing it with the compiled application bundle.

Use Node.js 22 or newer for the current Vite toolchain. The CI workflow builds the frontend before running Go tests and vet, so the resulting binary contains the same web bundle that was typechecked and built in the workflow.
