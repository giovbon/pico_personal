# SQLite note tools for PicoClaw

The [tools.yaml example](../../examples/tools.yaml) supplies four read-only commands and five write commands for a trusted, owner-only PicoClaw installation. They work without a SilverBullet vault, ripgrep or an API token. Documents already in SQLite are the source of truth. Existing Markdown files on disk are not imported automatically.

## Setup

1. Build the current Go binary and put `pico-personal` on the service PATH or use its absolute path in each command.
2. Configure `PICO_PERSONAL_DB` for the same database as the API and run `pico-personal db migrate` as its owner. The CLI needs write access for the policy audit trail.
3. Merge the selected entries into the runtime's tools list. Preserve unrelated entries. Keep the [policy hook](integrations.md) enabled. Only enable the tools for trusted owner sessions. A standalone command cannot authenticate a Telegram sender.
4. Restart PicoClaw after updating its configuration. Check the commands under the same service account before trying them in chat.

~~~sh
ARG_TYPE=file ARG_QUERY=Aula pico-personal tool find_file
ARG_PATH='Inbox/Aula.md' ARG_MAX_LINES=20 pico-personal tool read_note
ARG_TEXT='integração' ARG_BASE_DIR=Inbox ARG_CONTEXT=1 pico-personal tool search_content
pico-personal tool current_datetime
~~~

## Behavior

- `find_file` searches virtual Markdown names and inferred directories. It accepts `query`, `base_dir` and `type` (any, file or dir). Empty queries list up to three folder levels. The root is the document collection. Binary attachments and host paths are outside this adapter.
- `read_note` accepts the path from `find_file` and optional `max_lines` (150 by default, 1–2000). A path consists of the folder and title with a single Markdown suffix. Duplicate visible paths fail closed. Rename ambiguous titles in the console. Titles with path separators are not addressable.
- `search_content` scans note bodies line by line, case-insensitively. It accepts literal `text` or Go regular expressions with `regex=true`, plus `base_dir`, `context` (0–3) and `files_only`. It skips Assets, .trash and node_modules. Search is linear and has a 12-second execution deadline. Results are limited to 25 entries or lines, with a 16 KiB payload budget and a truncation notice.
- `current_datetime` returns the São Paulo date, time and weekday.

Only active normal documents marked `agent_access=allow` qualify. The agent must pass tool execution, document read and external disclosure checks. Approval-required results are withheld. Matching runs locally. The CLI suppresses names or bodies flagged by the existing credential and sensitive identifier detectors. These detectors are heuristic. Mark private documents sensitive in the first place. The commands never call an external model.

## Writes and approvals

Initialize the key once with `pico-personal security init-key`. Use the same key, database and attachment directory as the API. Start the [Telegram approval service](integrations.md#telegram-owner-approval-service) and configure the dedicated bot before enabling writes. The default approval timeout is 90 seconds. The example gives each write command 150 seconds.

Each invocation checks agent policy and uses a fresh local operation ID. The approval preview includes resolved arguments and, for existing notes, an opaque record reference and revision. Telegram receives these previews, including the submitted text. The service rejects secrets and incomplete previews over 3,000 formatted argument bytes when approval is required. Private identifiers detected in normal note input are rejected. Keep sensitive notes in the owner console.

By default the PicoClaw hook and the local command authorize independently. The [managed adapter](deployment.md#connect-an-existing-picoclaw-runtime) can delegate a single write approval to the trusted local command. Outside managed mode, the command has no authenticated proof of the hook decision, so a write can prompt twice. A grant from another call cannot authorize this one. A pending, rejected or expired approval does not write content. If an invocation times out, inspect the record before retrying. Separate append calls can create separate entries.

| Tool | Result |
|---|---|
| `save_note` | Creates a normal Markdown document in `Inbox` or the supplied virtual folder. Existing visible paths are never overwritten. |
| `append_note` | `daily` appends a timestamped journal entry in São Paulo time. Supply an optional date and HH:MM. `task` creates an open task, optionally due on the supplied date. `file` appends a line to an existing note with an optional current timestamp. |
| `add_tags` | Merges comma-separated tags into the YAML frontmatter, ignoring case for duplicates. YAML formatting may change. The Markdown body is preserved. |
| `manage_file` | Moves, copies, renames or soft-deletes one normal Markdown note. A destination ending in .md specifies a file, otherwise move and copy use a folder. Copy duplicates note text only. Managed daily logs can only be copied. There is no permanent filesystem deletion or trash UI. |
| `save_files` | Imports up to 10 files totaling 25 MiB per call from an explicitly configured inbox. Originals are retained. |

### File inbox

Set `PICO_PERSONAL_IMPORT_DIR` in the runtime environment to a dedicated absolute directory containing only incoming files the owner intends to import. Keep the database, keys, application data and backups outside this directory. The tool accepts relative paths or absolute paths inside this root, one per line. It rejects traversal, nonregular files and final symlinks. If specified, `original_names` uses the same line order and count.

The preview includes file names, destinations, byte lengths and SHA-256 digests. File contents stay local. Imports are encrypted sensitive attachments, visible in **Anexos**. The virtual folder is encrypted alongside the filename. The default folders are Pdfs, Epubs, Image and Assets. Reimporting identical bytes into the same folder with the same key skips that import. The tool does not import text into the note index or synchronize a SilverBullet directory.
