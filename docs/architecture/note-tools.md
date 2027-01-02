# SQLite note tools for PicoClaw

The [tools.yaml example](../../examples/tools.yaml) supplies four read-only commands for a trusted, owner-only PicoClaw installation. They work without a SilverBullet vault, shell file access, ripgrep or an API token. Documents already in SQLite are the source of truth. Existing Markdown files on disk are not imported automatically.

## Setup

1. Build the current Go binary and put `pico-personal` on the service PATH or use its absolute path in each command.
2. Configure `PICO_PERSONAL_DB` for the same database as the API and run `pico-personal db migrate` as its owner. The CLI needs write access for the policy audit trail.
3. Merge only the four matching entries into the runtime's tools list. Preserve unrelated entries. Keep the [policy hook](integrations.md) enabled. Only enable the tools for trusted owner sessions. A standalone command cannot authenticate a Telegram sender.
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

Write operations, attachment import and destructive commands are not registered by this example. Existing shell commands still operate on their original storage until replaced. Do not mix those commands with SQLite paths expecting synchronization.
