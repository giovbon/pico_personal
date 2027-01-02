# Configuration and logging

PicoPersonal reads runtime configuration from environment variables. Command-line flags override the corresponding setting for that invocation. No configuration file is required, and secret values should not be placed in a shared project file.

## Paths and encryption

| Variable | Default | Purpose |
|---|---|---|
| `PICO_PERSONAL_DB` | `$XDG_DATA_HOME/pico-personal/personal.db` or `~/.local/share/pico-personal/personal.db` | SQLite database |
| `PICO_PERSONAL_KEY_FILE` | `$XDG_CONFIG_HOME/pico-personal/master.key` or `~/.config/pico-personal/master.key` | Local AES-256-GCM master key |
| `PICO_PERSONAL_KEY_ID` | `local-v1` | Identifier stored with encrypted payloads |
| `PICO_PERSONAL_ATTACHMENTS` | `$XDG_DATA_HOME/pico-personal/attachments` or `~/.local/share/pico-personal/attachments` | Private binary attachment directory |
| `PICO_PERSONAL_IMPORT_DIR` | Unset, imports disabled | Absolute path to a dedicated [file inbox](note-tools.md#file-inbox) for save_files |

## HTTP API

| Variable | Default | Purpose |
|---|---|---|
| `PICO_PERSONAL_EMBEDDING_MODEL` | Discover [Pititinga-1](memory-search.md) in the data directory | Local model directory. An explicitly empty value disables embeddings |
| `PICO_PERSONAL_API_LISTEN` | `127.0.0.1:8787` | API bind address |
| `PICO_PERSONAL_API_TOKEN` | generated token file | Optional pre-generated 256-bit base64url bearer token |
| `PICO_PERSONAL_API_TOKEN_FILE` | `$XDG_CONFIG_HOME/pico-personal/api.token` or `~/.config/pico-personal/api.token` | Owner-only token file |
| `PICO_PERSONAL_API_ALLOW_REMOTE` | `false` | Permit a non-loopback listener; requires explicit deployment of TLS and network controls |

The API rejects non-loopback binding unless `--allow-remote` is also passed. An environment variable alone does not bypass the explicit command-line opt-in.

## Owner search preferences

**Sistema → Pesquisa no painel** saves the result limit per category (1–100, default 20) and the hybrid memory search preference (on by default) in SQLite. Migration 010 adds these settings to existing databases. Changes apply to the next owner search. An explicit API `limit` overrides the saved limit for one request. Semantic ranking requires a loaded local model. Turning it off keeps word search available and leaves the index intact.

These preferences do not change PicoClaw context disclosure, model configuration, credentials or deployment settings.

## Agent memory context

`PICO_PERSONAL_CONTEXT_TOKENS` accepts 0 to 8192 and defaults to 0 (disabled). Positive values require `PICO_PERSONAL_TELEGRAM_OWNER_ID` in the hook environment. Read the [setup and disclosure rules](memory-context.md) before enabling the LLM interceptors.

## Telegram approvals

| Variable | Default | Purpose |
|---|---|---|
| `PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN` | unset | Dedicated approval bot token |
| `PICO_PERSONAL_TELEGRAM_OWNER_ID` | unset | Numeric Telegram owner user ID |
| `PICO_PERSONAL_APPROVAL_WAIT` | `90s` | Maximum wait for the approval decision |

The Telegram token must remain separate from the main PicoClaw bot token. Do not log or commit token values.

## Logging

| Variable | Default | Accepted values |
|---|---|---|
| `PICO_PERSONAL_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `PICO_PERSONAL_LOG_FORMAT` | `text` | `text`, `json` |

The application uses Go's structured `log/slog` logger. JSON format is suitable for journal collectors and log processors:

```sh
PICO_PERSONAL_LOG_FORMAT=json PICO_PERSONAL_LOG_LEVEL=debug \
  go run ./cmd/pico-personal api serve
```

Log messages should contain operational metadata only. Do not add bearer tokens, bot tokens, master keys, document contents, attachment contents, tool arguments, or decrypted sensitive values to log attributes. Policy and approval audit records are separate from application logs and use their own redaction rules.

Invalid duration, key ID, log-level or log-format values are rejected at startup rather than silently replaced.
