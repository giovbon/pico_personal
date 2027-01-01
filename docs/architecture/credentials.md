# MCP credential references and runtime injection

## Security boundary

PicoPersonal keeps MCP credentials outside LLM-visible tool arguments. Credentials are encrypted in the local SQLite database with the AES-256-GCM master key. The database stores the provider alias, the environment variable name and ciphertext; it never stores a plaintext credential value.

The injection point is a local process wrapper:

- the model calls the ordinary MCP tool with its normal, non-secret arguments;
- PicoClaw starts `pico-personal credentials exec-mcp` as the configured stdio MCP server command;
- the wrapper resolves only the credentials registered for that MCP server alias;
- the wrapper starts the actual MCP server with those values in its child-process environment;
- the approval hook sees the original tool arguments, not the credential values.

Do not inject values in `before_tool`: PicoClaw runs its before-tool interceptors before its approval stage. A secret inserted there would enter the approval path and may be included in an approval preview. The wrapper avoids that path entirely.

The child MCP server can read its own environment by design. Only use this mechanism with MCP server executables you trust. It is an environment boundary, not an OS sandbox; the server still runs as the same OS user and can access files that user can access.

## Register or rotate a credential

Set a temporary environment variable from the local secret manager, then import it by name. The secret is not passed as a command-line argument:

~~~sh
export PICO_IMPORT_CALENDAR_TOKEN="$(your-local-secret-manager read calendar/api-token)"
pico-personal credentials set \
  --provider calendar \
  --name CALENDAR_API_TOKEN \
  --from-env PICO_IMPORT_CALENDAR_TOKEN
unset PICO_IMPORT_CALENDAR_TOKEN
~~~

The provider is the PicoClaw MCP server alias. The reference name is the environment variable expected by the MCP server. Setting the same provider/name again rotates the encrypted value.

List metadata without revealing values:

~~~sh
pico-personal credentials list
pico-personal credentials list --provider calendar
~~~

Remove a reference and its ciphertext:

~~~sh
pico-personal credentials remove --provider calendar --name CALENDAR_API_TOKEN
~~~

Credentials are stored using the same local master key as the other encrypted PicoPersonal records. Back up that key securely; losing it makes these values unrecoverable.

## Configure PicoClaw to launch a wrapped MCP server

Instead of placing the secret in PicoClaw's `--env`, `--env-file` or inline MCP config, set the MCP command to the credential wrapper:

~~~sh
picoclaw mcp add calendar -- pico-personal credentials exec-mcp \
  --provider calendar -- /usr/local/bin/calendar-mcp
~~~

The command separator before `pico-personal` belongs to `picoclaw mcp add`. The second `--` separates the wrapper's options from the actual MCP server command. Additional non-secret arguments for the server can follow its executable:

~~~sh
picoclaw mcp add calendar -- pico-personal credentials exec-mcp \
  --provider calendar -- /usr/local/bin/calendar-mcp --stdio
~~~

For a hand-edited PicoClaw configuration, the equivalent stdio entry uses command `pico-personal` and args:

~~~json
{
  "command": "pico-personal",
  "args": [
    "credentials", "exec-mcp",
    "--provider", "calendar",
    "--",
    "/usr/local/bin/calendar-mcp",
    "--stdio"
  ]
}
~~~

Use one provider alias per MCP server process. That process receives only the credentials registered under its own provider.

## Environment isolation

By default, the child inherits only a small operating-system baseline (`PATH`, `HOME`, user/locale and temporary-directory variables) plus its registered credentials. Other variables from the PicoClaw process, including model provider tokens and the PicoPersonal API token, are not forwarded.

When an MCP server genuinely requires another non-secret setting, pass it explicitly and repeat the option as needed:

~~~sh
picoclaw mcp add calendar -- pico-personal credentials exec-mcp \
  --provider calendar --pass-env CALENDAR_REGION -- /usr/local/bin/calendar-mcp
~~~

The variable must already exist in the PicoClaw process environment. Credential variables and process-control variables such as `PATH`, `HOME`, `LD_PRELOAD`, `DYLD_*`, `PICO_PERSONAL_*` and `PICOCLAW_*` cannot be registered or passed through by name.

`--inherit-env` is available only as an explicit compatibility opt-in. It forwards the complete PicoClaw environment, potentially exposing unrelated provider tokens to that child process. Avoid it unless the MCP server cannot operate with the default baseline and explicit `--pass-env` values.

Credential changes apply when the MCP server process starts. Restart/reconnect that server after rotating or removing a value.

## Operational constraints

- Credential management is a local CLI operation; there is no HTTP endpoint for reading or changing secret values.
- `credentials list` displays references only, never values.
- Secret values are not included in tool arguments, approval previews, audit detail JSON or normal application logs.
- The wrapper uses stdin/stdout unchanged for MCP JSON-RPC and writes its own operational logs to stderr.
- Do not pass secret values in the wrapped command's arguments. Command arguments are visible to the process list; use registered environment references instead.
- The wrapper narrows accidental environment inheritance, but it does not restrict filesystem/network access of the MCP executable.
