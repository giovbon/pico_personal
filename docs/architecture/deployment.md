# PicoPersonal on Linux

## Start the owner console

Use Docker Compose v2 with BuildKit on Linux ARM64 or AMD64. Run these commands in the repository. The default installation starts only the API and the embedded console.

```sh
docker compose up -d --build --wait api
docker compose exec -T api cat /config/pico-personal/api.token
```

Open [the console](http://127.0.0.1:8787) and paste the token privately. For another machine, forward the port over SSH with `ssh -N -L 8787:127.0.0.1:8787 user@server`. Keep the API on loopback. The container listens on all interfaces internally, so keep unrelated services off this Compose network.

The API runs as UID 10001. The data volume holds SQLite and attachments. The config volume holds the master key and bearer token. Back up the master key separately and securely before importing real data. Keep both volumes during upgrades. Removing the config volume can make existing data unreadable. Back up workspace skills separately.

## Optional Telegram approvals

Create a dedicated second bot for approvals, disable its webhook and send it /start from the owner's private chat. Keep the main bot in PicoClaw. Set these values in a private .env file beside compose.yaml with mode 0600. Replace both placeholders.

```dotenv
PICO_PERSONAL_TELEGRAM_OWNER_ID=YOUR_NUMERIC_ID
PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN=YOUR_SECOND_BOT_TOKEN
```

```sh
docker compose --profile telegram up -d --build --wait
docker compose --profile telegram logs --tail 20 approvals
```

Only the approvals service receives the bot token in its environment. Telegram may receive private previews of operations. Follow the [approval guide](integrations.md#telegram-owner-approval-service) before enabling it.

## Connect an existing PicoClaw runtime

PicoClaw runs separately. Merge [the configuration fragment](../../examples/picoclaw.json) into its configuration, preserving existing servers, hooks and channels. It targets the v0.3.1 process hook and stdio MCP formats. Set the numeric owner ID in the hook environment. Restrict the Telegram channel to the owner. Keep the server alias `pico` and reserve its tool names exclusively for this binary.

For a native installation, adjust the two executable paths. Run the API, hook, MCP and approval processes against the same database, master key and attachment directory. Use the same XDG directories or explicit PICO_PERSONAL_DB, PICO_PERSONAL_KEY_FILE and PICO_PERSONAL_ATTACHMENTS values. Keep API credentials, bot credentials and file access outside the model's tools.

For a Compose installation, the equivalent fixed commands on the host are

```sh
docker compose -f /opt/pico_personal/compose.yaml exec -T api pico-personal hook --managed-tools mcp
docker compose -f /opt/pico_personal/compose.yaml exec -T api pico-personal mcp
```

Adjust the path. Expose these two commands via separate trusted launchers that accept no user arguments, preserve stdin/stdout and run with fixed paths and environment. Point the hook command array and MCP command at the corresponding launcher and remove the MCP args. Keep the Compose project and launchers outside the agent's writable workspace. Never grant the agent Docker socket access or an unrestricted privileged shell. The MCP process trusts its local client. The private-chat identity check runs in the hook, so keep all three interceptors enabled.

By default the hook and tool check approvals independently. Managed mode delegates the write decision to the local adapter after resolving the target. The hook still checks the owner, private chat and policy. Explicit hook approval rules block delegation. Sensitive result disclosure can still require a separate decision. Legacy command integrations can use `--managed-tools yaml` only when the exact nine [catalog commands](../../examples/tools.yaml) are exclusively controlled by the operator.

Test with a new disposable note from the owner's private chat. Reject the first request and check that the note is absent. Repeat, approve once and read back the note. Verify that groups and other senders cannot trigger a managed write. Check both services' logs if a request expires.

## Skills and private search

Use Skills to create a disabled skill, edit its YAML header and instructions, then activate it. Activation switches SKILL.md.disabled to SKILL.md inside the skill directory. Existing files require a matching revision. Review instructions before enabling them. To share skills with PicoClaw, set PICO_SKILLS_VOLUME to the absolute path of its workspace/skills directory before starting Compose. The default named volume is isolated. Use an existing directory owned by UID 10001 and ensure the loader can read owner-only files. Native deployments use PICO_PERSONAL_SKILLS_DIR. Reload PicoClaw if needed.

Set PICO_INBOX_VOLUME to a dedicated directory of files for import. It is mounted read-only at /incoming. Avoid mounting an entire home directory.

Pesquisa privada performs a literal, case-insensitive scan of sensitive records in batches of 50. Each record requires local read permission before decryption. The owner sees sanitized excerpts from documents, tasks, pending or confirmed memories, interaction events and attachment metadata. Secret records and binary contents are excluded. Search terms travel in a POST body and no plaintext search index is created. Clear results after use.
