#!/bin/sh
set -eu

fail() {
    echo "picoclaw: $*" >&2
    exit 1
}

: "${PICO_PERSONAL_TELEGRAM_OWNER_ID:?PICO_PERSONAL_TELEGRAM_OWNER_ID is required}"
case "$PICO_PERSONAL_TELEGRAM_OWNER_ID" in
    ''|0*|*[!0-9]*) fail "PICO_PERSONAL_TELEGRAM_OWNER_ID must be a positive numeric user ID" ;;
esac
: "${PICOCLAW_TELEGRAM_BOT_TOKEN:?PICOCLAW_TELEGRAM_BOT_TOKEN is required}"
case "$PICOCLAW_TELEGRAM_BOT_TOKEN" in
    *:*) ;;
    *) fail "PICOCLAW_TELEGRAM_BOT_TOKEN must use the Telegram bot token format" ;;
esac
: "${PICOCLAW_MODEL_API_KEY:?PICOCLAW_MODEL_API_KEY is required}"
[ "$PICOCLAW_MODEL_API_KEY" != "YOUR_MODEL_API_KEY" ] || fail "replace the PICOCLAW_MODEL_API_KEY placeholder"

PICOCLAW_MODEL_PROVIDER="${PICOCLAW_MODEL_PROVIDER:-openrouter}"
PICOCLAW_MODEL_NAME="${PICOCLAW_MODEL_NAME:-openai/gpt-5.4}"
PICOCLAW_MODEL_API_BASE="${PICOCLAW_MODEL_API_BASE:-https://openrouter.ai/api/v1}"
PICOCLAW_TOOL_SCHEMA_TRANSFORM="${PICOCLAW_TOOL_SCHEMA_TRANSFORM:-}"
PICOCLAW_HOME="${PICOCLAW_HOME:-/var/lib/picoclaw}"
PICOCLAW_CONFIG="${PICOCLAW_CONFIG:-$PICOCLAW_HOME/config.json}"
export PICOCLAW_HOME PICOCLAW_CONFIG
config_dir=$(dirname "$PICOCLAW_CONFIG")

mkdir -p "$PICOCLAW_HOME/workspace" "$config_dir"
umask 077

printf '%s' "$PICOCLAW_TELEGRAM_BOT_TOKEN" > "$config_dir/telegram_bot.token"
printf '%s' "$PICOCLAW_MODEL_API_KEY" > "$config_dir/model_api.key"
chmod 600 "$config_dir/telegram_bot.token" "$config_dir/model_api.key"

tmp="$config_dir/.config.json.tmp"
jq -n \
    --arg owner "$PICO_PERSONAL_TELEGRAM_OWNER_ID" \
    --arg provider "$PICOCLAW_MODEL_PROVIDER" \
    --arg model "$PICOCLAW_MODEL_NAME" \
    --arg api_base "$PICOCLAW_MODEL_API_BASE" \
    --arg tool_schema_transform "$PICOCLAW_TOOL_SCHEMA_TRANSFORM" \
    -f /etc/picoclaw/config.jq > "$tmp"
chmod 600 "$tmp"
mv "$tmp" "$PICOCLAW_CONFIG"

rm -f "$PICOCLAW_HOME/.picoclaw.pid"

# Credentials now live in private files resolved by PicoClaw. Do not expose
# them to the hook/MCP subprocesses or other inherited environments.
unset PICOCLAW_TELEGRAM_BOT_TOKEN PICOCLAW_MODEL_API_KEY \
    PICOCLAW_MODEL_PROVIDER PICOCLAW_MODEL_NAME PICOCLAW_MODEL_API_BASE

exec picoclaw gateway "$@"
