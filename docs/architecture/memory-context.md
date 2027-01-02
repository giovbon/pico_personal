# Optional memory context for PicoClaw

PicoPersonal can add relevant confirmed facts to the owner's Telegram questions before a model call. This is disabled by default. Enabling it permits disclosure of eligible normal facts to PicoClaw's configured model provider, including any fallbacks. Only enable this on a trusted single-owner deployment. Review the provider configuration and disable full request logging in PicoClaw. Other hooks and the provider can see an enriched request.

## Setup

1. Use the same database and master key for the API and hook. In the console, create a normal fact such as “Seguro do automóvel” and confirm it.
2. In the existing PicoPersonal [process hook](integrations.md#enabling-the-picoclaw-process-hook), keep the tool interceptors and add the LLM interceptors. The resulting property should look like this.

   ```json
   "intercept": ["before_llm", "after_llm", "before_tool", "approve_tool", "after_tool"]
   ```

3. Set these variables for the hook process. Replace the example numeric ID with your own private Telegram user ID. The hook needs no Telegram bot token for memory search.

   ```sh
   export PICO_PERSONAL_TELEGRAM_OWNER_ID=123456789
   export PICO_PERSONAL_CONTEXT_TOKENS=1024
   ```

4. For semantic matches, [install the local models](memory-search.md) and ensure both processes can read the same model files. Set `PICO_PERSONAL_EMBEDDING_MODEL` explicitly if they have different home directories. The API worker indexes facts in the background. The hook only encodes the short query locally. Without the model, search uses SQLite FTS5.
5. Restart PicoClaw. In the owner's private conversation, try “Qual é o seguro do automóvel?” or “Quando vence o seguro do carro?”. Check the owner audit view for `memory_context` and `external_model_disclosure`. A model may decide not to mention a retrieved fact.

Use `--context-tokens N` or `--embedding-model PATH` on the hook command to override the environment. Set the budget to zero and restart to disable enrichment. Removing both LLM interceptors also stops PicoClaw from forwarding model requests and responses to this process. Keep the tool interceptors enabled.

## Retrieval and privacy

- The hook accepts only top-level `runTurn` requests with agent, session, turn and model metadata. The trusted inbound channel must be `telegram`, chat type `direct`, and both sender and chat ID must match the configured owner. Group chats and side questions get no added facts.
- Only the latest user text is searched. Queries over 8,192 UTF-8 bytes and queries with recognized credentials, email or CPF are skipped. The same privacy detectors exclude suspect facts even when classified as normal. These heuristics have limited coverage. Never store credentials as memories.
- Current validity is the default. To select an earlier instant, start the message with `[em 2025-01-01]` (midnight UTC) or `[em 2025-01-01T18:00:00-03:00]`. The selector affects memory validity only. Authorization always uses the present time.
- Up to 12 distinct quoted terms are combined with OR. Common question words are skipped. Both local encoders use those terms without FTS quotation marks and keep the 0.40 minimum cosine score. The original question determines which ranking gets more weight. Vector scans share a 450 ms budget within the 750 ms retrieval deadline. Slow scans are discarded, leaving completed rankings and FTS5 available. The top 16 eligible candidates are considered. Only normal records with agent access set to `allow` can qualify. Pending, discarded and expired versions are excluded at the requested instant.
- Each fact must pass the agent's `memory_context` check for destination `agent` and `external_model_disclosure` for `external_model`, both with purpose `memory_context`. Policies use the same opaque resource references as the owner API. Unresolved approval requirements skip that fact without interrupting the conversation. Storage, policy or audit failures drop the added block. The retrieval deadline is 750 ms.
- The hook appends complete JSON records to the existing user message in the request copy. It keeps the system message, media, tools and options unchanged. The budget applies only to the added text, including the header and escaping. One UTF-8 byte counts as one budget unit, a conservative bound for byte-level BPE tokenizers. This is not a provider-specific token count. Oversized facts are skipped. A modified reply must fit PicoClaw's 1 MiB reader.
- PicoClaw rebuilds the request after tool calls. The hook reuses ranked IDs for up to ten minutes across matching iterations, capped at 64 entries. A change of turn, agent, session, message, topic, account or model changes the cache key. No fact bodies or access decisions are cached. Each iteration reloads eligible records and checks permissions again. Changes can remove a result immediately. Newly confirmed facts are normally discovered on the next turn.
- PicoPersonal debug logs record counts, duration, added bytes and cache hits. Avoid enabling verbose logging in the upstream runtime on private data.

## Verification

The integration was exercised against [PicoClaw v0.3.1](https://github.com/sipeed/picoclaw/tree/2cf030d2fd3b871d7ec17e3be34c24688aac76da/pkg/agent) using its actual process hook, a simulated Telegram inbound message and a local test provider. A tool call triggered a second iteration. Each provider request received one copy of the expected note. A group request and an unrelated next turn received none. Recheck these boundaries before enabling a different runtime version.

Run the regression suite and local latency benchmark from the PicoPersonal repository.

```sh
go test -race ./...
go test ./internal/capture -run '^$' -bench BenchmarkMemoryContext -benchmem
```

The benchmark uses 100 synthetic notes, three lexical matches, SQLite and both policy checks. An initial Linux amd64 run measured about 1.10 ms per uncached call and 1.03 ms per cached call. This excludes provider latency, Telegram, process startup and semantic scoring. Timings on target hardware may differ.
