# Privacy and policy model

## Goal

Privacy must protect personal information without making ordinary agent use cumbersome. The policy engine is enforced by PicoPersonal services; prompts and model instructions are not security boundaries.

## Principals

- admin: authenticated owner using the web application or an explicitly trusted local administrative interface;
- agent: the LLM-driven assistant;
- tool:<name>: a named integration acting through the tool gateway;
- system: trusted internal service code.

The agent never receives direct SQLite, arbitrary filesystem or credential-vault access.

## Data classification

- normal: ordinary project, preference, decision and document data;
- sensitive: private personal, financial, health or otherwise confidential data;
- secret: passwords, API tokens, private keys and equivalent authentication material.

Secret values are never eligible for LLM context. The agent may receive a non-sensitive reference or status, and a trusted tool adapter may inject the secret directly into the downstream operation.

Sensitive and secret payloads must be encrypted at rest before they are accepted by the persistence API. Platform chat identifiers should be represented by keyed opaque references for correlation; raw identifiers must not become searchable profile data. Plaintext copies must not be written to FTS, logs, audit metadata, crash reports or analytics.

## Actions and destinations

Policy evaluation distinguishes at least:
- local_read;
- local_write (authenticated owner-local administration only; not an agent tool permission);
- memory_context;
- external_model_disclosure;
- tool_execute;
- tool_write;
- destructive_action;
- export;
- reveal_secret.

Local retrieval is not equivalent to external disclosure. A record may be usable by a local operation but not be sent to an external model.

## Decisions

A policy decision is allow, deny or approval_required.

Defaults:
- normal records: allow relevant local retrieval and agent context;
- sensitive records: local use follows the configured policy; disclosure to an external model requires approval unless a narrowly scoped standing grant exists;
- secrets: deny LLM access unconditionally;
- high-impact actions such as sending email, permanent deletion or changing external records require explicit confirmation unless the owner configures a narrower trusted automation rule.

An explicit deny takes precedence over every allow, regardless of priority or specificity. If there is no explicit deny, the most specific matching rule is selected; priority is the tie-breaker, followed by the more restrictive effect. Conditions can further constrain destination, purpose and tool. Secret values are never accessible to the agent, even if a permissive rule is accidentally inserted. Only the separate reveal_secret action can expose a secret, and that action is approval-gated by default.

The implementation records every policy decision. Audit records contain identifiers, action, classification, a one-way operation digest and a short reason; they must not contain prompts, message bodies, tool arguments, credentials or sensitive content. Sensitive resource IDs and destinations are omitted from the audit row. Operation digests are SHA-256 hashes of deterministically serialized operation data.

## Scoped authorization

The owner can authorize:
- one operation;
- one conversation/turn;
- one tool and action;
- a category of data for a bounded time;
- a standing rule.

Temporary grants have an expiry and a narrow scope. The system must show what will be disclosed or changed before an approval is accepted. A grant for local reading does not imply permission for external model disclosure.

The initial approval-grant implementation is deliberately narrower: a grant is bound to one principal, one SHA-256 operation digest, an action/resource scope, optional conversation and turn IDs, and a maximum 15-minute expiry. Consumption is atomic and one-time; replay, expiry, revocation, another principal, conversation, turn, or payload does not authorize the operation. Broader standing permissions must be explicit policy rules, not long-lived grants.

Telegram approvals must be bound to the authenticated owner/chat identity, a specific operation digest and an expiry. They must not be reusable for a different payload. The API caller must derive principal identity from an authenticated server-side session or trusted adapter; it must never accept principal/issuer values from the LLM or arbitrary user-supplied tool arguments. The local HTTP API uses a separate 256-bit bearer token, binds to loopback by default, and derives the admin principal only after token validation. Remote binding requires explicit opt-in and TLS/access controls from a trusted reverse proxy. Content routes exclude secret records.

Managed [system backups](backup-restore.md#owner-console) contain the full database and stored blobs. The owner token permits requesting and confirming operations, so keep it private. Each confirmation is single-use and bound to the operation, destination and, for recovery, the source archive digest. The server checks local read and write access and evaluates sensitive `export` policy for `backup` with destination `local_backup`. When approval is required, the confirmed operation obtains and consumes a scoped grant. A policy denial blocks execution. HTTP responses never carry archive contents.

## Administration

The authenticated owner can inspect all stored records, including encrypted sensitive content after local decryption. Secret values are masked by default and revealing one is separately audited.

Administrative access does not mean the LLM may access the same data.

The Policy Engine is connected to PicoClaw's `before_tool`, `approve_tool` and `after_tool` process-hook stages. The actual authorization boundary is `approve_tool`, which runs before the tool executes. When policy requires human approval, the hook stores the exact operation encrypted, waits for the owner decision from the Telegram approval service, verifies a keyed HMAC proof, issues a digest-bound one-operation grant and immediately consumes it. Invalid, missing, expired, replayed or mismatched decisions fail closed.

The Telegram service uses a separate bot token and accepts callbacks only from the configured numeric owner ID in that bot's private chat. The callback data contains only an opaque request ID. Requests expire, state transitions are atomic and audited, and the HMAC proof prevents a direct SQLite status edit from forging an approval. The approval preview may contain sensitive personal data from tool arguments; Telegram is an external cloud service, so this disclosure must be explicitly accepted by the owner. Secrets/credentials are not eligible for approval and must not be sent to Telegram.

After execution, `after_tool` evaluates disclosure of tool results to the model. Sensitive text results require a separate Telegram approval bound to the exact output digest before they can reach the model. The Telegram preview shows the full tool arguments and full text result; if that preview cannot fit completely, the result remains withheld. Secrets are never eligible for approval, and media/artifact results remain withheld until the owner can inspect their actual content. Unapproved or invalid disclosures are replaced with a generic withheld response and user-facing text/media are removed. Sensitive outputs are captured encrypted before any disclosure decision.

## Audit and redaction

Audit events record principal, action, resource ID, decision, reason, destination and timestamp. They must not copy sensitive content or secret values. The implementation omits sensitive resource identifiers and destinations and records only a one-way operation digest for correlation.

Tool arguments and results must pass through redaction before being written to general-purpose logs. Sensitive payloads are stored only in their encrypted field. The authenticated `/api/v1/audit` view exposes only allowlisted metadata, drops raw JSON details and conversation/turn identifiers, and fails closed by omitting resource IDs and destinations unless the entry explicitly identifies normal-classification data. Free-text reason and destination fields are redacted for credentials and high-confidence personal identifiers.

## Cryptographic requirements

- Use authenticated encryption (AEAD), with a versioned key ID and nonce per payload.
- The initial local keyring uses AES-256-GCM and binds ciphertext to an entity type and record ID through associated data.
- The CLI command `pico-personal security init-key` creates or loads the master key outside SQLite. On Unix-like systems, the key file is created with mode 0600 and the key directory must be 0700 or stricter.
- Store encryption keys outside SQLite.
- Support key rotation and backup/restore procedures.
- Never invent a home-grown cryptographic format.
- Prefer a well-reviewed Go cryptography implementation and document recovery requirements before enabling sensitive persistence.
- If no encryption key is available, fail closed for sensitive/secret writes instead of silently storing plaintext.

## Operational limitations

A self-hosted database does not protect data from host root access, compromised backups, malicious plugins or a compromised application process. Network exposure requires authenticated web access, TLS through a trusted reverse proxy or tunnel, and restricted administrative endpoints.


## MCP credential storage and injection

MCP credentials are not memory records and are never inserted into model-visible tool arguments. The local CLI writes them to a dedicated credential_values table encrypted with the AES-256-GCM keyring; credential_refs contains only the provider alias and environment variable name. Credential-management values are never exposed through the HTTP API.

A stdio MCP server should be configured to launch through pico-personal credentials exec-mcp. The wrapper resolves only the references for that server alias and places the decrypted values in the child process environment. The default child environment is filtered to a small OS baseline; other parent variables require explicit --pass-env or the broader, discouraged --inherit-env opt-in.

Do not inject a secret in the PicoClaw before_tool hook. The runtime executes the before-tool interception before the approval stage, so a modified call would carry the secret into the approval path. The credential wrapper leaves tool arguments unchanged and supplies the secret only to the matching MCP process after PicoClaw's normal approval flow.

The configured MCP executable must be trusted: it can read its own environment and runs as the same OS user as PicoPersonal/PicoClaw. The wrapper narrows accidental environment inheritance; it is not a process sandbox and does not restrict filesystem or network access.
