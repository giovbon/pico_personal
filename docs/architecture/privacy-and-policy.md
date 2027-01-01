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

An explicit deny takes precedence over an allow. More specific policies override broader defaults only when they do not weaken a non-overridable secret restriction.

## Scoped authorization

The owner can authorize:
- one operation;
- one conversation/turn;
- one tool and action;
- a category of data for a bounded time;
- a standing rule.

Temporary grants have an expiry and a narrow scope. The system must show what will be disclosed or changed before an approval is accepted. A grant for local reading does not imply permission for external model disclosure.

Telegram approvals must be bound to the authenticated owner/chat identity, a specific operation digest and an expiry. They must not be reusable for a different payload.

## Administration

The authenticated owner can inspect all stored records, including encrypted sensitive content after local decryption. Secret values are masked by default and revealing one is separately audited.

Administrative access does not mean the LLM may access the same data.

## Audit and redaction

Audit events record principal, action, resource ID, decision, reason, destination and timestamp. They must not copy sensitive content or secret values.

Tool arguments and results must pass through redaction before being written to general-purpose logs. Sensitive payloads are stored only in their encrypted field.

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
