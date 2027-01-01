# ADR 0002: SQLite as the local source of truth

- Status: accepted
- Date: 2027-01-01

## Context

The target is a single-user self-hosted deployment with modest hardware and a preference for minimal operational dependencies. A dedicated vector database or graph database would add deployment and backup complexity.

## Decision

Use SQLite for structured records and FTS5 for lexical search. Store Markdown documents in SQLite and binary attachments in an application-managed local directory. Store locally generated embeddings in SQLite BLOBs with explicit model, dimension and format metadata.

FP16 is a candidate vector format because it uses half the payload bytes of FP32. It becomes the default only after retrieval-quality and performance benchmarks against FP32.

## Consequences

- One database and a managed attachment directory form the backup unit.
- Search, temporal filtering and policy checks can run locally.
- The schema must be versioned and migrations must be tested.
- Large attachment binaries do not need to be embedded in SQLite.
