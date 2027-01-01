# ADR 0003: Privacy is enforced by the backend

- Status: accepted
- Date: 2027-01-01

## Context

The owner needs unrestricted administrative inspection of local data while the LLM must receive only information permitted for a specific purpose and destination. Prompts cannot enforce this boundary.

## Decision

Implement a backend Policy Engine. Separate local retrieval from disclosure to an external model. Support normal, sensitive and secret classifications, allow/deny/approval decisions, expiring scoped grants and an audit trail.

Secret values are never included in LLM context. Sensitive and secret payloads must be encrypted at rest before sensitive persistence is enabled. If encryption is unavailable, sensitive writes fail closed.

## Consequences

- The LLM receives no direct SQLite or arbitrary filesystem access.
- Admin UI access and agent access are independent.
- Policy tests are release blockers.
- External-model providers and destinations must be identifiable during policy evaluation.
