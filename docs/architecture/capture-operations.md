# Capture health and retries

## Inspect capture state

The status command reports aggregate counts only; it does not reveal captured text, tool arguments, tool results, session identifiers or payloads:

~~~sh
go run ./cmd/pico-personal capture status
~~~

The counters are:
- **Pending:** encrypted events waiting for their next retry time.
- **Retrying:** events currently leased to a retry worker.
- **Failed:** events that reached the configured retry limit or could not be decrypted.
- **Resolved:** events that were successfully persisted and had their retry payload cleared.

## Retry due events

Run one bounded retry batch:

~~~sh
go run ./cmd/pico-personal capture retry --limit 20 --max-attempts 5
~~~

The default batch size is 20 and the default attempt limit is five. Initial failures are scheduled for retry after a short delay. Retry backoff grows exponentially and is capped at 15 minutes. Each claimed event has a two-minute lease. If the process exits while processing a batch, expired leases become eligible again.

After the retry limit is reached, an event becomes terminal (failed) and is not retried automatically. After fixing the underlying issue, an operator can explicitly reset terminal items and run another batch:

~~~sh
go run ./cmd/pico-personal capture retry --requeue-failed --limit 20 --max-attempts 5
~~~

Use --requeue-failed deliberately; it resets attempt counters for every terminal capture failure in the local database before the batch is run.

## Privacy and idempotency

A failed event's original JSON payload is encrypted with the local AES-256-GCM key. The retry row stores only a keyed opaque ID, event kind, status, counters, timestamps and a fixed error code. Raw error messages and event contents are not stored in plaintext columns or printed by the retry worker.

The event ID used for retry correlation is a keyed pseudonym. Replay uses the same event identity and existing idempotency constraints, so a retry does not create a duplicate interaction event or tool run.

When an after_tool result cannot be persisted, the hook continues to withhold the result from the model. A later successful retry records the event for owner-side history; it does not retroactively disclose that result to the model.

The retry queue currently handles persistence failures for hook.runtime_event and hook.after_tool. Malformed JSON-RPC input and runtime events that fail decoding are reported to hook diagnostics but are not replayed automatically.
