-- Idempotency ledger for append-only daily log entries.
CREATE TABLE daily_log_entries (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

CREATE INDEX daily_log_entries_document_idx
    ON daily_log_entries(document_id, created_at DESC);
