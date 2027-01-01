CREATE TABLE capture_failures (
    id TEXT PRIMARY KEY,
    event_kind TEXT NOT NULL,
    sealed_payload BLOB NOT NULL,
    encryption_key_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'retrying', 'failed', 'resolved')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    last_error_code TEXT NOT NULL,
    next_attempt_at TEXT NOT NULL,
    lease_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX capture_failures_due_idx
    ON capture_failures(status, next_attempt_at, lease_until);

CREATE INDEX capture_failures_updated_idx
    ON capture_failures(updated_at DESC);
