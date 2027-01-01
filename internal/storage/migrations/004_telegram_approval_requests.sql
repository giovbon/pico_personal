-- Durable owner approval requests. Operation arguments are never stored as plaintext.
CREATE TABLE approval_requests (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN (
        'local_read', 'memory_context', 'external_model_disclosure',
        'tool_execute', 'tool_write', 'destructive_action', 'export', 'reveal_secret'
    )),
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    classification TEXT NOT NULL CHECK(classification IN ('normal', 'sensitive')),
    destination TEXT,
    purpose TEXT,
    tool TEXT,
    operation_digest TEXT NOT NULL CHECK(length(operation_digest) = 64),
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    turn_id TEXT,
    sealed_operation BLOB NOT NULL,
    encryption_key_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_proof TEXT,
    notification_attempted_at TEXT,
    telegram_message_id INTEGER,
    CHECK (
        (status = 'pending' AND decided_at IS NULL AND decided_by IS NULL AND decision_proof IS NULL)
        OR
        (status IN ('approved', 'rejected') AND decided_at IS NOT NULL
            AND decided_by IS NOT NULL AND decision_proof IS NOT NULL)
        OR
        (status IN ('expired', 'cancelled') AND decided_at IS NOT NULL
            AND decided_by IS NOT NULL AND decision_proof IS NULL)
    )
);

CREATE INDEX approval_requests_pending_idx
    ON approval_requests(status, expires_at, notification_attempted_at);

CREATE INDEX approval_requests_digest_idx
    ON approval_requests(operation_digest, created_at DESC);
