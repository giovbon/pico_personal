CREATE TABLE access_policies_new (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    classification TEXT,
    action TEXT NOT NULL CHECK(action IN (
        'local_read', 'local_write', 'memory_context', 'external_model_disclosure',
        'tool_execute', 'tool_write', 'destructive_action', 'export', 'reveal_secret'
    )),
    effect TEXT NOT NULL CHECK(effect IN ('allow', 'deny', 'approval')),
    priority INTEGER NOT NULL DEFAULT 0,
    conditions_json TEXT NOT NULL DEFAULT '{}',
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT INTO access_policies_new(
    id, principal, resource_type, resource_id, classification, action,
    effect, priority, conditions_json, expires_at, created_at, updated_at
)
SELECT
    id, principal, resource_type, resource_id, classification, action,
    effect, priority, conditions_json, expires_at, created_at, updated_at
FROM access_policies;

DROP TABLE access_policies;
ALTER TABLE access_policies_new RENAME TO access_policies;

CREATE INDEX access_policies_lookup_idx
    ON access_policies(principal, resource_type, resource_id, action, priority DESC);
