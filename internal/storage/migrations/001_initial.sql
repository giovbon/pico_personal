-- Initial PicoPersonal schema.
-- Sensitive and secret payloads must be encrypted by the application before
-- insertion. The CHECK constraints intentionally reject plaintext storage.

CREATE TABLE conversations (
    id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    external_chat_ref TEXT NOT NULL,
    external_thread_ref TEXT NOT NULL DEFAULT '',
    title TEXT,
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive')),
    sealed_metadata BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK(
        (classification = 'normal' AND sealed_metadata IS NULL AND encryption_key_id IS NULL)
        OR
        (classification = 'sensitive' AND title IS NULL
            AND sealed_metadata IS NOT NULL AND encryption_key_id IS NOT NULL)
    ),
    UNIQUE(channel, external_chat_ref, external_thread_ref)
);

CREATE INDEX conversations_updated_at_idx ON conversations(updated_at DESC);

CREATE TABLE interaction_events (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    turn_id TEXT NOT NULL,
    iteration INTEGER NOT NULL DEFAULT 0 CHECK(iteration >= 0),
    sequence INTEGER NOT NULL DEFAULT 0 CHECK(sequence >= 0),
    idempotency_key TEXT UNIQUE,
    event_type TEXT NOT NULL CHECK(event_type IN (
        'user_message', 'assistant_message', 'tool_call', 'tool_result',
        'turn_started', 'turn_finished', 'runtime_event', 'system_event'
    )),
    actor TEXT NOT NULL CHECK(actor IN ('user', 'assistant', 'tool', 'system')),
    content TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    sealed_payload BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    CHECK (
        (classification = 'normal' AND sealed_payload IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND content IS NULL
            AND metadata_json = '{}'
            AND sealed_payload IS NOT NULL
            AND encryption_key_id IS NOT NULL)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX interaction_events_conversation_idx
    ON interaction_events(conversation_id, created_at, sequence);
CREATE INDEX interaction_events_turn_idx
    ON interaction_events(turn_id, iteration, sequence);
CREATE INDEX interaction_events_type_idx
    ON interaction_events(event_type, created_at DESC);
CREATE INDEX interaction_events_classification_idx
    ON interaction_events(classification, agent_access, created_at DESC);

CREATE TABLE tool_runs (
    id TEXT PRIMARY KEY,
    conversation_id TEXT REFERENCES conversations(id) ON DELETE SET NULL,
    turn_id TEXT,
    source_event_id TEXT REFERENCES interaction_events(id) ON DELETE SET NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'requested', 'pending_approval', 'approved', 'running',
        'succeeded', 'failed', 'denied', 'cancelled'
    )),
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    arguments_json TEXT,
    result_text TEXT,
    sealed_payload BLOB,
    encryption_key_id TEXT,
    external_ref TEXT,
    approval_required INTEGER NOT NULL DEFAULT 0 CHECK(approval_required IN (0, 1)),
    approval_grant_id TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    CHECK (
        (classification = 'normal' AND sealed_payload IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND arguments_json IS NULL
            AND result_text IS NULL
            AND sealed_payload IS NOT NULL
            AND encryption_key_id IS NOT NULL)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX tool_runs_turn_idx ON tool_runs(turn_id, started_at);
CREATE INDEX tool_runs_name_idx ON tool_runs(tool_name, started_at DESC);
CREATE INDEX tool_runs_status_idx ON tool_runs(status, started_at DESC);

CREATE TABLE memories (
    id TEXT PRIMARY KEY,
    memory_type TEXT NOT NULL CHECK(memory_type IN (
        'fact', 'preference', 'decision', 'project', 'instruction', 'relationship', 'other'
    )),
    topic TEXT,
    content TEXT,
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK(state IN ('pending', 'confirmed', 'superseded', 'discarded')),
    confidence REAL CHECK(confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    valid_from TEXT,
    valid_until TEXT,
    superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
    source_event_id TEXT REFERENCES interaction_events(id) ON DELETE SET NULL,
    sealed_payload BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        (classification = 'normal' AND sealed_payload IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND topic IS NULL
            AND content IS NULL
            AND sealed_payload IS NOT NULL
            AND encryption_key_id IS NOT NULL)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX memories_active_idx ON memories(state, memory_type, valid_until);
CREATE INDEX memories_topic_idx ON memories(topic);
CREATE INDEX memories_source_idx ON memories(source_event_id);
CREATE INDEX memories_classification_idx ON memories(classification, agent_access, state);

CREATE TABLE memory_embeddings (
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    dimensions INTEGER NOT NULL CHECK(dimensions > 0),
    vector_format TEXT NOT NULL CHECK(vector_format IN ('fp16', 'fp32')),
    normalized INTEGER NOT NULL DEFAULT 1 CHECK(normalized IN (0, 1)),
    vector BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(memory_id, model_id, model_version),
    CHECK(
        (vector_format = 'fp16' AND length(vector) = dimensions * 2)
        OR
        (vector_format = 'fp32' AND length(vector) = dimensions * 4)
    )
);

CREATE INDEX memory_embeddings_model_idx
    ON memory_embeddings(model_id, model_version, dimensions, vector_format);

-- Sensitive embeddings are not generated in the initial version. A vector can
-- leak semantic information even when the corresponding text is encrypted.
CREATE TRIGGER memory_embeddings_require_normal
BEFORE INSERT ON memory_embeddings
WHEN (SELECT classification FROM memories WHERE id = NEW.memory_id) <> 'normal'
BEGIN
    SELECT RAISE(ABORT, 'embeddings are only allowed for normal memories');
END;

CREATE TRIGGER memory_embeddings_protect_update
BEFORE UPDATE OF classification ON memories
WHEN NEW.classification <> 'normal'
    AND EXISTS (SELECT 1 FROM memory_embeddings WHERE memory_id = OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'delete memory embeddings before changing classification');
END;

CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    title TEXT,
    folder TEXT,
    content TEXT,
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    content_hash TEXT,
    source_tool_run_id TEXT REFERENCES tool_runs(id) ON DELETE SET NULL,
    sealed_payload BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    CHECK (
        (classification = 'normal' AND sealed_payload IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND title IS NULL
            AND folder IS NULL
            AND content IS NULL
            AND sealed_payload IS NOT NULL
            AND encryption_key_id IS NOT NULL)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX documents_folder_idx ON documents(folder, updated_at DESC);
CREATE INDEX documents_updated_idx ON documents(updated_at DESC);
CREATE INDEX documents_classification_idx ON documents(classification, agent_access, deleted_at);

CREATE TABLE attachments (
    id TEXT PRIMARY KEY,
    document_id TEXT REFERENCES documents(id) ON DELETE SET NULL,
    storage_key TEXT NOT NULL UNIQUE,
    original_name TEXT,
    media_type TEXT,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    sha256 TEXT NOT NULL,
    content_encrypted INTEGER NOT NULL DEFAULT 0 CHECK(content_encrypted IN (0, 1)),
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    sealed_metadata BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    CHECK(
        (classification = 'normal' AND sealed_metadata IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND original_name IS NULL
            AND media_type IS NULL
            AND sealed_metadata IS NOT NULL
            AND encryption_key_id IS NOT NULL
            AND content_encrypted = 1)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX attachments_document_idx ON attachments(document_id);
CREATE INDEX attachments_hash_idx ON attachments(sha256);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    title TEXT,
    details TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK(status IN ('open', 'in_progress', 'completed', 'cancelled', 'archived')),
    due_at TEXT,
    completed_at TEXT,
    source_event_id TEXT REFERENCES interaction_events(id) ON DELETE SET NULL,
    classification TEXT NOT NULL DEFAULT 'normal'
        CHECK(classification IN ('normal', 'sensitive', 'secret')),
    agent_access TEXT NOT NULL DEFAULT 'allow'
        CHECK(agent_access IN ('allow', 'approval', 'deny')),
    sealed_payload BLOB,
    encryption_key_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        (classification = 'normal' AND sealed_payload IS NULL AND encryption_key_id IS NULL)
        OR
        (classification IN ('sensitive', 'secret')
            AND title IS NULL
            AND details IS NULL
            AND due_at IS NULL
            AND sealed_payload IS NOT NULL
            AND encryption_key_id IS NOT NULL)
    ),
    CHECK(classification <> 'secret' OR agent_access = 'deny')
);

CREATE INDEX tasks_status_due_idx ON tasks(status, due_at);
CREATE INDEX tasks_source_idx ON tasks(source_event_id);

CREATE TABLE access_policies (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    classification TEXT,
    action TEXT NOT NULL CHECK(action IN (
        'local_read', 'memory_context', 'external_model_disclosure',
        'tool_execute', 'tool_write', 'destructive_action', 'export', 'reveal_secret'
    )),
    effect TEXT NOT NULL CHECK(effect IN ('allow', 'deny', 'approval')),
    priority INTEGER NOT NULL DEFAULT 0,
    conditions_json TEXT NOT NULL DEFAULT '{}',
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX access_policies_lookup_idx
    ON access_policies(principal, resource_type, resource_id, action, priority DESC);

CREATE TABLE approval_grants (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    operation_digest TEXT,
    conversation_id TEXT REFERENCES conversations(id) ON DELETE SET NULL,
    turn_id TEXT,
    issued_by TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    revoked_at TEXT
);

CREATE INDEX approval_grants_expiry_idx ON approval_grants(expires_at, revoked_at);

CREATE TABLE audit_log (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id TEXT,
    decision TEXT NOT NULL CHECK(decision IN ('allow', 'deny', 'approval', 'success', 'failure')),
    reason TEXT,
    destination TEXT,
    operation_digest TEXT,
    conversation_id TEXT REFERENCES conversations(id) ON DELETE SET NULL,
    turn_id TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX audit_log_created_idx ON audit_log(created_at DESC);
CREATE INDEX audit_log_resource_idx ON audit_log(resource_type, resource_id, created_at DESC);

CREATE TABLE credential_refs (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    reference_name TEXT NOT NULL,
    secret_backend TEXT NOT NULL,
    external_key TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider, reference_name)
);

CREATE VIRTUAL TABLE interaction_events_fts USING fts5(
    content,
    content='interaction_events',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER interaction_events_fts_insert AFTER INSERT ON interaction_events
WHEN NEW.classification = 'normal' AND NEW.content IS NOT NULL
BEGIN
    INSERT INTO interaction_events_fts(rowid, content) VALUES (NEW.rowid, NEW.content);
END;

CREATE TRIGGER interaction_events_fts_update AFTER UPDATE ON interaction_events
BEGIN
    INSERT INTO interaction_events_fts(interaction_events_fts, rowid, content)
        SELECT 'delete', OLD.rowid, OLD.content
        WHERE OLD.classification = 'normal' AND OLD.content IS NOT NULL;
    INSERT INTO interaction_events_fts(rowid, content)
        SELECT NEW.rowid, NEW.content
        WHERE NEW.classification = 'normal' AND NEW.content IS NOT NULL;
END;

CREATE TRIGGER interaction_events_fts_delete AFTER DELETE ON interaction_events
WHEN OLD.classification = 'normal' AND OLD.content IS NOT NULL
BEGIN
    INSERT INTO interaction_events_fts(interaction_events_fts, rowid, content)
        VALUES ('delete', OLD.rowid, OLD.content);
END;

CREATE VIRTUAL TABLE memories_fts USING fts5(
    topic,
    content,
    content='memories',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER memories_fts_insert AFTER INSERT ON memories
WHEN NEW.classification = 'normal'
BEGIN
    INSERT INTO memories_fts(rowid, topic, content)
        VALUES (NEW.rowid, COALESCE(NEW.topic, ''), COALESCE(NEW.content, ''));
END;

CREATE TRIGGER memories_fts_update AFTER UPDATE ON memories
BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, topic, content)
        SELECT 'delete', OLD.rowid, COALESCE(OLD.topic, ''), COALESCE(OLD.content, '')
        WHERE OLD.classification = 'normal';
    INSERT INTO memories_fts(rowid, topic, content)
        SELECT NEW.rowid, COALESCE(NEW.topic, ''), COALESCE(NEW.content, '')
        WHERE NEW.classification = 'normal';
END;

CREATE TRIGGER memories_fts_delete AFTER DELETE ON memories
WHEN OLD.classification = 'normal'
BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, topic, content)
        VALUES ('delete', OLD.rowid, COALESCE(OLD.topic, ''), COALESCE(OLD.content, ''));
END;

CREATE VIRTUAL TABLE documents_fts USING fts5(
    title,
    folder,
    content,
    content='documents',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER documents_fts_insert AFTER INSERT ON documents
WHEN NEW.classification = 'normal' AND NEW.deleted_at IS NULL
BEGIN
    INSERT INTO documents_fts(rowid, title, folder, content)
        VALUES (NEW.rowid, COALESCE(NEW.title, ''), COALESCE(NEW.folder, ''), COALESCE(NEW.content, ''));
END;

CREATE TRIGGER documents_fts_update AFTER UPDATE ON documents
BEGIN
    INSERT INTO documents_fts(documents_fts, rowid, title, folder, content)
        SELECT 'delete', OLD.rowid, COALESCE(OLD.title, ''), COALESCE(OLD.folder, ''), COALESCE(OLD.content, '')
        WHERE OLD.classification = 'normal' AND OLD.deleted_at IS NULL;
    INSERT INTO documents_fts(rowid, title, folder, content)
        SELECT NEW.rowid, COALESCE(NEW.title, ''), COALESCE(NEW.folder, ''), COALESCE(NEW.content, '')
        WHERE NEW.classification = 'normal' AND NEW.deleted_at IS NULL;
END;

CREATE TRIGGER documents_fts_delete AFTER DELETE ON documents
WHEN OLD.classification = 'normal' AND OLD.deleted_at IS NULL
BEGIN
    INSERT INTO documents_fts(documents_fts, rowid, title, folder, content)
        VALUES ('delete', OLD.rowid, COALESCE(OLD.title, ''), COALESCE(OLD.folder, ''), COALESCE(OLD.content, ''));
END;

CREATE VIRTUAL TABLE tasks_fts USING fts5(
    title,
    details,
    content='tasks',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER tasks_fts_insert AFTER INSERT ON tasks
WHEN NEW.classification = 'normal'
BEGIN
    INSERT INTO tasks_fts(rowid, title, details)
        VALUES (NEW.rowid, COALESCE(NEW.title, ''), COALESCE(NEW.details, ''));
END;

CREATE TRIGGER tasks_fts_update AFTER UPDATE ON tasks
BEGIN
    INSERT INTO tasks_fts(tasks_fts, rowid, title, details)
        SELECT 'delete', OLD.rowid, COALESCE(OLD.title, ''), COALESCE(OLD.details, '')
        WHERE OLD.classification = 'normal';
    INSERT INTO tasks_fts(rowid, title, details)
        SELECT NEW.rowid, COALESCE(NEW.title, ''), COALESCE(NEW.details, '')
        WHERE NEW.classification = 'normal';
END;

CREATE TRIGGER tasks_fts_delete AFTER DELETE ON tasks
WHEN OLD.classification = 'normal'
BEGIN
    INSERT INTO tasks_fts(tasks_fts, rowid, title, details)
        VALUES ('delete', OLD.rowid, COALESCE(OLD.title, ''), COALESCE(OLD.details, ''));
END;
