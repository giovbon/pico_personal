CREATE TABLE credential_values (
    credential_ref_id TEXT PRIMARY KEY
        REFERENCES credential_refs(id) ON DELETE CASCADE,
    sealed_value BLOB NOT NULL,
    encryption_key_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX credential_refs_provider_idx
    ON credential_refs(provider, reference_name);
