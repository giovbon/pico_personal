-- Policy evaluation and approval grants are consulted on access paths.
-- These indexes keep matching bounded as policy/audit history grows.
CREATE INDEX access_policies_resolution_idx
    ON access_policies(
        principal, resource_type, action, classification,
        resource_id, priority DESC, expires_at
    );

CREATE INDEX approval_grants_lookup_idx
    ON approval_grants(
        principal, operation_digest, expires_at, conversation_id,
        turn_id, consumed_at, revoked_at
    );
