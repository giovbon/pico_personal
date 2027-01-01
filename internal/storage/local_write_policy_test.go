package storage

import (
	"context"
	"testing"
	"time"
)

func TestLocalWritePolicyActionCanBeStoredAfterMigration(t *testing.T) {
	db, _, _ := openContentTestDB(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.sql.ExecContext(context.Background(),
		"INSERT INTO access_policies(id,principal,resource_type,resource_id,classification,action,effect,priority,conditions_json,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
		"local-write-rule", "admin", "document", nil, "normal", "local_write",
		"allow", 10, "{}", nil, now, now)
	if err != nil {
		t.Fatalf("persist local_write policy: %v", err)
	}
}
