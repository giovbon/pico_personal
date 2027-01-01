package capture

import (
	"context"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestSensitiveToolResultRequiresTelegramApprovalBeforeModelDisclosure(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}
	manager, err := approval.NewManager(db, recorder.keyring, engine, 5*time.Second)
	if err != nil {
		t.Fatalf("approval.NewManager() error = %v", err)
	}

	base := policyTestPayload("read_newsletters", map[string]any{"query": "unread"})
	payload := afterToolPayload{
		Meta: base.Meta, Context: base.Context,
		Tool: "read_newsletters",
		Arguments: map[string]any{"query": "unread"},
		Result: &hookToolResult{
			ForLLM: "Invoice from Example Ltd. Contact pessoa@example.com about the outstanding amount.",
			ForUser: "Found one relevant newsletter.",
		},
	}
	type result struct {
		allowed bool
		reason string
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		allowed, reason, callErr := recorder.AuthorizeAfterTool(
			context.Background(), engine, manager, payload,
		)
		resultCh <- result{allowed: allowed, reason: reason, err: callErr}
	}()

	var pending storage.ApprovalRequestRecord
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		items, listErr := db.ListApprovalRequestsForNotification(context.Background(), time.Now(), 0, 10)
		if listErr != nil {
			t.Fatalf("list approval requests: %v", listErr)
		}
		if len(items) > 0 {
			pending = items[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pending.ID == "" {
		t.Fatal("sensitive result did not create a Telegram approval request")
	}
	if pending.Action != string(policy.ActionExternalModelDisclosure) ||
		pending.ResourceType != "tool_result" || pending.Tool != "read_newsletters" ||
		pending.Classification != "sensitive" {
		t.Fatalf("disclosure approval request = %+v", pending)
	}

	approvedAt := time.Now().UTC()
	proof, err := recorder.keyring.Token(
		"approval-decision:"+pending.ID,
		"approved|telegram_owner|"+pending.OperationDigest+"|"+approvedAt.Format("2006-01-02T15:04:05.000000000Z07:00"),
	)
	if err != nil {
		t.Fatalf("create approval proof: %v", err)
	}
	decided, err := db.DecideApprovalRequest(
		context.Background(), pending.ID, "approved", "telegram_owner",
		"audit_test_disclosure_approval", proof, pending.OperationDigest, approvedAt,
	)
	if err != nil {
		t.Fatalf("approve disclosure request: %v", err)
	}
	if !decided {
		t.Fatal("owner decision did not approve disclosure request")
	}
	select {
	case got := <-resultCh:
		if got.err != nil {
			t.Fatalf("AuthorizeAfterTool() error = %v", got.err)
		}
		if !got.allowed {
			t.Fatalf("sensitive disclosure remained blocked after approval: %s", got.reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disclosure manager did not resume after owner approval")
	}
}

func TestSecretAndUnpreviewableMediaNeverCreateApprovalRequest(t *testing.T) {
	tests := []struct {
		name string
		result *hookToolResult
	}{
		{
			name: "secret output",
			result: &hookToolResult{ForLLM: "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"},
		},
		{
			name: "media output",
			result: &hookToolResult{ForLLM: "Private image generated", Media: []string{"media://private-image"}},
		},
		{
			name: "artifact output",
			result: &hookToolResult{ForLLM: "Private artifact ready", ArtifactTags: []string{"artifact://private-document"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder, db, _, _ := newTestRecorder(t)
			engine, err := policy.NewEngine(db)
			if err != nil {
				t.Fatalf("policy.NewEngine() error = %v", err)
			}
			manager, err := approval.NewManager(db, recorder.keyring, engine, 2*time.Second)
			if err != nil {
				t.Fatalf("approval.NewManager() error = %v", err)
			}
			base := policyTestPayload("read_note", map[string]any{"note_id": "note-sensitive"})
			payload := afterToolPayload{
				Meta: base.Meta, Context: base.Context,
				Tool: "read_note", Arguments: map[string]any{"note_id": "note-sensitive"},
				Result: test.result,
			}
			allowed, _, err := recorder.AuthorizeAfterTool(context.Background(), engine, manager, payload)
			if err != nil {
				t.Fatalf("AuthorizeAfterTool() error = %v", err)
			}
			if allowed {
				t.Fatal("secret or unpreviewable media output was disclosed")
			}
			requests, err := db.ListApprovalRequestsForNotification(context.Background(), time.Now(), 0, 10)
			if err != nil {
				t.Fatalf("list approval requests: %v", err)
			}
			if len(requests) != 0 {
				t.Fatalf("secret/media output created an approval request: %+v", requests)
			}
		})
	}
}
