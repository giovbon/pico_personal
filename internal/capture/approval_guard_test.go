package capture

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestTelegramApprovalCreatesEncryptedRequestAndConsumesExactGrant(t *testing.T) {
	recorder, db, _, path := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}
	manager, err := approval.NewManager(db, recorder.keyring, engine, 5*time.Second)
	if err != nil {
		t.Fatalf("approval.NewManager() error = %v", err)
	}
	payload := policyTestPayload("save_note", map[string]any{
		"title": "approval integration test",
		"content": "very distinct content that must only be stored encrypted",
	})
	request, operation, err := recorder.buildToolPolicyRequest(context.Background(), payload)
	if err != nil {
		t.Fatalf("buildToolPolicyRequest() error = %v", err)
	}

	type result struct {
		allowed bool
		reason string
		err error
	}
	resultCh := make(chan result, 1)
	go func() {
		allowed, reason, callErr := manager.Authorize(context.Background(), request, operation)
		resultCh <- result{allowed: allowed, reason: reason, err: callErr}
	}()

	var pendingID string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		requests, listErr := db.ListApprovalRequestsForNotification(
			context.Background(), time.Now().UTC(), 0, 10,
		)
		if listErr != nil {
			t.Fatalf("ListApprovalRequestsForNotification() error = %v", listErr)
		}
		if len(requests) > 0 {
			pendingID = requests[0].ID
			if requests[0].Status != "pending" || requests[0].OperationDigest != request.OperationDigest {
				t.Fatalf("pending request = %+v", requests[0])
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pendingID == "" {
		t.Fatal("manager did not persist a pending approval request")
	}

	localDB, err := sql.Open("sqlite", filepath.Join(filepath.Dir(path), "capture.db"))
	if err != nil {
		t.Fatalf("open database for plaintext check: %v", err)
	}
	defer localDB.Close()
	var sealed []byte
	var digest string
	if err := localDB.QueryRow(
		"SELECT sealed_operation, operation_digest FROM approval_requests WHERE id = ?",
		pendingID,
	).Scan(&sealed, &digest); err != nil {
		t.Fatalf("read encrypted approval request: %v", err)
	}
	if len(sealed) == 0 || strings.Contains(string(sealed), "very distinct content") {
		t.Fatal("approval arguments were not stored as ciphertext")
	}
	if digest != request.OperationDigest {
		t.Fatalf("stored digest = %q, want %q", digest, request.OperationDigest)
	}

	approvedAt := time.Now().UTC()
	approvedProof, err := recorder.keyring.Token(
		"approval-decision:"+pendingID,
		"approved|telegram_owner|"+request.OperationDigest+"|"+approvedAt.Format("2006-01-02T15:04:05.000000000Z07:00"),
	)
	if err != nil {
		t.Fatalf("create approval proof: %v", err)
	}
	decided, err := db.DecideApprovalRequest(
		context.Background(), pendingID, "approved", "telegram_owner", "audit_test_approved", approvedProof, request.OperationDigest, approvedAt,
	)
	if err != nil {
		t.Fatalf("DecideApprovalRequest() error = %v", err)
	}
	if !decided {
		t.Fatal("owner approval did not change the pending request")
	}
	replayedAt := time.Now().UTC()
	replayedProof, err := recorder.keyring.Token(
		"approval-decision:"+pendingID,
		"rejected|telegram_owner|"+request.OperationDigest+"|"+replayedAt.Format("2006-01-02T15:04:05.000000000Z07:00"),
	)
	if err != nil {
		t.Fatalf("create replay proof: %v", err)
	}
	decidedAgain, err := db.DecideApprovalRequest(
		context.Background(), pendingID, "rejected", "telegram_owner", "audit_test_replay", replayedProof, request.OperationDigest, replayedAt,
	)
	if err != nil {
		t.Fatalf("replayed DecideApprovalRequest() error = %v", err)
	}
	if decidedAgain {
		t.Fatal("a second callback changed an already-approved request")
	}

	select {
	case got := <-resultCh:
		if got.err != nil {
			t.Fatalf("Manager.Authorize() error = %v", got.err)
		}
		if !got.allowed {
			t.Fatalf("Manager.Authorize() allowed=false, reason=%q", got.reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manager did not resume after the owner decision")
	}

	grants, err := db.ListApplicableApprovalGrants(
		context.Background(), policy.PrincipalAgent, request.OperationDigest,
		request.ConversationID, request.TurnID, time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("ListApplicableApprovalGrants() error = %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("approval grant was not consumed atomically: %+v", grants)
	}
}

func TestTelegramApprovalRejectionAndExpiryFailClosed(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		recorder, db, _, _ := newTestRecorder(t)
		engine, err := policy.NewEngine(db)
		if err != nil {
			t.Fatalf("policy.NewEngine() error = %v", err)
		}
		manager, err := approval.NewManager(db, recorder.keyring, engine, 3*time.Second)
		if err != nil {
			t.Fatalf("approval.NewManager() error = %v", err)
		}
		request, operation, err := recorder.buildToolPolicyRequest(
			context.Background(),
			policyTestPayload("append_note", map[string]any{"content": "append rejected"}),
		)
		if err != nil {
			t.Fatalf("buildToolPolicyRequest() error = %v", err)
		}
		resultCh := make(chan bool, 1)
		go func() {
			allowed, _, _ := manager.Authorize(context.Background(), request, operation)
			resultCh <- allowed
		}()
		var id string
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			items, listErr := db.ListApprovalRequestsForNotification(context.Background(), time.Now(), 0, 10)
			if listErr != nil {
				t.Fatalf("list approval requests: %v", listErr)
			}
			if len(items) > 0 {
				id = items[0].ID
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if id == "" {
			t.Fatal("approval request was not created")
		}
		rejectedAt := time.Now().UTC()
		rejectedProof, err := recorder.keyring.Token(
			"approval-decision:"+id,
			"rejected|telegram_owner|"+request.OperationDigest+"|"+rejectedAt.Format("2006-01-02T15:04:05.000000000Z07:00"),
		)
		if err != nil {
			t.Fatalf("create rejection proof: %v", err)
		}
		if _, err := db.DecideApprovalRequest(context.Background(), id, "rejected", "telegram_owner", "audit_test_reject", rejectedProof, request.OperationDigest, rejectedAt); err != nil {
			t.Fatalf("reject approval request: %v", err)
		}
		select {
		case allowed := <-resultCh:
			if allowed {
				t.Fatal("rejected operation was authorized")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("manager did not observe rejection")
		}
	})

	t.Run("expired", func(t *testing.T) {
		recorder, db, _, _ := newTestRecorder(t)
		engine, err := policy.NewEngine(db)
		if err != nil {
			t.Fatalf("policy.NewEngine() error = %v", err)
		}
		manager, err := approval.NewManager(db, recorder.keyring, engine, 80*time.Millisecond)
		if err != nil {
			t.Fatalf("approval.NewManager() error = %v", err)
		}
		request, operation, err := recorder.buildToolPolicyRequest(
			context.Background(),
			policyTestPayload("save_note", map[string]any{"content": "expire this"}),
		)
		if err != nil {
			t.Fatalf("buildToolPolicyRequest() error = %v", err)
		}
		allowed, _, err := manager.Authorize(context.Background(), request, operation)
		if err != nil {
			t.Fatalf("Manager.Authorize() error = %v", err)
		}
		if allowed {
			t.Fatal("request without owner decision was authorized")
		}
		items, err := db.ListApprovalRequestsForNotification(context.Background(), time.Now().Add(time.Hour), 0, 10)
		if err != nil {
			t.Fatalf("list expired request: %v", err)
		}
		if len(items) != 0 {
			t.Fatalf("expired request was still eligible for notification: %+v", items)
		}
	})
}

func TestAuthorizeToolAllowsReadButDeniesWriteWithoutApprovalManager(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}

	allowed, _, err := recorder.AuthorizeTool(
		context.Background(), engine, nil,
		policyTestPayload("read_note", map[string]any{"note_id": "note-1"}),
	)
	if err != nil || !allowed {
		t.Fatalf("read tool allowed=%v error=%v, want allowed", allowed, err)
	}
	allowed, _, err = recorder.AuthorizeTool(
		context.Background(), engine, nil,
		policyTestPayload("save_note", map[string]any{"content": "must remain blocked"}),
	)
	if err != nil {
		t.Fatalf("write policy evaluation error = %v", err)
	}
	if allowed {
		t.Fatal("write was allowed without a Telegram approval manager or matching grant")
	}
}


func TestTelegramApprovalRejectsForgedProofAndChangedDigest(t *testing.T) {
	recorder, db, _, _ := newTestRecorder(t)
	engine, err := policy.NewEngine(db)
	if err != nil {
		t.Fatalf("policy.NewEngine() error = %v", err)
	}
	manager, err := approval.NewManager(db, recorder.keyring, engine, 3*time.Second)
	if err != nil {
		t.Fatalf("approval.NewManager() error = %v", err)
	}
	request, operation, err := recorder.buildToolPolicyRequest(
		context.Background(),
		policyTestPayload("save_note", map[string]any{"content": "forged approval should not execute"}),
	)
	if err != nil {
		t.Fatalf("buildToolPolicyRequest() error = %v", err)
	}
	type authorization struct {
		allowed bool
		err error
	}
	resultCh := make(chan authorization, 1)
	go func() {
		allowed, _, callErr := manager.Authorize(context.Background(), request, operation)
		resultCh <- authorization{allowed: allowed, err: callErr}
	}()

	var pending storage.ApprovalRequestRecord
	deadline := time.Now().Add(2 * time.Second)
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
		t.Fatal("manager did not create an approval request")
	}

	now := time.Now().UTC()
	changedDigestAccepted, err := db.DecideApprovalRequest(
		context.Background(), pending.ID, "approved", "telegram_owner", "audit_wrong_digest",
		"forged-proof", strings.Repeat("0", 64), now,
	)
	if err != nil {
		t.Fatalf("decision with changed digest returned error: %v", err)
	}
	if changedDigestAccepted {
		t.Fatal("decision with a different operation digest was accepted")
	}
	forgedAccepted, err := db.DecideApprovalRequest(
		context.Background(), pending.ID, "approved", "telegram_owner", "audit_forged_proof",
		"forged-proof", request.OperationDigest, now,
	)
	if err != nil {
		t.Fatalf("decision with forged proof returned error: %v", err)
	}
	if !forgedAccepted {
		t.Fatal("test setup did not create an approved row with a forged proof")
	}

	select {
	case got := <-resultCh:
		if got.allowed {
			t.Fatal("manager accepted a forged Telegram decision proof")
		}
		if got.err == nil {
			t.Fatal("manager did not report the invalid approval proof")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not process the forged decision")
	}
}
